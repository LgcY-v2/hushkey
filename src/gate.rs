//! One run's doorway to the network: a local port that swaps stand-ins for
//! real keys on the way to the hosts those keys belong to.

use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::{Body, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::http::uri::{Authority, PathAndQuery, Scheme};
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::ask::{Refusal, lock};
use crate::cert::SessionCa;
use crate::decode::decode;
use crate::roads::{Roads, Upstream};
use crate::session::Run;
use crate::socket::LocalSocket;
use crate::swap::{Found, Hidden, HiddenMessages, Pairs, Refused, find, hide_in_headers};
use crate::vault::Fail;
use crate::who::{Process, behind_port, behind_socket};

type Reply = Response<BoxBody<Bytes, Fail>>;
type Refuse = (StatusCode, String);
/// What goes on after the reply: a WebSocket.
type Relay = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

pub struct Gate {
    pub run: Run,
    pub ca: SessionCa,
    pub roads: Roads,
    pub upstream: Upstream,
    pub port: u16,
}

/// Serves until the returned future is dropped. Dropping it closes the port
/// and cuts every open request, which is what makes a stand-in die.
pub async fn serve(listener: TcpListener, socket: Option<LocalSocket>, gate: Arc<Gate>) {
    let mut open = JoinSet::new();
    loop {
        // A failed connection ends only itself. The program sees it close.
        tokio::select! {
            Ok((stream, _)) = listener.accept() => {
                let gate = gate.clone();
                open.spawn(async move { gate.connection(stream).await.ok() });
            }
            Ok(stream) = accept(&socket) => {
                let gate = gate.clone();
                open.spawn(async move {
                    let asking = behind_socket(&stream);
                    match asking.filter(|process| gate.run.has(process)) {
                        Some(asking) => gate.http(stream, Way::Socket, asking).await.ok(),
                        None => refuse_stranger(stream).await.ok(),
                    }
                });
            }
            Some(_) = open.join_next() => {}
        }
    }
}

async fn accept(socket: &Option<LocalSocket>) -> io::Result<TcpStream> {
    match socket {
        Some(socket) => socket.accept().await,
        None => std::future::pending().await,
    }
}

async fn refuse_stranger(stream: TcpStream) -> io::Result<()> {
    let text = "This address belongs to one hushkey run, and this program is not part of it. \
                Start the program with: hushkey run";
    // A program throws an answer away that comes before its request.
    let mut first = [0];
    let begun = stream.peek(&mut first);
    tokio::time::timeout(Duration::from_secs(5), begun)
        .await
        .ok();
    refuse(stream, "403 Forbidden", text).await
}

async fn refuse(mut stream: TcpStream, status: &str, text: &str) -> io::Result<()> {
    let length = text.len() + "Hushkey: \n".len();
    let head = format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close");
    let reply = format!("{head}\r\n\r\nHushkey: {text}\n");
    stream.write_all(reply.as_bytes()).await?;
    stream.shutdown().await?;
    // Closing with unread bytes would reset the connection and lose the reply.
    let mut rest = [0u8; 1024];
    let drain = async { while matches!(stream.read(&mut rest).await, Ok(1..)) {} };
    tokio::time::timeout(Duration::from_millis(200), drain)
        .await
        .ok();
    Ok(())
}

enum Way {
    /// Plain HTTP on the local port: a base address.
    Local,
    /// Plain HTTP on the local socket, for any host the request names.
    Socket,
    /// Inside a tunnel the program opened to this host.
    Tunnel(String),
}

impl Gate {
    fn has_host(&self, host: &String) -> bool {
        self.run.grants.iter().any(|g| g.hosts.contains(host))
    }

    async fn connection(self: Arc<Self>, mut stream: TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let asking = behind_port(stream.peer_addr()?, stream.local_addr()?);
        let Some(asking) = asking.filter(|process| self.run.has(process)) else {
            return refuse_stranger(stream).await;
        };
        let Some(target) = connect_target(&mut stream).await? else {
            return self.http(stream, Way::Local, asking).await;
        };
        const READY: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
        let host = canonical(&target);
        if self.has_host(&host) && !self.run.signs_in(&host, &asking) {
            let config = self.ca.server(&host).map_err(io::Error::other)?;
            stream.write_all(READY).await?;
            let tls = TlsAcceptor::from(config).accept(stream).await?;
            return self.http(tls, Way::Tunnel(host), asking).await;
        }
        match self.roads.connect(&target).await {
            Ok(mut far) => {
                stream.write_all(READY).await?;
                tokio::io::copy_bidirectional(&mut stream, &mut far).await?;
                Ok(())
            }
            Err(error) => {
                let text = format!("{target} could not be reached ({error}).");
                refuse(stream, "502 Bad Gateway", &text).await
            }
        }
    }

    async fn http<S>(self: Arc<Self>, stream: S, way: Way, asking: Process) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (asking, next) = (&asking, &Mutex::new(None));
        let service = service_fn(|request| async {
            let reply = self.forward(&way, asking, request, next).await;
            Ok::<_, Infallible>(reply.unwrap_or_else(|(status, text)| say(status, &text)))
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await
            .map_err(io::Error::other)?;
        let next: Option<Relay> = lock(next).take();
        match next {
            Some(relay) => relay.await,
            None => Ok(()),
        }
    }

    async fn forward(
        &self,
        way: &Way,
        asking: &Process,
        mut request: Request<Incoming>,
        next: &Mutex<Option<Relay>>,
    ) -> Result<Reply, Refuse> {
        let to = self.destination(way, &request)?;
        let host = &to.host;
        let near = is_websocket(request.headers())
            .then(|| (hyper::upgrade::on(&mut request), self.run.changes()));
        let (mut parts, body) = request.into_parts();
        remove_hop_headers(&mut parts.headers);

        let found = find(&self.run.grants, host, &parts.method, &parts.headers);
        let found = found.map_err(|refused| self.refused(refused, host, asking))?;
        if found.is_empty() && matches!(way, Way::Local) {
            let text = "The request has no stand-in from this run.";
            return Err((StatusCode::UNAUTHORIZED, text.into()));
        }
        let used = found.iter().map(|f| self.run.grants[f.grant].name.clone());
        let used: Vec<String> = used.collect();
        let mut pairs = Pairs::new();
        for found in found {
            self.put(found, host, asking, &mut parts.headers, &mut pairs)
                .await?;
        }
        parts.headers.remove(header::EXPECT);
        // Plain replies can be read for the key as they are.
        let plain = HeaderValue::from_static("identity");
        parts.headers.insert(header::ACCEPT_ENCODING, plain);
        if near.is_some() {
            ask_for_websocket(&mut parts.headers);
        }
        let bad = |what: &str| (StatusCode::BAD_REQUEST, format!("The {what} is not valid."));
        let name = host.parse().map_err(|_| bad("host"))?;
        parts.headers.insert(header::HOST, name);
        parts.version = hyper::Version::HTTP_11;
        parts.uri = Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(host.as_str())
            .path_and_query(to.path)
            .build()
            .map_err(|_| bad("address"))?;

        let is_head = parts.method == Method::HEAD;
        let moved = Arc::new(Mutex::new(Instant::now()));
        let moves = moved.clone();
        let body = body.map_err(Fail::from).map_frame(move |frame| {
            *lock(&moves) = Instant::now();
            frame
        });
        let reply = self
            .upstream
            .request(Request::from_parts(parts, body.boxed()));
        let reply = tokio::select! {
            reply = reply => reply,
            () = silence(&moved, self.roads.answering) => {
                let text = format!("{host} has not answered for too long. Try again.");
                return Err((StatusCode::GATEWAY_TIMEOUT, text));
            }
        };
        let mut reply = reply.map_err(|error| {
            let cause = std::error::Error::source(&error);
            let cause = cause.map(|c| format!(" ({c})")).unwrap_or_default();
            let text = format!("{host} could not be reached{cause}.");
            (StatusCode::BAD_GATEWAY, text)
        })?;
        if reply.status() == StatusCode::SWITCHING_PROTOCOLS {
            let far = hyper::upgrade::on(&mut reply);
            let (near, changes) = near.ok_or((
                StatusCode::BAD_GATEWAY,
                format!("{host} changed the protocol without being asked."),
            ))?;
            let relay = relay(near, far, HiddenMessages::new(&pairs));
            *lock(next) = Some(Box::pin(async {
                tokio::select! {
                    done = relay => done,
                    () = change_of(used, changes) => Ok(()),
                }
            }));
        }
        hide(reply, pairs, host, to.prefix, is_head)
    }

    /// Asks for the real key, which may take a person, and writes it in.
    async fn put(
        &self,
        found: Found,
        host: &str,
        asking: &Process,
        headers: &mut HeaderMap,
        pairs: &mut Pairs,
    ) -> Result<(), Refuse> {
        let grant = found.grant;
        let real = self.run.key(grant, host, asking).await;
        let real = real.map_err(|refusal| {
            let status = match refusal {
                // SDKs try again by themselves after a 503, and not after a 403.
                Refusal::NoAnswer(_) => StatusCode::SERVICE_UNAVAILABLE,
                Refusal::No(_) | Refusal::Failed(_) => StatusCode::FORBIDDEN,
            };
            (status, refusal.text().to_owned())
        })?;
        found.put(&self.run.grants[grant], &real, headers, pairs);
        Ok(())
    }

    fn refused(&self, refused: Refused, host: &str, asking: &Process) -> Refuse {
        let (key, text) = match refused {
            Refused::Host(key) => {
                let text = format!("{key} does not belong to {host}, so nothing was sent.");
                (key, text)
            }
            Refused::Place(key) => {
                let text = format!("{key} is not used in this header, so nothing was sent.");
                (key, text)
            }
            Refused::Method(key) => {
                let text = format!("{key} is for reading only, so nothing was sent.");
                (key, text)
            }
        };
        self.run.stopped(&key, host, asking);
        (StatusCode::FORBIDDEN, text)
    }

    fn destination(&self, way: &Way, request: &Request<Incoming>) -> Result<Destination, Refuse> {
        let asked = asked_host(request.headers(), request.uri());
        let asked = asked.ok_or((
            StatusCode::BAD_REQUEST,
            "The request does not name one host.".to_owned(),
        ))?;
        let path = request.uri().path_and_query();
        let path = path.map_or("/", PathAndQuery::as_str).to_owned();
        let same_host = |host: String| Destination {
            host,
            path: path.clone(),
            prefix: None,
        };
        match way {
            // The tunnel, the Host header, and an absolute address must name one
            // host. Otherwise a shared CDN could hand the key to someone else.
            Way::Tunnel(host) if *host == asked => Ok(same_host(asked)),
            Way::Tunnel(host) => Err((
                StatusCode::MISDIRECTED_REQUEST,
                format!("The tunnel goes to {host}, but the request names {asked}."),
            )),
            Way::Socket => Ok(same_host(asked)),
            Way::Local => {
                let own = [
                    format!("127.0.0.1:{}", self.port),
                    format!("localhost:{}", self.port),
                ];
                if !own.contains(&asked) {
                    let text = format!("The local address does not lead to {asked}.");
                    return Err((StatusCode::MISDIRECTED_REQUEST, text));
                }
                let name = path[1..].split(['/', '?']).next().unwrap_or_default();
                let mut grants = self.run.grants.iter();
                let grant = grants.find(|g| g.name == name).ok_or_else(|| {
                    let text = format!("This run has no key called '{name}'.");
                    (StatusCode::NOT_FOUND, text)
                })?;
                let rest = &path[1 + name.len()..];
                let slash = if rest.starts_with('/') { "" } else { "/" };
                Ok(Destination {
                    host: grant.hosts[0].clone(),
                    path: format!("{slash}{rest}"),
                    prefix: Some(format!("http://{asked}/{name}")),
                })
            }
        }
    }
}

struct Destination {
    host: String,
    path: String,
    /// What the local address begins with, for redirects on the same host.
    prefix: Option<String>,
}

/// Turns the real key back into the stand-in if the host repeats it.
fn hide(
    reply: Response<Incoming>,
    pairs: Pairs,
    host: &str,
    prefix: Option<String>,
    is_head: bool,
) -> Result<Reply, Refuse> {
    let (mut parts, body) = reply.into_parts();
    let switched = parts.status == StatusCode::SWITCHING_PROTOCOLS;
    let packed = encodings(&parts.headers);
    remove_hop_headers(&mut parts.headers);
    let unreadable = |how: &str| {
        let text = format!("{host} sent a reply in '{how}' that cannot be checked.");
        (StatusCode::BAD_GATEWAY, text)
    };
    if switched {
        // Compressed messages could not be read, and nobody asked for them.
        if let Some(how) = parts.headers.get(header::SEC_WEBSOCKET_EXTENSIONS) {
            return Err(unreadable(&String::from_utf8_lossy(how.as_bytes())));
        }
        ask_for_websocket(&mut parts.headers);
        hide_in_headers(&pairs, &mut parts.headers);
        let empty = Empty::new().map_err(|never| match never {}).boxed();
        return Ok(Response::from_parts(parts, empty));
    }
    let body = body.map_err(Fail::from);
    if pairs.is_empty() {
        return Ok(Response::from_parts(parts, body.boxed()));
    }
    let body = if packed.is_empty() || is_head || body.is_end_stream() {
        body.boxed()
    } else {
        let how = packed.join(", ");
        // Two layers are refused, because a site could stack them without end.
        let plain = decode(&how, body.into_inner()).ok_or_else(|| unreadable(&how))?;
        parts.headers.remove(header::CONTENT_ENCODING);
        parts.headers.remove(header::CONTENT_LENGTH);
        plain
    };
    hide_in_headers(&pairs, &mut parts.headers);
    if let (Some(prefix), Some(to)) = (prefix, parts.headers.get_mut(header::LOCATION))
        && let Some(path) = to.to_str().ok().and_then(|to| path_at(host, to))
        && let Ok(local) = format!("{prefix}{path}").parse()
    {
        *to = local;
    }
    if pairs.iter().any(|(real, new)| real.len() != new.len()) {
        parts.headers.remove(header::CONTENT_LENGTH);
    }
    let body = Hidden::new(body, pairs).boxed();
    Ok(Response::from_parts(parts, body))
}

/// How a reply is packed, on the whole or only on the way here.
fn encodings(headers: &HeaderMap) -> Vec<String> {
    let names = [header::CONTENT_ENCODING, header::TRANSFER_ENCODING];
    let values = names.iter().flat_map(|name| headers.get_all(name));
    let words = values.flat_map(|value| value.as_bytes().split(|b| *b == b','));
    words
        .map(|word| String::from_utf8_lossy(word).trim().to_ascii_lowercase())
        .filter(|word| !["", "identity", "chunked"].contains(&word.as_str()))
        .collect()
}

/// The path of a redirect that stays at `host`.
fn path_at<'a>(host: &str, to: &'a str) -> Option<&'a str> {
    let Some(address) = to.strip_prefix("https://").or(to.strip_prefix("//")) else {
        return to.starts_with('/').then_some(to);
    };
    let (at, path) = address.split_at(address.find('/')?);
    (canonical(at) == host).then_some(path)
}

/// Returns when nothing has moved for so long.
async fn silence(moved: &Mutex<Instant>, limit: Duration) {
    loop {
        let end = *lock(moved) + limit;
        if end <= Instant::now() {
            return;
        }
        tokio::time::sleep_until(end).await;
    }
}

/// Returns when one of these keys was replaced or forgotten.
async fn change_of(keys: Vec<String>, mut changes: broadcast::Receiver<String>) {
    // An error means that more keys changed than were kept for later.
    while changes.recv().await.is_ok_and(|key| !keys.contains(&key)) {}
}

/// Carries a WebSocket. What the host says is read for the key, frame by frame.
async fn relay(near: OnUpgrade, far: OnUpgrade, mut messages: HiddenMessages) -> io::Result<()> {
    let near = near.await.map_err(io::Error::other)?;
    let far = far.await.map_err(io::Error::other)?;
    let (mut near_in, mut near_out) = tokio::io::split(TokioIo::new(near));
    let (mut far_in, mut far_out) = tokio::io::split(TokioIo::new(far));
    let out = async {
        tokio::io::copy(&mut near_in, &mut far_out).await?;
        far_out.shutdown().await
    };
    let back = async {
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            match far_in.read(&mut chunk).await? {
                0 => return near_out.shutdown().await,
                n => near_out.write_all(&messages.pass(&chunk[..n])?).await?,
            }
        }
    };
    tokio::try_join!(out, back).map(|_| ())
}

fn is_websocket(headers: &HeaderMap) -> bool {
    let upgrade = headers.get(header::UPGRADE);
    upgrade.is_some_and(|u| u.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// Without extensions, because compressed messages could not be read.
fn ask_for_websocket(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
}

fn say(status: StatusCode, text: &str) -> Reply {
    let message = format!("Hushkey: {text}");
    let body = serde_json::json!({ "error": { "message": message, "type": "hushkey" } });
    let body = Full::from(body.to_string()).map_err(|never| match never {});
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.boxed())
        .expect("a fixed reply is valid")
}

/// Reads the head of a CONNECT request. Any other first bytes stay in the socket.
async fn connect_target(stream: &mut TcpStream) -> io::Result<Option<String>> {
    const WORD: &[u8] = b"CONNECT ";
    let mut seen = [0u8; 8192];
    for _ in 0..10_000 {
        let n = stream.peek(&mut seen).await?;
        let word = n.min(WORD.len());
        if n == 0 || seen[..word] != WORD[..word] {
            return Ok(None);
        }
        if let Some(end) = seen[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            stream.read_exact(&mut seen[..end + 4]).await?;
            let line = seen[..end].split(|b| *b == b'\r').next();
            let target = line
                .and_then(|l| std::str::from_utf8(l).ok())
                .and_then(|l| l.split(' ').nth(1))
                .filter(|t| t.parse::<Authority>().is_ok_and(|a| a.port().is_some()));
            let target = target.ok_or(io::ErrorKind::InvalidData)?;
            return Ok(Some(target.to_owned()));
        }
        if n == seen.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // `peek` returns at once while a partial head waits in the socket.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn canonical(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    host.strip_suffix(":443").map(str::to_owned).unwrap_or(host)
}

/// The one host a request names, or nothing when it names two.
fn asked_host(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let mut names = headers.get_all(header::HOST).iter();
    let named = canonical(names.next()?.to_str().ok()?);
    let absolute = uri.authority().map(|a| canonical(a.as_str()));
    (names.next().is_none() && absolute.is_none_or(|a| a == named)).then_some(named)
}

fn remove_hop_headers(headers: &mut HeaderMap) {
    let listed: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    for name in listed.iter().map(String::as_str).chain([
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ]) {
        headers.remove(name);
    }
}
