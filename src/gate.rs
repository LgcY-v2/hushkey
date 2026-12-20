//! One command's doorway to the network: a loopback port that swaps stand-ins
//! for real keys on the way to the hosts those keys belong to.

use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::http::uri::{Authority, PathAndQuery, Scheme};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::{
    Client,
    connect::{Connected, Connection},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

use crate::cert::{SessionCa, tls_provider};
use crate::socket::LocalSocket;
use crate::swap::{Grant, Hidden, Pairs, Refused, hide_in_headers, swap_request};

type Reply = Response<BoxBody<Bytes, hyper::Error>>;
pub type Upstream = Client<Dialer, Incoming>;

pub struct Gate {
    pub grants: Vec<Grant>,
    pub ca: SessionCa,
    pub upstream: Upstream,
    pub port: u16,
    /// Refuse hosts without a key instead of passing them through untouched.
    pub only: bool,
    pub fake: Fake,
}

/// Serves until the returned future is dropped. Dropping it closes the port
/// and cuts every open request, which is what makes a stand-in die.
pub async fn serve(listener: TcpListener, mut socket: LocalSocket, gate: Arc<Gate>) {
    let mut open = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let gate = gate.clone();
                    // A failed connection ends only itself; the program sees it close.
                    open.spawn(async move { gate.connection(stream).await.ok() });
                }
            }
            accepted = socket.accept() => {
                if let Ok(stream) = accepted {
                    let gate = gate.clone();
                    open.spawn(async move { gate.http(stream, Way::Socket).await.ok() });
                }
            }
            Some(_) = open.join_next() => {}
        }
    }
}

enum Way {
    /// Plain HTTP on the loopback port: a base address.
    Local,
    /// Plain HTTP on the local socket, for any host the request names.
    Socket,
    /// Inside a tunnel the program opened to this host.
    Tunnel(String),
}

impl Gate {
    fn has_host(&self, host: &String) -> bool {
        self.grants.iter().any(|g| g.hosts.contains(host))
    }

    async fn connection(self: Arc<Self>, mut stream: TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let Some(target) = connect_target(&mut stream).await? else {
            return self.http(stream, Way::Local).await;
        };
        let host = canonical(&target);
        if self.has_host(&host) {
            let config = self.ca.server(&host).map_err(io::Error::other)?;
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
            let tls = TlsAcceptor::from(config).accept(stream).await?;
            return self.http(tls, Way::Tunnel(host)).await;
        }
        if self.only {
            let text = format!("Hushkey: no key in this command belongs to {host}\n");
            let head = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
            return stream.write_all(head.as_bytes()).await;
        }
        match TcpStream::connect(address(&target, self.fake)).await {
            Ok(mut far) => {
                far.set_nodelay(true)?;
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await?;
                tokio::io::copy_bidirectional(&mut stream, &mut far)
                    .await
                    .map(|_| ())
            }
            Err(_) => {
                stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await
            }
        }
    }

    async fn http<S>(self: Arc<Self>, stream: S, way: Way) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let way = Arc::new(way);
        let service = service_fn(move |request| {
            let (gate, way) = (self.clone(), way.clone());
            async move {
                let reply = gate.forward(&way, request).await;
                Ok::<_, Infallible>(reply.unwrap_or_else(|(status, text)| say(status, &text)))
            }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .map_err(io::Error::other)
    }

    async fn forward(
        &self,
        way: &Way,
        request: Request<Incoming>,
    ) -> Result<Reply, (StatusCode, String)> {
        let (mut parts, body) = request.into_parts();
        let asked = asked_host(&parts.headers, &parts.uri).ok_or((
            StatusCode::BAD_REQUEST,
            "the request names no host".to_owned(),
        ))?;
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", PathAndQuery::as_str)
            .to_owned();

        let local = [
            format!("127.0.0.1:{}", self.port),
            format!("localhost:{}", self.port),
        ];
        let (host, path, prefix) = match way {
            // The tunnel, the Host header and an absolute address must name one
            // host. Otherwise a shared CDN could hand the key to someone else.
            Way::Tunnel(host) if *host == asked => (host.clone(), path, None),
            Way::Tunnel(host) => {
                let text = format!("the tunnel goes to {host} but the request names {asked}");
                return Err((StatusCode::MISDIRECTED_REQUEST, text));
            }
            Way::Local if local.contains(&asked) => {
                let name = path[1..].split(['/', '?']).next().unwrap_or_default();
                let grant = self.grants.iter().find(|g| g.name == name).ok_or_else(|| {
                    (
                        StatusCode::NOT_FOUND,
                        format!("no key called '{name}' in this command"),
                    )
                })?;
                let rest = &path[1 + name.len()..];
                let rest = if rest.starts_with('/') {
                    rest.to_owned()
                } else {
                    format!("/{rest}")
                };
                (
                    grant.hosts[0].clone(),
                    rest,
                    Some(format!("http://{asked}/{name}")),
                )
            }
            Way::Socket if !self.only || self.has_host(&asked) => (asked, path, None),
            Way::Local | Way::Socket => {
                let text = format!("no key in this command belongs to {asked}");
                return Err((StatusCode::MISDIRECTED_REQUEST, text));
            }
        };

        remove_hop_headers(&mut parts.headers);
        parts.headers.remove(header::EXPECT);
        // A compressed reply could carry the key past the check below.
        parts.headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        let pairs = swap_request(&self.grants, &host, &mut parts.headers).map_err(|r| {
            let text = match r {
                Refused::WrongHost { key } => format!("the key '{key}' does not belong to {host}"),
                Refused::WrongPlace { key } => {
                    format!("the key '{key}' is not used in this header")
                }
            };
            (StatusCode::FORBIDDEN, text)
        })?;
        if pairs.is_empty() && matches!(way, Way::Local) {
            let text = "the request has no stand-in from this command".to_owned();
            return Err((StatusCode::UNAUTHORIZED, text));
        }

        parts.headers.insert(
            header::HOST,
            host.parse()
                .map_err(|_| (StatusCode::BAD_REQUEST, "bad host".to_owned()))?,
        );
        parts.version = hyper::Version::HTTP_11;
        parts.uri = Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(host.as_str())
            .path_and_query(path)
            .build()
            .map_err(|_| (StatusCode::BAD_REQUEST, "bad address".to_owned()))?;
        let reply = self
            .upstream
            .request(Request::from_parts(parts, body))
            .await
            .map_err(|e| {
                let cause = std::error::Error::source(&e)
                    .map(|c| format!(": {c}"))
                    .unwrap_or_default();
                (
                    StatusCode::BAD_GATEWAY,
                    format!("could not reach {host}{cause}"),
                )
            })?;
        self.hide(reply, pairs, &host, prefix)
    }

    /// Turns the real key back into the stand-in if the host repeats it.
    fn hide(
        &self,
        reply: Response<Incoming>,
        pairs: Pairs,
        host: &str,
        prefix: Option<String>,
    ) -> Result<Reply, (StatusCode, String)> {
        let (mut parts, body) = reply.into_parts();
        remove_hop_headers(&mut parts.headers);
        if pairs.is_empty() {
            return Ok(Response::from_parts(parts, body.boxed()));
        }
        let encoded = parts.headers.get(header::CONTENT_ENCODING);
        if encoded.is_some_and(|v| v != "identity") {
            let text = format!("{host} sent a compressed reply that cannot be checked");
            return Err((StatusCode::BAD_GATEWAY, text));
        }
        hide_in_headers(&pairs, &mut parts.headers);
        if let (Some(prefix), Some(to)) = (prefix, parts.headers.get_mut(header::LOCATION)) {
            let own = format!("https://{host}/");
            if let Some(rest) = to.to_str().ok().and_then(|t| t.strip_prefix(&own)) {
                *to = format!("{prefix}/{rest}")
                    .parse()
                    .expect("was a valid header");
            }
        }
        if pairs
            .iter()
            .any(|(real, stand_in)| real.len() != stand_in.len())
        {
            parts.headers.remove(header::CONTENT_LENGTH);
        }
        Ok(Response::from_parts(
            parts,
            Hidden::new(body, pairs).boxed(),
        ))
    }
}

fn say(status: StatusCode, text: &str) -> Reply {
    let body = serde_json::json!({ "error": { "message": format!("Hushkey: {text}"), "type": "hushkey" } });
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(
            Full::from(body.to_string())
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("a fixed reply is valid")
}

/// Reads a CONNECT request head. Any other first bytes stay in the socket.
async fn connect_target(stream: &mut TcpStream) -> io::Result<Option<String>> {
    const WORD: &[u8] = b"CONNECT ";
    let mut seen = [0u8; 8192];
    for _ in 0..10_000 {
        let n = stream.peek(&mut seen).await?;
        if n == 0 || !seen[..n.min(WORD.len())].eq(&WORD[..n.min(WORD.len())]) {
            return Ok(None);
        }
        if let Some(end) = seen[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            stream.read_exact(&mut seen[..end + 4]).await?;
            let line = seen[..end]
                .split(|b| *b == b'\r')
                .next()
                .unwrap_or_default();
            let target = std::str::from_utf8(line)
                .ok()
                .and_then(|l| l.split(' ').nth(1));
            return target
                .filter(|t| t.parse::<Authority>().is_ok_and(|a| a.port().is_some()))
                .map(|t| Some(t.to_owned()))
                .ok_or_else(|| io::ErrorKind::InvalidData.into());
        }
        if n == seen.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // `peek` returns at once while a partial head waits in the socket.
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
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

/// Opens verified TLS connections to real hosts.
#[derive(Clone)]
pub struct Dialer {
    tls: TlsConnector,
    fake: Fake,
}

/// Proof only: names under `.fake.test` live on this PC, and their port 443 is
/// the port given here.
pub type Fake = Option<u16>;

fn address(target: &str, fake: Fake) -> String {
    match (target.rsplit_once(':'), fake) {
        (Some((name, port)), Some(https)) if name.ends_with(".fake.test") => {
            let port = if port == "443" {
                https
            } else {
                port.parse().unwrap_or(https)
            };
            format!("127.0.0.1:{port}")
        }
        _ => target.to_owned(),
    }
}

pub fn upstream(
    extra_root: Option<&std::path::Path>,
    fake: Fake,
) -> Result<Upstream, crate::vault::Fail> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    if let Some(path) = extra_root {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        roots.add(CertificateDer::from_pem_file(path)?)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let dialer = Dialer {
        tls: Arc::new(config).into(),
        fake,
    };
    Ok(Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(std::time::Duration::from_secs(60))
        .build(dialer))
}

impl tower_service::Service<Uri> for Dialer {
    type Response = Far;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Far>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let dialer = self.clone();
        Box::pin(async move {
            let host = uri.host().unwrap_or_default().to_owned();
            let port = uri.port_u16().unwrap_or(443);
            let stream =
                TcpStream::connect(address(&format!("{host}:{port}"), dialer.fake)).await?;
            stream.set_nodelay(true)?;
            let name = ServerName::try_from(host).map_err(io::Error::other)?;
            Ok(Far(TokioIo::new(dialer.tls.connect(name, stream).await?)))
        })
    }
}

pub struct Far(TokioIo<TlsStream<TcpStream>>);

impl Connection for Far {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl hyper::rt::Read for Far {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Far {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
