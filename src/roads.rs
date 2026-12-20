//! The way to real hosts: a verified TLS connection, through the person's own proxy
//! if they have one.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::{Uri, http::HeaderValue};
use hyper_util::client::legacy::{
    Client,
    connect::{
        Connected, Connection, HttpConnector,
        proxy::{SocksV5, Tunnel},
    },
};
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tower_service::Service;
use windows_sys::Win32::Security::Cryptography::{
    CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CertCloseStore, CertEnumCertificatesInStore, CertOpenStore,
};
use windows_sys::core::w;

use crate::cert::tls_provider;
use crate::vault::Fail;

/// A connection, with TLS inside if an `https://` proxy carries it.
pub type Stream = Box<dyn Duplex>;
pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

pub type Upstream = Client<Roads, BoxBody<Bytes, Fail>>;

/// Where hosts are and which certificates prove that they are the right ones.
#[derive(Clone)]
pub struct Roads {
    tls: TlsConnector,
    /// The roots as PEM, for tools whose setting replaces their own list.
    pub pem: Arc<str>,
    only: Option<Arc<HashMap<String, SocketAddr>>>,
    proxies: Arc<Matcher>,
    /// How long it may take to open a connection.
    pub connecting: Duration,
    /// How long a host may think before its answer begins. Slow models need minutes.
    pub answering: Duration,
}

impl Roads {
    /// The internet, with the roots of Mozilla and of this PC's administrator.
    /// Roots that only this user trusts do not count, because an agent running
    /// as this user could add one.
    pub fn real() -> Result<Self, Fail> {
        let mozilla = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned();
        Self::new(mozilla.chain(machine_roots()).collect(), None)
    }

    /// These sites on this PC and no others. A site is `host` or `host:port`.
    pub fn only(sites: &[(&str, SocketAddr)], root: CertificateDer<'static>) -> Result<Self, Fail> {
        let sites = sites.iter().map(|(host, at)| ((*host).to_owned(), *at));
        Self::new(vec![root], Some(Arc::new(sites.collect())))
    }

    fn new(
        certs: Vec<CertificateDer<'static>>,
        only: Option<Arc<HashMap<String, SocketAddr>>>,
    ) -> Result<Self, Fail> {
        let mut pem = String::new();
        for cert in &certs {
            pem.push_str("-----BEGIN CERTIFICATE-----\n");
            for line in B64.encode(cert).as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(line)?);
                pem.push('\n');
            }
            pem.push_str("-----END CERTIFICATE-----\n");
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(certs);
        let config = rustls::ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: Arc::new(config).into(),
            pem: pem.into(),
            only,
            proxies: Arc::new(Matcher::builder().build()),
            connecting: Duration::from_secs(30),
            answering: Duration::from_secs(20 * 60),
        })
    }

    /// A pool of connections of its own, so nothing is shared between runs.
    pub fn upstream(&self) -> Upstream {
        Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .build(self.clone())
    }

    /// The same roads, but through `proxy`, except to the hosts in `without`. Both
    /// are written as in `HTTPS_PROXY` and `NO_PROXY`, with commas or spaces.
    pub fn through(&self, proxy: &str, without: &str) -> Result<Self, Fail> {
        if proxy.is_empty() {
            return Ok(self.clone());
        }
        let all = Matcher::builder().https(proxy).build();
        let known = all.intercept(&Uri::from_static("https://any.example"));
        let known = known.and_then(|p| p.uri().scheme_str().map(str::to_owned));
        if !matches!(
            known.as_deref(),
            Some("http" | "https" | "socks5" | "socks5h")
        ) {
            let text = "Hushkey cannot use the proxy in your HTTPS_PROXY, ALL_PROXY, or \
                        HTTP_PROXY variable. Write it as http://host:port, \
                        https://host:port, or socks5://host:port.";
            return Err(text.into());
        }
        let without = format!("127.0.0.1,localhost,{without}").replace(' ', ",");
        let proxies = Matcher::builder().https(proxy).no(without).build();
        Ok(Self {
            proxies: Arc::new(proxies),
            ..self.clone()
        })
    }

    /// `target` always names a port.
    pub async fn connect(&self, target: &str) -> io::Result<Stream> {
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_nodelay(true);
        // Finds connections that died while the PC slept.
        tcp.set_keepalive(Some(Duration::from_secs(30)));
        let to = address(target)?;
        let Some(proxy) = self.proxies.intercept(&to) else {
            let to = match &self.only {
                None => to,
                Some(only) => {
                    let known = target.strip_suffix(":443").unwrap_or(target);
                    let at = only.get(known).ok_or(io::ErrorKind::HostUnreachable)?;
                    address(&at.to_string())?
                }
            };
            let stream = self.in_time(tcp.call(to)).await?;
            return Ok(Box::new(stream.into_inner()));
        };
        let at = proxy.uri().clone();
        let name = at.authority().map(ToString::to_string).unwrap_or_default();
        let login = proxy.basic_auth().cloned();
        let stream: io::Result<Stream> = match at.scheme_str() {
            Some("http") => {
                let tunnel = self.in_time(tunnel(at, tcp, login).call(to)).await;
                tunnel.map(|stream| Box::new(stream.into_inner()) as Stream)
            }
            Some("https") => {
                // The proxy has to prove who it is, like any other host.
                let direct = Self {
                    only: None,
                    proxies: Arc::new(Matcher::builder().build()),
                    ..self.clone()
                };
                let tunnel = self.in_time(tunnel(at, direct, login).call(to)).await;
                tunnel.map(|stream| Box::new(stream.0.into_inner()) as Stream)
            }
            _ => {
                let mut socks = SocksV5::new(at, tcp);
                if let Some((user, password)) = proxy.raw_auth() {
                    socks = socks.with_auth(user.to_owned(), password.to_owned());
                }
                let socks = self.in_time(socks.call(to)).await;
                socks.map(|stream| Box::new(stream.into_inner()) as Stream)
            }
        };
        stream.map_err(|error| io::Error::other(format!("the proxy {name} did not help: {error}")))
    }

    async fn in_time<T, E: std::error::Error>(
        &self,
        work: impl Future<Output = Result<T, E>>,
    ) -> io::Result<T> {
        let done = tokio::time::timeout(self.connecting, work).await;
        let done = done.map_err(|_| io::Error::other("it took too long"))?;
        done.map_err(|error| {
            // The last cause is the one that says what happened.
            let mut cause: &dyn std::error::Error = &error;
            while let Some(next) = cause.source() {
                cause = next;
            }
            io::Error::other(cause.to_string())
        })
    }
}

fn tunnel<C>(proxy: Uri, way: C, login: Option<HeaderValue>) -> Tunnel<C> {
    let tunnel = Tunnel::new(proxy, way);
    match login {
        Some(login) => tunnel.with_auth(login),
        None => tunnel,
    }
}

fn address(target: &str) -> io::Result<Uri> {
    let uri = Uri::builder().scheme("https").authority(target);
    uri.path_and_query("/").build().map_err(io::Error::other)
}

/// Virus scanners and company networks put their own root there, which takes an
/// administrator.
fn machine_roots() -> Vec<CertificateDer<'static>> {
    let mut roots = Vec::new();
    // SAFETY: each certificate is copied before Windows moves on and frees it.
    unsafe {
        let store = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE
                | CERT_STORE_READONLY_FLAG
                | CERT_STORE_OPEN_EXISTING_FLAG,
            w!("ROOT").cast(),
        );
        if store.is_null() {
            return roots;
        }
        let mut cert = CertEnumCertificatesInStore(store, std::ptr::null());
        while let Some(found) = cert.as_ref() {
            let der = std::slice::from_raw_parts(found.pbCertEncoded, found.cbCertEncoded as usize);
            roots.push(der.to_vec().into());
            cert = CertEnumCertificatesInStore(store, cert);
        }
        CertCloseStore(store, 0);
    }
    roots
}

impl Service<Uri> for Roads {
    type Response = Far;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Far>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let roads = self.clone();
        Box::pin(async move {
            let host = uri.host().unwrap_or_default().to_owned();
            let port = uri.port_u16().unwrap_or(443);
            let stream = roads.connect(&format!("{host}:{port}")).await?;
            let name = ServerName::try_from(host).map_err(io::Error::other)?;
            let stream = roads.in_time(roads.tls.connect(name, stream)).await?;
            Ok(Far(TokioIo::new(stream)))
        })
    }
}

pub struct Far(TokioIo<TlsStream<Stream>>);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn asks_windows_where_a_name_is() {
        let near = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = near.local_addr().unwrap().port();
        let roads = Roads::real().unwrap();
        // Nobody can look this one up, and the proxy would be asked to.
        let roads = roads.through("http://127.0.0.1:9", "").unwrap();
        let target = format!("localhost:{port}");
        let (far, near) = tokio::join!(roads.connect(&target), near.accept());
        assert!(far.is_ok() && near.is_ok());
        let error = roads.connect("nowhere.invalid:443").await.err().unwrap();
        assert!(error.to_string().contains("127.0.0.1:9"), "{error}");
    }

    #[test]
    fn trusts_mozilla_and_the_administrator() {
        let roads = Roads::real().unwrap();
        let mozilla = webpki_root_certs::TLS_SERVER_ROOT_CERTS.len();
        let all = roads.pem.matches("BEGIN CERTIFICATE").count();
        assert!(mozilla > 100 && all > mozilla, "{mozilla} and {all}");
    }
}
