//! The way to real hosts: a verified TLS connection, and nothing else.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hyper::Uri;
use hyper::body::Incoming;
use hyper_util::client::legacy::{
    Client,
    connect::{Connected, Connection},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use windows_sys::Win32::Security::Cryptography::{
    CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CertCloseStore, CertEnumCertificatesInStore, CertOpenStore,
};
use windows_sys::core::w;

use crate::cert::tls_provider;
use crate::vault::Fail;

pub type Upstream = Client<Roads, Incoming>;

/// Where hosts are and which certificates prove that they are the right ones.
#[derive(Clone)]
pub struct Roads {
    tls: TlsConnector,
    /// The roots as PEM, for tools whose setting replaces their own list.
    pub pem: Arc<str>,
    only: Option<Arc<HashMap<String, SocketAddr>>>,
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
        })
    }

    /// A pool of connections of its own, so nothing is shared between runs.
    pub fn upstream(&self) -> Upstream {
        Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .build(self.clone())
    }

    /// `target` always names a port.
    pub async fn connect(&self, target: &str) -> io::Result<TcpStream> {
        let stream = match &self.only {
            None => TcpStream::connect(target).await?,
            Some(only) => {
                let known = target.strip_suffix(":443").unwrap_or(target);
                let at = only.get(known).ok_or(io::ErrorKind::HostUnreachable)?;
                TcpStream::connect(at).await?
            }
        };
        stream.set_nodelay(true)?;
        Ok(stream)
    }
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

impl tower_service::Service<Uri> for Roads {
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
            Ok(Far(TokioIo::new(roads.tls.connect(name, stream).await?)))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusts_mozilla_and_the_administrator() {
        let roads = Roads::real().unwrap();
        let mozilla = webpki_root_certs::TLS_SERVER_ROOT_CERTS.len();
        let all = roads.pem.matches("BEGIN CERTIFICATE").count();
        assert!(mozilla > 100 && all > mozilla, "{mozilla} and {all}");
    }
}
