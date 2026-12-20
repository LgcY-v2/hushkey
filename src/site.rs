//! A web site on this PC for `prove` and the tests. It answers as it is told, and
//! nothing that is sent to it leaves the PC.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::CertificateDer;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio_rustls::LazyConfigAcceptor;

use crate::cert::SessionCa;
use crate::roads::Roads;
use crate::vault::Fail;

pub type Answer = Response<BoxBody<Bytes, Fail>>;

/// Runs until it is dropped.
pub struct Site {
    pub address: SocketAddr,
    pub root: CertificateDer<'static>,
    hosts: Vec<String>,
    runtime: Option<Runtime>,
}

impl Site {
    /// Answers for all of `hosts`, with a certificate for each.
    pub fn start<A, F>(hosts: &[&str], answer: A) -> Result<Self, Fail>
    where
        A: Fn(Request<Incoming>) -> F + Send + Sync + 'static,
        F: Future<Output = Answer> + Send + 'static,
    {
        let runtime = Runtime::new()?;
        let listener = runtime.block_on(TcpListener::bind(("127.0.0.1", 0)))?;
        let address = listener.local_addr()?;
        let ca = Arc::new(SessionCa::new(hosts.iter().copied())?);
        let root = ca.der();
        let answer = Arc::new(answer);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (ca, answer) = (ca.clone(), answer.clone());
                tokio::spawn(async move {
                    let hello = LazyConfigAcceptor::new(Default::default(), stream).await?;
                    let name = hello.client_hello().server_name().unwrap_or("").to_owned();
                    let tls = hello.into_stream(ca.server(&name)?).await?;
                    let service = service_fn(move |request| {
                        let reply = answer(request);
                        async move { Ok::<_, std::convert::Infallible>(reply.await) }
                    });
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .with_upgrades()
                        .await?;
                    Ok::<_, Fail>(())
                });
            }
        });
        Ok(Self {
            address,
            root,
            hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
            runtime: Some(runtime),
        })
    }

    /// Roads that lead here and nowhere else.
    pub fn roads(&self) -> Result<Roads, Fail> {
        let sites = self.hosts.iter().map(|host| (host.as_str(), self.address));
        Roads::only(&sites.collect::<Vec<_>>(), self.root.clone())
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// A plain answer.
pub fn say(status: u16, body: impl Into<Bytes>) -> Answer {
    let body = Full::new(body.into()).map_err(|never| match never {});
    Response::builder()
        .status(status)
        .body(body.boxed())
        .expect("a status from 100 to 999")
}
