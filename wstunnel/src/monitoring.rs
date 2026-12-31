use crate::executor::TokioExecutorRef;
use anyhow::Context;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::future::pending;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::select;
use tracing::{debug, info, warn};

/// Listener for health probes, kept apart from the tunnel port to not expose them to the wild.
pub struct MonitoringListener {
    listener: Option<TcpListener>,
}

impl MonitoringListener {
    /// Without an address nothing is bound, and [`Self::answer_probe`] never completes.
    pub async fn bind(addr: Option<SocketAddr>) -> anyhow::Result<Self> {
        let Some(addr) = addr else {
            return Ok(Self { listener: None });
        };

        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("Failed to bind monitoring socket on {addr}"))?;
        info!("Starting monitoring server listening on {}", listener.local_addr()?);
        Ok(Self {
            listener: Some(listener),
        })
    }

    /// Accept one connection and answer it in the background.
    ///
    /// Meant to be polled by the accept loop of the server rather than by a task of its own, so
    /// probes stop being answered when that loop is stuck. Cancel safe.
    pub async fn answer_probe(&self, executor: &impl TokioExecutorRef) {
        let Some(listener) = &self.listener else {
            return pending().await;
        };

        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) => {
                warn!("Error while accepting monitoring connection {:?}", err);
                // Out of file descriptors, the connection stays queued and accept fails again at once
                tokio::time::sleep(Duration::from_millis(100)).await;
                return;
            }
        };

        executor.spawn(async move {
            let cnx = http1::Builder::new()
                .timer(TokioTimer::new())
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service_fn(handle_request));
            if let Err(err) = cnx.await {
                debug!("Error while serving monitoring connection: {:?}", err);
            }
        });
    }

    /// Run `fut` to completion, answering probes in the meantime.
    pub async fn answer_probes_during<T>(&self, executor: &impl TokioExecutorRef, fut: impl Future<Output = T>) -> T {
        let mut fut = pin!(fut);
        loop {
            select! {
                ret = &mut fut => return ret,
                _ = self.answer_probe(executor) => {}
            }
        }
    }
}

async fn handle_request(req: Request<Incoming>) -> Result<Response<String>, Infallible> {
    let (status, body) = match req.uri().path() {
        "/healthz" => (StatusCode::OK, "ok\n"),
        _ => (StatusCode::NOT_FOUND, "not found\n"),
    };

    let mut response = Response::new(body.to_string());
    *response.status_mut() = status;
    Ok(response)
}
