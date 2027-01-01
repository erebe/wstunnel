use super::io::{MAX_PACKET_LENGTH, TransportRead, TransportWrite};
use crate::tunnel::RemoteAddr;
use crate::tunnel::client::Client;
use crate::tunnel::transport::jwt::tunnel_to_jwt_token;
use crate::tunnel::transport::{TransportScheme, headers_from_file};
use anyhow::{Context, anyhow};
use bytes::{Bytes, BytesMut};
use either::Either;
use http_body_util::{BodyExt, BodyStream, StreamBody};
use hyper::Request;
use hyper::body::{Frame, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderValue};
use hyper::http::response::Parts;
use hyper::http::uri::Authority;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use log::{debug, error, warn};
use std::future::Future;
use std::io;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::task::AbortHandle;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

/// Flow control window size, used for both the stream and the connection level.
///
/// The HTTP/2 spec default is only 64 KB, and the throughput is bounded by `window / RTT`, so on a
/// long fat network the tunnel gets stuck in the tens of Mbps. Measured: ~45 Mbps at 154 ms RTT
/// with the default. Sized from `target throughput * worst expected RTT` and rounded up to 8 MB
/// (measured: 1 MB is not enough, 8 MB plateaus, 32 MB brings no further gain).
pub const H2_WINDOW_SIZE: u32 = 8 * 1024 * 1024;

pub struct Http2TransportRead {
    inner: BodyStream<Incoming>,
    cnx_poller: Option<AbortHandle>,
}

impl Http2TransportRead {
    pub const fn new(inner: BodyStream<Incoming>, cnx_poller: Option<AbortHandle>) -> Self {
        Self { inner, cnx_poller }
    }
}

impl Drop for Http2TransportRead {
    fn drop(&mut self) {
        if let Some(t) = self.cnx_poller.as_ref() {
            t.abort()
        }
    }
}

impl TransportRead for Http2TransportRead {
    async fn copy(&mut self, mut writer: impl AsyncWrite + Unpin + Send) -> Result<(), io::Error> {
        loop {
            match self.inner.next().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        return match writer.write_all(data.as_ref()).await {
                            Ok(_) => Ok(()),
                            Err(err) => Err(io::Error::new(ErrorKind::ConnectionAborted, err)),
                        };
                    }
                    Err(err) => {
                        warn!("{err:?}");
                        continue;
                    }
                },
                Some(Err(err)) => {
                    return Err(io::Error::new(ErrorKind::ConnectionAborted, err));
                }
                None => return Err(io::Error::new(ErrorKind::BrokenPipe, "closed")),
            }
        }
    }
}

pub struct Http2TransportWrite {
    inner: mpsc::Sender<Bytes>,
    buf: BytesMut,
}

impl Http2TransportWrite {
    pub fn new(inner: mpsc::Sender<Bytes>) -> Self {
        Self {
            inner,
            buf: BytesMut::with_capacity(MAX_PACKET_LENGTH * 20), // ~ 1Mb
        }
    }
}

impl TransportWrite for Http2TransportWrite {
    fn buf_mut(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    async fn write(&mut self) -> Result<(), io::Error> {
        let data = self.buf.split().freeze();
        let ret = match self.inner.send(data).await {
            Ok(_) => Ok(()),
            Err(err) => Err(io::Error::new(ErrorKind::ConnectionAborted, err)),
        };

        if self.buf.capacity() < MAX_PACKET_LENGTH {
            //info!("read {} Kb {} Kb", self.buf.capacity() / 1024, old_capa / 1024);
            self.buf.reserve(MAX_PACKET_LENGTH)
        }

        ret
    }

    async fn ping(&mut self) -> Result<(), io::Error> {
        Ok(())
    }

    async fn close(&mut self) -> Result<(), io::Error> {
        Ok(())
    }

    fn pending_operations_notify(&mut self) -> Arc<Notify> {
        Arc::new(Notify::new())
    }

    fn handle_pending_operations(&mut self) -> impl Future<Output = Result<(), io::Error>> + Send {
        std::future::ready(Ok(()))
    }
}

fn host_header_authority(host: &HeaderValue, scheme: &TransportScheme, port: u16) -> String {
    let host = host.to_str().unwrap_or("");
    if host
        .parse::<Authority>()
        .is_ok_and(|authority| authority.port().is_some())
    {
        return host.to_owned();
    }

    match (scheme, port) {
        (TransportScheme::Http, 80) | (TransportScheme::Https, 443) => host.to_owned(),
        (_, port) => format!("{host}:{port}"),
    }
}

pub async fn connect(
    request_id: Uuid,
    client: &Client<impl crate::TokioExecutorRef>,
    dest_addr: &RemoteAddr,
) -> anyhow::Result<(Http2TransportRead, Http2TransportWrite, Parts)> {
    let mut pooled_cnx = match client.cnx_pool.get().await {
        Ok(cnx) => Ok(cnx),
        Err(err) => Err(anyhow!("failed to get a connection to the server from the pool: {err:?}")),
    }?;

    // In http2 HOST header does not exist, it is explicitly set in the authority from the request uri
    let (headers_file, authority) =
        client
            .config
            .http_headers_file
            .as_ref()
            .map_or((None, None), |headers_file_path| {
                let (host, headers) = headers_from_file(headers_file_path);
                let host = host.map(|(_, v)| {
                    host_header_authority(&v, client.config.remote_addr.scheme(), client.config.remote_addr.port())
                });

                (Some(headers), host)
            });

    let mut req = Request::builder()
        .method("POST")
        .uri(format!(
            "{}://{}/{}/events",
            client.config.remote_addr.scheme(),
            authority
                .as_deref()
                .unwrap_or_else(|| client.config.http_header_host.to_str().unwrap_or("")),
            client.config.http_upgrade_path_prefix
        ))
        .header(COOKIE, tunnel_to_jwt_token(request_id, dest_addr))
        .header(CONTENT_TYPE, "application/json")
        .version(hyper::Version::HTTP_2);

    let headers = match req.headers_mut() {
        Some(h) => h,
        None => {
            return Err(anyhow!(
                "failed to build HTTP request to contact the server {:?}. Most likely path_prefix `{}` or http headers is not valid",
                req,
                client.config.http_upgrade_path_prefix
            ));
        }
    };
    for (k, v) in &client.config.http_headers {
        let _ = headers.remove(k);
        headers.append(k, v.clone());
    }

    if let Some(auth) = &client.config.http_upgrade_credentials {
        let _ = headers.remove(AUTHORIZATION);
        headers.append(AUTHORIZATION, auth.clone());
    }

    if let Some(headers_file) = headers_file {
        for (k, v) in headers_file {
            let _ = headers.remove(&k);
            headers.append(k, v);
        }
    }

    let (tx, rx) = mpsc::channel::<Bytes>(1024);
    let body = StreamBody::new(ReceiverStream::new(rx).map(|s| -> anyhow::Result<Frame<Bytes>> { Ok(Frame::data(s)) }));
    let req = req.body(body).with_context(|| {
        format!(
            "failed to build HTTP request to contact the server {:?}",
            client.config.remote_addr
        )
    })?;
    debug!("with HTTP upgrade request {req:?}");
    let transport = pooled_cnx
        .take()
        .and_then(Either::left)
        .ok_or_else(|| anyhow!("the connection pool did not return a TCP stream"))?;
    let mut h2_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    h2_builder
        .timer(TokioTimer::new())
        .keep_alive_interval(client.config.websocket_ping_frequency)
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(false)
        // Set the flow control window explicitly. Do NOT enable adaptive_window(true) alongside it:
        // it overrides these values and forces the window back to the 64 KB spec default.
        .initial_stream_window_size(H2_WINDOW_SIZE)
        .initial_connection_window_size(H2_WINDOW_SIZE);
    let (mut request_sender, cnx) = h2_builder
        .handshake(TokioIo::new(transport))
        .await
        .with_context(|| format!("failed to do http2 handshake with the server {:?}", client.config.remote_addr))?;
    let cnx_poller = client.executor.spawn(async move {
        if let Err(err) = cnx.await {
            error!("{err:?}")
        }
    });

    let response = request_sender
        .send_request(req)
        .await
        .with_context(|| format!("failed to send http2 request with the server {:?}", client.config.remote_addr))?;

    if !response.status().is_success() {
        return Err(anyhow!(
            "Http2 server rejected the connection: {:?}: {:?}",
            response.status(),
            String::from_utf8(response.into_body().collect().await?.to_bytes().to_vec()).unwrap_or_default()
        ));
    }

    let (parts, body) = response.into_parts();
    Ok((
        Http2TransportRead::new(BodyStream::new(body), Some(cnx_poller)),
        Http2TransportWrite::new(tx),
        parts,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Uri;
    use test_case::test_case;

    #[test_case("example.test:443", 8080, "example.test:443")]
    #[test_case("[::1]:443", 8080, "[::1]:443")]
    #[test_case("example.test", 8080, "example.test:8080")]
    #[test_case("[::1]", 8080, "[::1]:8080")]
    #[test_case("example.test", 80, "example.test")]
    fn test_host_header_authority(host: &'static str, port: u16, expected: &str) {
        let host = HeaderValue::from_static(host);
        let authority = host_header_authority(&host, &TransportScheme::Http, port);
        let uri: Uri = format!("http://{authority}/v1/events").parse().unwrap();
        assert_eq!(uri.authority().unwrap().as_str(), expected);
    }
}
