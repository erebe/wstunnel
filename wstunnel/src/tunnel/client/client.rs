use crate::executor::{DefaultTokioExecutor, TokioExecutorRef};
use crate::tunnel;
use crate::tunnel::client::ClientConfig;
use crate::tunnel::client::connection_pool::L4StreamManager;
use crate::tunnel::downstream_listeners::{DownstreamListener, DownstreamRead, DownstreamWrite};
use crate::tunnel::tls_reloader::TlsReloader;
use crate::tunnel::transport::io::{MAX_PACKET_LENGTH, TransportReader, TransportWriter};
use crate::tunnel::transport::{TransportScheme, jwt_token_to_tunnel};
use crate::tunnel::upstream_connectors::UpstreamConnector;
use crate::tunnel::{LocalProtocol, RemoteAddr};
use anyhow::Context;
use bytes::{Buf, BytesMut};
use futures_util::pin_mut;
use hyper::header::COOKIE;
use log::debug;
use std::cmp::min;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::oneshot;
use tokio_stream::StreamExt;
use tracing::{Instrument, Level, Span, error, event, span};
use url::Host;
use uuid::Uuid;

/// Async reader that replays any bytes prefetched while monitoring the local
/// socket for early disconnect, then transparently delegates to `inner` and
/// releases the temporary buffer.
struct PrefetchedRead<R> {
    prefetched: BytesMut,
    inner: R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefetchedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefetched.is_empty() {
            let to_copy = self.prefetched.len().min(buf.remaining());
            buf.put_slice(&self.prefetched[..to_copy]);
            self.prefetched.advance(to_copy);
            if self.prefetched.is_empty() {
                self.prefetched = BytesMut::new();
            }
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// Monitor a local connection-oriented stream for EOF or read error while the
/// upstream tunnel is still being established.
///
/// Protocols such as HTTP CONNECT proxy acknowledge the local client before
/// the upstream tunnel is open, so the client may already have written initial
/// bytes (for example, a TLS ClientHello) into the kernel receive buffer before
/// timing out and closing its socket with FIN. Draining up to
/// `MAX_PACKET_LENGTH` bytes into `prefetched` empties the receive queue so the
/// subsequent read immediately observes `Ok(0)` on FIN instead of remaining
/// stuck behind unread bytes; if the upstream connects first, the buffered
/// bytes are replayed in order via [`PrefetchedRead`]. Once `prefetched`
/// reaches `MAX_PACKET_LENGTH`, stop reading to preserve backpressure and let
/// the upstream connect future drive completion.
async fn wait_local_eof<R: AsyncRead + Unpin>(local_rx: &mut R, prefetched: &mut BytesMut) {
    let cap = MAX_PACKET_LENGTH;
    loop {
        if prefetched.len() >= cap {
            std::future::pending::<()>().await;
        }
        let remaining = (cap - prefetched.len()) as u64;
        let mut limited = local_rx.take(remaining);
        match limited.read_buf(prefetched).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

#[derive(Clone)]
pub struct Client<E: TokioExecutorRef = DefaultTokioExecutor> {
    pub config: Arc<ClientConfig>,
    pub cnx_pool: bb8::Pool<L4StreamManager>,
    reverse_tunnel_connection_retry_max_backoff: Duration,
    _tls_reloader: Arc<TlsReloader>,
    pub(crate) executor: E,
}

impl<E: TokioExecutorRef> Client<E> {
    pub async fn new(
        config: ClientConfig,
        connection_min_idle: u32,
        connection_retry_max_backoff: Duration,
        reverse_tunnel_connection_retry_max_backoff: Duration,
        executor: E,
    ) -> anyhow::Result<Self> {
        let config = Arc::new(config);

        let cnx = L4StreamManager::new(config.clone());
        let tls_reloader = TlsReloader::new_for_client(config.clone()).with_context(|| "Cannot create tls reloader")?;
        let cnx_pool = bb8::Pool::builder()
            .max_size(1000)
            .min_idle(Some(connection_min_idle))
            .max_lifetime(Some(Duration::from_secs(30)))
            .connection_timeout(connection_retry_max_backoff)
            .retry_connection(true)
            .build(cnx)
            .await?;

        Ok(Self {
            config,
            cnx_pool,
            reverse_tunnel_connection_retry_max_backoff,
            _tls_reloader: Arc::new(tls_reloader),
            executor,
        })
    }

    pub async fn connect_to_server<R, W>(
        &self,
        request_id: Uuid,
        remote_cfg: &RemoteAddr,
        duplex_stream: (R, W),
    ) -> anyhow::Result<()>
    where
        R: DownstreamRead,
        W: DownstreamWrite,
    {
        let (local_rx, mut local_tx) = duplex_stream;
        let watch_local_eof = local_tx.cancel_connect_on_local_eof();
        let mut local_rx = Box::pin(local_rx);
        let mut prefetched = BytesMut::new();

        // Connect to server with the correct protocol. Capture the result instead of `?`-ing it: on
        // failure we must still acknowledge the local handshake (e.g. send a SOCKS5 error reply)
        // before bubbling the error up.
        let connect_fut = async {
            match self.config.remote_addr.scheme() {
                TransportScheme::Ws | TransportScheme::Wss => {
                    tunnel::transport::websocket::connect(request_id, self, remote_cfg)
                        .await
                        .map(|(r, w, response)| {
                            (TransportReader::Websocket(r), TransportWriter::Websocket(w), response)
                        })
                }
                TransportScheme::Http | TransportScheme::Https => {
                    tunnel::transport::http2::connect(request_id, self, remote_cfg)
                        .await
                        .map(|(r, w, response)| (TransportReader::Http2(r), TransportWriter::Http2(w), response))
                }
                TransportScheme::Wts => tunnel::transport::webtransport::connect(request_id, self, remote_cfg)
                    .await
                    .map(|(r, w, response)| {
                        if matches!(remote_cfg.protocol, LocalProtocol::Udp { .. } | LocalProtocol::TProxyUdp { .. }) {
                            (
                                TransportReader::WebTransportUdp(Box::new(r.into_udp_stream())),
                                TransportWriter::WebTransportUdp(Box::new(w.into_udp_stream())),
                                response,
                            )
                        } else {
                            (
                                TransportReader::WebTransport(Box::new(r)),
                                TransportWriter::WebTransport(Box::new(w)),
                                response,
                            )
                        }
                    }),
            }
        };

        let connect_result = if watch_local_eof {
            tokio::select! {
                biased;

                res = connect_fut => res,
                _ = wait_local_eof(&mut local_rx, &mut prefetched) => {
                    debug!("Local peer closed connection while waiting for upstream tunnel");
                    return Ok(());
                }
            }
        } else {
            connect_fut.await
        };

        // Acknowledge the tunnel outcome to the local client (no-op for protocols without a
        // handshake). A successful transport connect means the server accepted the request and
        // reached the target, so this is the moment to reply success; otherwise reply failure.
        let (ws_rx, ws_tx, response) = match connect_result {
            Ok(tunnel) => {
                if let Err(err) = local_tx.on_tunnel_ready(Ok(())).await {
                    return Err(anyhow::Error::new(err).context("failed to acknowledge local tunnel handshake"));
                }
                tunnel
            }
            Err(err) => {
                let _ = local_tx.on_tunnel_ready(Err(&err)).await;
                return Err(err);
            }
        };

        debug!("Server response: {response:?}");
        let (close_tx, close_rx) = oneshot::channel::<()>();

        // Forward local tx to websocket tx
        let local_rx = PrefetchedRead {
            prefetched,
            inner: local_rx,
        };
        let ping_frequency = self.config.websocket_ping_frequency;
        self.executor.spawn(
            super::super::transport::io::propagate_local_to_remote(local_rx, ws_tx, close_tx, ping_frequency)
                .instrument(Span::current()),
        );

        // Forward websocket rx to local rx
        let _ = super::super::transport::io::propagate_remote_to_local(local_tx, ws_rx, close_rx).await;

        Ok(())
    }

    pub async fn run_tunnel(self, tunnel_listener: impl DownstreamListener) -> anyhow::Result<()> {
        pin_mut!(tunnel_listener);
        // everybody who connects to the local socket gets their own tunnel
        while let Some(cnx) = tunnel_listener.next().await {
            let (cnx_stream, remote_addr) = match cnx {
                Ok((cnx_stream, remote_addr)) => (cnx_stream, remote_addr),
                Err(err) => {
                    error!("Error accepting connection: {:?}", err);
                    continue;
                }
            };

            let request_id = Uuid::now_v7();
            let span = span!(
                Level::INFO,
                "tunnel",
                id = request_id.to_string(),
                remote = format!("{}:{}", remote_addr.host, remote_addr.port)
            );
            let client = self.clone();
            let tunnel = async move {
                let _ = client
                    .connect_to_server(request_id, &remote_addr, cnx_stream)
                    .await
                    .map_err(|err| error!("{:?}", err));
            }
            .instrument(span);

            self.executor.spawn(tunnel);
        }

        Ok(())
    }

    pub async fn run_reverse_tunnel(
        self,
        remote_addr: RemoteAddr,
        connector: impl UpstreamConnector,
    ) -> anyhow::Result<()> {
        const REVERSE_TUNNEL_REPLY_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 30 });
        fn new_reconnect_delay(max_delay: Duration) -> impl FnMut() -> Duration {
            let mut reconnect_delay = Duration::from_secs(1);

            move || -> Duration {
                let delay = reconnect_delay;
                reconnect_delay = min(reconnect_delay * 2, max_delay);
                delay
            }
        }

        let connector = Arc::new(connector);
        let mut reconnect_delay = new_reconnect_delay(self.reverse_tunnel_connection_retry_max_backoff);
        loop {
            let client = self.clone();
            let request_id = Uuid::now_v7();
            let span = span!(
                Level::INFO,
                "tunnel",
                id = request_id.to_string(),
                remote = format!("{}:{}", remote_addr.host, remote_addr.port)
            );
            // A reverse request waits for an incoming connection before the server replies.
            // WebSocket pings have not started yet, so a silently lost request needs a deadline.
            let connect = async {
                match client.config.remote_addr.scheme() {
                    TransportScheme::Ws | TransportScheme::Wss => {
                        tunnel::transport::websocket::connect(request_id, &client, &remote_addr)
                            .await
                            .map(|(r, w, response)| {
                                (TransportReader::Websocket(r), TransportWriter::Websocket(w), response)
                            })
                    }
                    TransportScheme::Http | TransportScheme::Https => {
                        tunnel::transport::http2::connect(request_id, &client, &remote_addr)
                            .await
                            .map(|(r, w, response)| (TransportReader::Http2(r), TransportWriter::Http2(w), response))
                    }
                    TransportScheme::Wts => tunnel::transport::webtransport::connect(request_id, &client, &remote_addr)
                        .await
                        .map(|(r, w, response)| {
                            (
                                TransportReader::WebTransport(Box::new(r)),
                                TransportWriter::WebTransport(Box::new(w)),
                                response,
                            )
                        }),
                }
            }
            .instrument(span.clone());

            let (ws_rx, ws_tx, response) = match tokio::time::timeout(REVERSE_TUNNEL_REPLY_TIMEOUT, connect).await {
                Ok(Ok(tunnel)) => tunnel,
                Ok(Err(err)) => {
                    let delay = reconnect_delay();
                    event!(parent: &span, Level::ERROR, "Retrying in {:?}, cannot connect to remote server: {:?}", delay, err);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(_) => {
                    // Timeout waiting for new reverse tunnel, retrying immediately
                    event!(
                        parent: &span,
                        Level::DEBUG,
                        "No response for the reverse tunnel request after {:?}, retrying",
                        REVERSE_TUNNEL_REPLY_TIMEOUT
                    );
                    continue;
                }
            };
            reconnect_delay = new_reconnect_delay(self.reverse_tunnel_connection_retry_max_backoff);

            // Connect to endpoint
            event!(parent: &span, Level::DEBUG, "Server response: {:?}", response);
            let task = {
                let executor = self.executor.clone();
                let connector = connector.clone();
                async move {
                    let remote = response
                        .headers
                        .get(COOKIE)
                        .and_then(|h| h.to_str().ok())
                        .and_then(|h| jwt_token_to_tunnel(h).ok())
                        .map(|jwt| RemoteAddr {
                            protocol: jwt.claims.p,
                            host: Host::parse(&jwt.claims.r).unwrap_or_else(|_| Host::Domain(String::new())),
                            port: jwt.claims.rp,
                        });

                    let (local_rx, local_tx) = match connector.connect(&remote).instrument(span.clone()).await {
                        Ok(s) => s,
                        Err(err) => {
                            event!(parent: &span, Level::ERROR, "Cannot connect to {remote:?}: {err:?}");
                            return;
                        }
                    };

                    let (close_tx, close_rx) = oneshot::channel::<()>();
                    executor.spawn({
                        let ping_frequency = client.config.websocket_ping_frequency;
                        super::super::transport::io::propagate_local_to_remote(
                            local_rx,
                            ws_tx,
                            close_tx,
                            ping_frequency,
                        )
                        .instrument(span.clone())
                    });

                    let _ = super::super::transport::io::propagate_remote_to_local(local_tx, ws_rx, close_rx)
                        .instrument(span.clone())
                        .await;
                }
            };

            self.executor.spawn(task);
        }
    }
}
