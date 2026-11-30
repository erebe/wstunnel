use crate::executor::{DefaultTokioExecutor, TokioExecutorRef};
use crate::tunnel;
use crate::tunnel::client::ClientConfig;
use crate::tunnel::client::connection_pool::{L4Connection, L4StreamManager};
use crate::tunnel::downstream_listeners::{DownstreamListener, DownstreamRead, DownstreamWrite};
use crate::tunnel::tls_reloader::TlsReloader;
use crate::tunnel::transport::io::{TransportReader, TransportWriter};
use crate::tunnel::transport::{TransportScheme, jwt_token_to_tunnel};
use crate::tunnel::upstream_connectors::UpstreamConnector;
use crate::tunnel::{LocalProtocol, RemoteAddr};
use anyhow::Context;
use bytes::{Buf, BytesMut};
use either::Either;
use futures_util::{FutureExt, pin_mut};
use hyper::header::COOKIE;
use log::debug;
use std::cmp::min;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::oneshot;
use tokio_stream::StreamExt;
use tracing::{Instrument, Level, Span, error, event, span};
use url::Host;
use uuid::Uuid;

/// Read half of a local stream with a small read-ahead buffer.
///
/// While the upstream tunnel is still connecting, the client reads local bytes into `read_buf`
/// instead of consuming them. This lets it observe a peer EOF without losing payload that must
/// be forwarded once the tunnel is established.
struct ReadAhead<R> {
    inner: Pin<Box<R>>,
    read_buf: BytesMut,
}

impl<R> ReadAhead<R> {
    fn new(inner: R) -> Self {
        Self {
            inner: Box::pin(inner),
            read_buf: BytesMut::new(),
        }
    }
}

impl<R: AsyncRead> ReadAhead<R> {
    async fn read_until_close(&mut self) -> std::io::Result<()> {
        let mut buf = vec![0; 16 * 1024];
        loop {
            let read_len = self.inner.read(&mut buf).await?;
            if read_len == 0 {
                return Ok(());
            }
            self.read_buf.extend_from_slice(&buf[..read_len]);
        }
    }
}

impl<R: AsyncRead> AsyncRead for ReadAhead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.read_buf.is_empty() {
            let copy_len = min(self.read_buf.len(), buf.remaining());
            buf.put_slice(&self.read_buf[..copy_len]);
            self.read_buf.advance(copy_len);
            return std::task::Poll::Ready(Ok(()));
        }

        self.inner.as_mut().poll_read(cx, buf)
    }
}

#[derive(Clone)]
pub struct Client<E: TokioExecutorRef = DefaultTokioExecutor> {
    pub config: Arc<ClientConfig>,
    pub cnx_pool: bb8::Pool<L4StreamManager>,
    cnx_manager: L4StreamManager,
    connection_min_idle: u32,
    connection_retry_max_backoff: Duration,
    reverse_tunnel_connection_retry_max_backoff: Duration,
    idle_replenishments_in_flight: Arc<AtomicUsize>,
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
            .build(cnx.clone())
            .await?;

        Ok(Self {
            config,
            cnx_pool,
            cnx_manager: cnx,
            connection_min_idle,
            connection_retry_max_backoff,
            reverse_tunnel_connection_retry_max_backoff,
            idle_replenishments_in_flight: Arc::new(AtomicUsize::new(0)),
            _tls_reloader: Arc::new(tls_reloader),
            executor,
        })
    }

    fn replenish_idle_connections(&self) {
        if self.connection_min_idle == 0 {
            return;
        }

        let in_flight = self.idle_replenishments_in_flight.load(Ordering::Relaxed) as u32;
        let missing = self
            .connection_min_idle
            .saturating_sub(self.cnx_pool.state().idle_connections + in_flight);
        for _ in 0..missing {
            let pool = self.cnx_pool.clone();
            let manager = self.cnx_manager.clone();
            let max_backoff = self.connection_retry_max_backoff;
            let in_flight = self.idle_replenishments_in_flight.clone();
            in_flight.fetch_add(1, Ordering::Relaxed);
            let in_flight_on_drop = scopeguard::guard((), move |_| {
                in_flight.fetch_sub(1, Ordering::Relaxed);
            });
            self.executor.spawn(async move {
                let _in_flight_on_drop = in_flight_on_drop;
                if let Ok(cnx) = manager.connect_with_retry(max_backoff).await {
                    let _ = pool.add(cnx);
                }
            });
        }
    }

    /// Get a server connection without letting bb8 start its detached retry loop.
    ///
    /// An idle pooled connection can be checked out synchronously. When there is none, the retry
    /// loop is driven by `connect_with_retry` in the caller's future instead: if that future is
    /// dropped (for example because the local peer went away), every pending and future upstream
    /// attempt is dropped with it.
    pub(crate) async fn server_connection(&self) -> anyhow::Result<L4Connection> {
        if self.cnx_pool.state().idle_connections > 0
            && let Some(Ok(mut pooled_cnx)) = self.cnx_pool.get().now_or_never()
        {
            // Webtransport sessions are multiplexed: clone the session and leave the pooled one
            // in place. TCP/TLS streams are single-use, so take them out exactly as the transport
            // connectors used to do.
            if let Some(session) = pooled_cnx.as_ref().and_then(|cnx| cnx.as_ref().right()).cloned() {
                return Ok(Some(Either::Right(session)));
            }
            return Ok(pooled_cnx.take());
        }

        let cnx = self
            .cnx_manager
            .connect_with_retry(self.connection_retry_max_backoff)
            .await
            .context("failed to connect to the server")?;

        self.replenish_idle_connections();

        // Webtransport sessions are multiplexed and normally live in the pool. A session dialled
        // outside bb8 still needs to be parked there, or every tunnel would open a new QUIC session.
        if let Some(session) = cnx.as_ref().and_then(|cnx| cnx.as_ref().right()).cloned() {
            let _ = self.cnx_pool.add(Some(Either::Right(session)));
        }

        Ok(cnx)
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
        let mut local_rx = ReadAhead::new(local_rx);

        // Connect to server with the correct protocol. Capture the result instead of `?`-ing it: on
        // failure we must still acknowledge the local handshake (e.g. send a SOCKS5 error reply)
        // before bubbling the error up.
        let connect = async {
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

        // A local client that gives up while the server is unreachable must not leave its socket
        // parked in CLOSE-WAIT for the whole retry backoff. Read into `local_rx` while connecting:
        // EOF cancels the connect future (including its retry loop), while any payload read in the
        // meantime remains buffered in `local_rx` and is forwarded if the connect wins the race.
        let local_half_close_is_meaningful = !matches!(
            remote_cfg.protocol,
            LocalProtocol::Udp { .. } | LocalProtocol::TProxyUdp { .. } | LocalProtocol::ReverseUdp { .. }
        );
        let connect_result = tokio::select! {
            connect_result = connect => connect_result,
            closed = local_rx.read_until_close(), if local_half_close_is_meaningful => {
                return match closed {
                    Ok(()) => Err(anyhow::anyhow!("local peer closed before the tunnel was established")),
                    Err(err) => Err(anyhow::Error::new(err).context("cannot read from local peer while establishing the tunnel")),
                };
            }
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
