use crate::executor::{DefaultTokioExecutor, TokioExecutorRef};
use crate::tunnel;
use crate::tunnel::client::ClientConfig;
use crate::tunnel::client::connection_pool::L4StreamManager;
use crate::tunnel::downstream_listeners::{DownstreamListener, DownstreamRead, DownstreamWrite};
use crate::tunnel::tls_reloader::TlsReloader;
use crate::tunnel::transport::io::{TransportReader, TransportWriter};
use crate::tunnel::transport::{TransportScheme, jwt_token_to_tunnel};
use crate::tunnel::upstream_connectors::UpstreamConnector;
use crate::tunnel::{LocalProtocol, RemoteAddr};
use anyhow::Context;
use futures_util::pin_mut;
use hyper::header::COOKIE;
use log::debug;
use std::cmp::min;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio_stream::StreamExt;
use tracing::{Instrument, Level, Span, error, event, span};
use url::Host;
use uuid::Uuid;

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
        // Connect to server with the correct protocol. Capture the result instead of `?`-ing it: on
        // failure we must still acknowledge the local handshake (e.g. send a SOCKS5 error reply)
        // before bubbling the error up.
        let connect_result = match self.config.remote_addr.scheme() {
            TransportScheme::Ws | TransportScheme::Wss => {
                tunnel::transport::websocket::connect(request_id, self, remote_cfg)
                    .await
                    .map(|(r, w, response)| (TransportReader::Websocket(r), TransportWriter::Websocket(w), response))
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
        };

        let (local_rx, mut local_tx) = duplex_stream;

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
            // Bound the handshake (including the visitor wait on legacy servers), not the
            // negotiated WebSocket wait, which has its own heartbeat.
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

            let (mut ws_rx, mut ws_tx, response) = match tokio::time::timeout(REVERSE_TUNNEL_REPLY_TIMEOUT, connect)
                .await
            {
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
            if let (LocalProtocol::ReverseTcp, TransportReader::Websocket(rx), TransportWriter::Websocket(tx)) =
                (&remote_addr.protocol, &mut ws_rx, &mut ws_tx)
            {
                use tunnel::transport::websocket::{REVERSE_PROTOCOL, wait_for_ready};
                let result = match response.headers.get(hyper::header::SEC_WEBSOCKET_PROTOCOL) {
                    Some(protocol) if protocol == REVERSE_PROTOCOL => {
                        wait_for_ready(rx, tx, client.config.websocket_ping_frequency)
                            .instrument(span.clone())
                            .await
                    }
                    Some(protocol) if protocol == "v1" => Ok(()),
                    _ => Err(anyhow::anyhow!("missing or invalid reverse TCP subprotocol")),
                };
                if let Err(err) = result {
                    drop((ws_rx, ws_tx));
                    let delay = reconnect_delay();
                    event!(parent: &span, Level::WARN, "Reverse TCP wait failed: {err}; retrying in {delay:?}");
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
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
