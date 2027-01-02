use crate::executor::DefaultTokioExecutor;
use crate::protocols;
use crate::protocols::dns::DnsResolver;
use crate::protocols::tls;
use crate::restrictions::config_reloader::RestrictionsRulesReloader;
use crate::restrictions::types::{RestrictionConfig, RestrictionsRules};
use crate::somark::SoMark;
use crate::tunnel::downstream_listeners::{
    HttpProxyDownstreamListener, Socks5DownstreamListener, TcpDownstreamListener, UdpDownstreamListener,
};
use crate::tunnel::server::handler_http2::http_server_upgrade;
use crate::tunnel::server::handler_websocket::ws_server_upgrade;
use crate::tunnel::server::handler_webtransport;
use crate::tunnel::server::reverse_tunnel::{ReverseTunnelServer, ReverseWaiter};
use crate::tunnel::server::utils::{
    HttpResponse, bad_request, extract_authorization, extract_path_prefix, extract_tunnel_info,
    extract_x_forwarded_for, find_mapped_port, validate_tunnel,
};
use crate::tunnel::tls_reloader::TlsReloader;
use crate::tunnel::upstream_connectors::{TcpUpstreamConnector, UdpUpstreamConnector, UpstreamConnector};
use crate::tunnel::{LocalProtocol, RemoteAddr, try_to_sock_addr};
use anyhow::{Context, anyhow};
use arc_swap::ArcSwap;
use futures_util::FutureExt;
use http_body_util::Either;
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, StatusCode, Version, http};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use parking_lot::Mutex;
use socket2::SockRef;
use std::fmt;
use std::fmt::{Debug, Formatter};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tracing::{Instrument, Level, Span, error, info, span, warn};
use url::Url;

#[derive(Debug)]
pub struct TlsServerConfig {
    pub tls_certificate: Mutex<Vec<CertificateDer<'static>>>,
    pub tls_key: Mutex<PrivateKeyDer<'static>>,
    pub tls_client_ca_certificates: Option<Mutex<Vec<CertificateDer<'static>>>>,
    pub tls_certificate_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub tls_client_ca_certs_path: Option<PathBuf>,
}

pub struct ServerConfig {
    pub socket_so_mark: SoMark,
    pub bind: SocketAddr,
    pub websocket_ping_frequency: Option<Duration>,
    pub timeout_connect: Duration,
    pub websocket_mask_frame: bool,
    pub tls: Option<TlsServerConfig>,
    pub dns_resolver: DnsResolver,
    pub restriction_config: Option<PathBuf>,
    pub http_proxy: Option<Url>,
    pub remote_server_idle_timeout: Duration,
    /// Additionally serve WebTransport over UDP on the same port as the TCP listener.
    /// Requires TLS, since QUIC mandates TLS 1.3.
    pub enable_webtransport: bool,
}

pub(super) struct ReverseTcpWaiter(ReverseWaiter<TcpDownstreamListener>);

impl ReverseTcpWaiter {
    pub(super) async fn accept(
        self,
    ) -> anyhow::Result<(Pin<Box<dyn AsyncRead + Send>>, Pin<Box<dyn AsyncWrite + Send>>)> {
        let ((rx, tx), _) = self.0.accept().await?;
        Ok((Box::pin(rx), Box::pin(tx)))
    }
}

pub(super) enum PreparedTunnel {
    Connected(
        RemoteAddr,
        Pin<Box<dyn AsyncRead + Send>>,
        Pin<Box<dyn AsyncWrite + Send>>,
        bool,
    ),
    Waiting(ReverseTcpWaiter),
}

#[derive(Clone)]
pub struct Server<E: crate::TokioExecutorRef = DefaultTokioExecutor> {
    pub config: Arc<ServerConfig>,
    pub executor: E,
}

impl<E: crate::TokioExecutorRef> Server<E> {
    pub fn new(config: ServerConfig, executor: E) -> Self {
        Self {
            config: Arc::new(config),
            executor,
        }
    }

    /// Validate an incoming tunnel request and open the tunnel to its destination.
    ///
    /// Generic over the body type because only the headers and uri are read: the websocket and
    /// http2 handlers pass a `Request<Incoming>`, while the webtransport handler rebuilds a
    /// `Request<()>` from the HTTP/3 CONNECT request, which has no hyper body.
    pub(super) async fn handle_tunnel_request<B>(
        &self,
        restrictions: Arc<RestrictionsRules>,
        restrict_path_prefix: Option<String>,
        client_addr: SocketAddr,
        req: &Request<B>,
    ) -> Result<
        (
            RemoteAddr,
            Pin<Box<dyn AsyncRead + Send>>,
            Pin<Box<dyn AsyncWrite + Send>>,
            bool,
        ),
        HttpResponse,
    > {
        match self
            .prepare_tunnel(restrictions, restrict_path_prefix, client_addr, req, false)
            .await?
        {
            PreparedTunnel::Connected(remote, rx, tx, cookie) => Ok((remote, rx, tx, cookie)),
            PreparedTunnel::Waiting(_) => unreachable!("persistent mode disabled"),
        }
    }

    pub(super) async fn prepare_tunnel<B>(
        &self,
        restrictions: Arc<RestrictionsRules>,
        restrict_path_prefix: Option<String>,
        mut client_addr: SocketAddr,
        req: &Request<B>,
        persistent_reverse_tcp: bool,
    ) -> Result<PreparedTunnel, HttpResponse> {
        if let Some((x_forward_for, x_forward_for_str)) = extract_x_forwarded_for(req) {
            info!("Request X-Forwarded-For: {x_forward_for:?}");
            Span::current().record("forwarded_for", x_forward_for_str);
            client_addr.set_ip(x_forward_for);
        };

        let path_prefix = extract_path_prefix(req.uri().path()).map_err(|err| {
            warn!("Rejecting connection with {err}: {}", req.uri());
            bad_request()
        })?;

        if let Some(restrict_path) = restrict_path_prefix
            && path_prefix != restrict_path
        {
            warn!(
                "Client requested upgrade path '{path_prefix}' does not match upgrade path restriction '{restrict_path}' (mTLS, etc.)"
            );
            return Err(bad_request());
        }

        let jwt = extract_tunnel_info(req).map_err(|err| {
            warn!("{}", err);
            bad_request()
        })?;

        Span::current().record("id", &jwt.claims.id);
        Span::current().record("remote", format!("{}:{}", jwt.claims.r, jwt.claims.rp));
        let remote = RemoteAddr::try_from(jwt.claims).map_err(|err| {
            warn!("Rejecting connection with bad tunnel info: {err} {}", req.uri());
            bad_request()
        })?;

        let authorization = extract_authorization(req);
        let restriction = validate_tunnel(&remote, path_prefix, authorization, &restrictions).ok_or_else(|| {
            warn!("Rejecting connection with not allowed destination: {remote:?}");
            bad_request()
        })?;
        info!("Tunnel accepted due to matched restriction: {}", restriction.name);

        if persistent_reverse_tcp && matches!(remote.protocol, LocalProtocol::ReverseTcp) {
            return self
                .prepare_reverse_tcp(restriction, remote)
                .await
                .map(|waiter| PreparedTunnel::Waiting(ReverseTcpWaiter(waiter)))
                .map_err(|err| {
                    warn!("Cannot prepare reverse TCP listener: {err} {}", req.uri());
                    bad_request()
                });
        }

        let req_protocol = remote.protocol.clone();
        let inject_cookie = req_protocol.is_dynamic_reverse_tunnel();
        let tunnel = self
            .exec_tunnel(restriction, remote, client_addr)
            .await
            .map_err(|err| {
                warn!("Rejecting connection with bad upgrade request: {err} {}", req.uri());
                bad_request()
            })?;

        let (remote_addr, local_rx, local_tx) = tunnel;
        info!("connected to {:?} {}:{}", req_protocol, remote_addr.host, remote_addr.port);
        Ok(PreparedTunnel::Connected(remote_addr, local_rx, local_tx, inject_cookie))
    }

    async fn prepare_reverse_tcp(
        &self,
        restriction: &RestrictionConfig,
        remote: RemoteAddr,
    ) -> anyhow::Result<ReverseWaiter<TcpDownstreamListener>> {
        // Both protocols must share the same listener and visitor queue during rolling upgrades.
        static SERVERS: LazyLock<ReverseTunnelServer<TcpDownstreamListener>> = LazyLock::new(ReverseTunnelServer::new);
        // Serialize lookup + bind, never the wait for a visitor. Concurrent first requests
        // for the same port must not race to bind separate listeners.
        static BIND: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let local_srv = (remote.host, find_mapped_port(remote.port, restriction));
        let bind = try_to_sock_addr(local_srv.clone())?;
        let _guard = BIND.lock().await;
        SERVERS
            .prepare_listener(
                &self.executor,
                bind,
                self.config.remote_server_idle_timeout,
                TcpDownstreamListener::new(bind, local_srv, false),
            )
            .await
    }

    async fn exec_tunnel(
        &self,
        restriction: &RestrictionConfig,
        remote: RemoteAddr,
        client_address: SocketAddr,
    ) -> anyhow::Result<(RemoteAddr, Pin<Box<dyn AsyncRead + Send>>, Pin<Box<dyn AsyncWrite + Send>>)> {
        match remote.protocol {
            LocalProtocol::Udp { timeout, .. } => {
                let connector = UdpUpstreamConnector::new(
                    remote.host.clone(),
                    remote.port,
                    self.config.socket_so_mark,
                    timeout.unwrap_or(Duration::from_secs(10)),
                    self.config.dns_resolver.clone(),
                );
                let (rx, tx) = match &self.config.http_proxy {
                    None => connector.connect(&None).await?,
                    Some(_) => Err(anyhow!("UDP tunneling is not supported with HTTP proxy"))?,
                };

                Ok((remote, Box::pin(rx), Box::pin(tx)))
            }
            LocalProtocol::Tcp { proxy_protocol } => {
                let connector = TcpUpstreamConnector::new(
                    remote.host.clone(),
                    remote.port,
                    self.config.socket_so_mark,
                    Duration::from_secs(10),
                    self.config.dns_resolver.clone(),
                );
                let (rx, mut tx) = match &self.config.http_proxy {
                    None => connector.connect(&None).await?,
                    Some(proxy_url) => connector.connect_with_http_proxy(proxy_url, &None).await?,
                };

                if proxy_protocol {
                    let mut dest_addr = tx.local_addr()?;

                    // Fix address family mismatches to satisfy PROXY protocol v2 rules
                    if client_address.is_ipv6() && dest_addr.is_ipv4() {
                        dest_addr = std::net::SocketAddr::new(
                            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                            dest_addr.port(),
                        );
                    } else if client_address.is_ipv4() && dest_addr.is_ipv6() {
                        dest_addr = std::net::SocketAddr::new(
                            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                            dest_addr.port(),
                        );
                    }

                    let header = ppp::v2::Builder::with_addresses(
                        ppp::v2::Version::Two | ppp::v2::Command::Proxy,
                        ppp::v2::Protocol::Stream,
                        (client_address, dest_addr),
                    )
                    .build()?;
                    let _ = tx.write_all(&header).await;
                }

                Ok((remote, Box::pin(rx), Box::pin(tx)))
            }
            LocalProtocol::ReverseTcp => {
                let ((local_rx, local_tx), remote) = self
                    .prepare_reverse_tcp(restriction, remote)
                    .await?
                    .accept_with_timeout(self.config.remote_server_idle_timeout)
                    .await?;

                Ok((remote, Box::pin(local_rx), Box::pin(local_tx)))
            }
            LocalProtocol::ReverseUdp { timeout } => {
                static SERVERS: LazyLock<ReverseTunnelServer<UdpDownstreamListener>> =
                    LazyLock::new(ReverseTunnelServer::new);

                let remote_port = find_mapped_port(remote.port, restriction);
                let local_srv = (remote.host, remote_port);
                let bind = try_to_sock_addr(local_srv.clone())?;
                let listening_server = async { UdpDownstreamListener::new(bind, local_srv.clone(), timeout).await };
                let ((local_rx, local_tx), remote) = SERVERS
                    .run_listening_server(
                        &self.executor,
                        bind,
                        self.config.remote_server_idle_timeout,
                        listening_server,
                    )
                    .await?;
                Ok((remote, Box::pin(local_rx), Box::pin(local_tx)))
            }
            LocalProtocol::ReverseSocks5 { timeout, credentials } => {
                static SERVERS: LazyLock<ReverseTunnelServer<Socks5DownstreamListener>> =
                    LazyLock::new(ReverseTunnelServer::new);

                let remote_port = find_mapped_port(remote.port, restriction);
                let local_srv = (remote.host, remote_port);
                let bind = try_to_sock_addr(local_srv.clone())?;
                let listening_server = async { Socks5DownstreamListener::new(bind, timeout, credentials).await };
                let ((local_rx, mut local_tx), remote) = SERVERS
                    .run_listening_server(
                        &self.executor,
                        bind,
                        self.config.remote_server_idle_timeout,
                        listening_server,
                    )
                    .await?;

                // Send the deferred SOCKS5 reply now that a reverse-tunnel client has picked up the
                // connection. On the reverse path the actual target connection happens on the far
                // wstunnel client side, so the server cannot know whether the target was reached;
                // acknowledging success here is the best achievable (and mandatory, otherwise the
                // write half stays pending forever).
                use crate::tunnel::downstream_listeners::DownstreamWrite;
                let _ = local_tx.on_tunnel_ready(Ok(())).await;

                Ok((remote, Box::pin(local_rx), Box::pin(local_tx)))
            }
            LocalProtocol::ReverseHttpProxy { timeout, credentials } => {
                static SERVERS: LazyLock<ReverseTunnelServer<HttpProxyDownstreamListener>> =
                    LazyLock::new(ReverseTunnelServer::new);

                let remote_port = find_mapped_port(remote.port, restriction);
                let local_srv = (remote.host, remote_port);
                let bind = try_to_sock_addr(local_srv.clone())?;
                let listening_server =
                    async { HttpProxyDownstreamListener::new(bind, timeout, credentials, false).await };
                let ((local_rx, local_tx), remote) = SERVERS
                    .run_listening_server(
                        &self.executor,
                        bind,
                        self.config.remote_server_idle_timeout,
                        listening_server,
                    )
                    .await?;

                Ok((remote, Box::pin(local_rx), Box::pin(local_tx)))
            }
            #[cfg(unix)]
            LocalProtocol::ReverseUnix { ref path } => {
                use crate::tunnel::downstream_listeners::UnixDownstreamListener;
                use ahash::AHasher;
                use std::hash::{Hash, Hasher};
                use std::net::Ipv6Addr;
                use url::Host;
                static SERVERS: LazyLock<ReverseTunnelServer<UnixDownstreamListener>> =
                    LazyLock::new(ReverseTunnelServer::new);

                // we hash the unix socket path to generate a unique host
                let host = {
                    let mut hasher = AHasher::default();
                    path.hash(&mut hasher);
                    Host::Ipv6(Ipv6Addr::from(hasher.finish() as u128))
                };

                let local_srv = (host, 0);
                let bind = try_to_sock_addr(local_srv.clone())?;
                let listening_server = async { UnixDownstreamListener::new(path, local_srv, false).await };
                let ((local_rx, local_tx), remote) = SERVERS
                    .run_listening_server(
                        &self.executor,
                        bind,
                        self.config.remote_server_idle_timeout,
                        listening_server,
                    )
                    .await?;

                Ok((remote, Box::pin(local_rx), Box::pin(local_tx)))
            }
            #[cfg(not(unix))]
            LocalProtocol::ReverseUnix { .. } => {
                error!("Received an unsupported target protocol {:?}", remote);
                Err(anyhow::anyhow!("Invalid upgrade request"))
            }
            LocalProtocol::Stdio { .. }
            | LocalProtocol::Socks5 { .. }
            | LocalProtocol::TProxyTcp
            | LocalProtocol::TProxyUdp { .. }
            | LocalProtocol::HttpProxy { .. }
            | LocalProtocol::Unix { .. } => {
                error!("Received an unsupported target protocol {:?}", remote);
                Err(anyhow::anyhow!("Invalid upgrade request"))
            }
        }
    }

    pub async fn serve(self, restrictions: RestrictionsRules) -> anyhow::Result<()> {
        // setup upgrade request handler
        let mk_websocket_upgrade_fn = |server: Server<_>,
                                       restrictions: Arc<ArcSwap<RestrictionsRules>>,
                                       restrict_path: Option<String>,
                                       client_addr: SocketAddr| {
            move |req: Request<Incoming>| {
                ws_server_upgrade(
                    server.clone(),
                    restrictions.load().clone(),
                    restrict_path.clone(),
                    client_addr,
                    req,
                )
                .map::<anyhow::Result<_>, _>(Ok)
                .instrument(mk_span())
            }
        };

        let mk_http_upgrade_fn = |server: Server<_>,
                                  restrictions: Arc<ArcSwap<RestrictionsRules>>,
                                  restrict_path: Option<String>,
                                  client_addr: SocketAddr| {
            move |req: Request<Incoming>| {
                http_server_upgrade(
                    server.clone(),
                    restrictions.load().clone(),
                    restrict_path.clone(),
                    client_addr,
                    req,
                )
                .map::<anyhow::Result<_>, _>(Ok)
                .instrument(mk_span())
            }
        };

        let mk_auto_upgrade_fn = |server: Server<_>,
                                  restrictions: Arc<ArcSwap<RestrictionsRules>>,
                                  restrict_path: Option<String>,
                                  client_addr: SocketAddr| {
            move |req: Request<Incoming>| {
                let server = server.clone();
                let restrictions = restrictions.clone();
                let restrict_path = restrict_path.clone();
                async move {
                    if fastwebsockets::upgrade::is_upgrade_request(&req) {
                        ws_server_upgrade(server.clone(), restrictions.load().clone(), restrict_path, client_addr, req)
                            .map::<anyhow::Result<_>, _>(Ok)
                            .await
                    } else if req.version() == Version::HTTP_2 {
                        http_server_upgrade(
                            server.clone(),
                            restrictions.load().clone(),
                            restrict_path.clone(),
                            client_addr,
                            req,
                        )
                        .map::<anyhow::Result<_>, _>(Ok)
                        .await
                    } else {
                        error!("Invalid protocol version request, got {:?} while expecting either websocket http1 upgrade or http2", req.version());
                        Ok(http::Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Either::Left("Invalid protocol request".to_string()))
                            .unwrap())
                    }
                }
                    .instrument(mk_span())
            }
        };

        // Init TLS if needed
        let mut tls_context = if let Some(tls_config) = &self.config.tls {
            let tls_context = TlsContext {
                tls_acceptor: Arc::new(tls::tls_acceptor(
                    tls_config,
                    Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
                )?),
                tls_reloader: TlsReloader::new_for_server(self.config.clone())?,
                tls_config,
            };
            Some(tls_context)
        } else {
            None
        };

        // Bind server and run forever to serve incoming connections.
        let restrictions = RestrictionsRulesReloader::new(restrictions, self.config.restriction_config.clone())?;
        let listener = TcpListener::bind(&self.config.bind)
            .await
            .with_context(|| format!("Failed to bind to socket on {}", self.config.bind))?;
        // Differs from `config.bind` for port 0.
        info!("Starting wstunnel server listening on {}", listener.local_addr()?);

        // WebTransport needs its own UDP socket, so it runs as a sibling of the TCP accept loop
        // below. One server process then answers websocket, http2 and webtransport clients.
        if self.config.enable_webtransport {
            if self.config.tls.is_none() {
                return Err(anyhow!(
                    "--enable-webtransport requires TLS: QUIC mandates TLS 1.3, so it cannot be served on a cleartext ws:// or http:// endpoint. Use wss:// or wts://."
                ));
            }

            let server = self.clone();
            let restrictions = restrictions.restrictions_rules().clone();
            self.executor.spawn(async move {
                if let Err(err) = handler_webtransport::run_webtransport_server(server, restrictions).await {
                    error!("Webtransport server stopped: {err:?}");
                }
            });
        }

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(ret) => ret,
                Err(err) => {
                    warn!("Error while accepting connection {:?}", err);
                    continue;
                }
            };

            let span = span!(Level::INFO, "cnx", peer = peer_addr.to_string());
            info!(parent: &span, "Accepting connection");
            if let Err(err) = protocols::tcp::configure_socket(SockRef::from(&stream), SoMark::new(None)) {
                warn!("Error while configuring server socket {:?}", err);
            }

            let server = self.clone();
            let restrictions = restrictions.restrictions_rules().clone();

            // Check if we need to enable TLS or not
            match tls_context.as_mut() {
                Some(tls) => {
                    // Reload TLS certificate if needed
                    let tls_acceptor = tls.tls_acceptor().clone();
                    let fut = async move {
                        info!("Doing TLS handshake");
                        let tls_stream = match tls_acceptor.accept(stream).await {
                            Ok(tls_stream) => hyper_util::rt::TokioIo::new(tls_stream),
                            Err(err) => {
                                error!("error while accepting TLS connection {}", err);
                                return;
                            }
                        };

                        let tls_ctx = tls_stream.inner().get_ref().1;
                        // extract client certificate common name if any
                        let restrict_path = tls_ctx
                            .peer_certificates()
                            .and_then(tls::find_leaf_certificate)
                            .and_then(|c| tls::cn_from_certificate(&c));
                        match tls_ctx.alpn_protocol() {
                            // http2
                            Some(b"h2") => {
                                let mut conn_builder = http2::Builder::new(TokioExecutor::new());
                                conn_builder.timer(TokioTimer::new());
                                if let Some(ping) = server.config.websocket_ping_frequency {
                                    conn_builder.keep_alive_interval(ping);
                                }

                                let http_upgrade_fn =
                                    mk_http_upgrade_fn(server, restrictions, restrict_path, peer_addr);
                                let con_fut = conn_builder.serve_connection(tls_stream, service_fn(http_upgrade_fn));
                                if let Err(e) = con_fut.await {
                                    error!("Error while upgrading cnx to http: {:?}", e);
                                }
                            }
                            // websocket
                            _ => {
                                let websocket_upgrade_fn =
                                    mk_websocket_upgrade_fn(server, restrictions, restrict_path, peer_addr);
                                let conn_fut = http1::Builder::new()
                                    .timer(TokioTimer::new())
                                    // https://github.com/erebe/wstunnel/issues/358
                                    // disabled, to avoid conflict with --connection-min-idle flag, that open idle connections
                                    .header_read_timeout(None)
                                    .serve_connection(tls_stream, service_fn(websocket_upgrade_fn))
                                    .with_upgrades();

                                if let Err(e) = conn_fut.await {
                                    error!("Error while upgrading cnx: {:?}", e);
                                }
                            }
                        };
                    }
                    .instrument(span);

                    self.executor.spawn(fut);
                }
                // HTTP without TLS
                None => {
                    let fut = async move {
                        let stream = hyper_util::rt::TokioIo::new(stream);
                        let mut conn_fut = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                        conn_fut.http1().timer(TokioTimer::new());
                        conn_fut.http2().timer(TokioTimer::new());
                        if let Some(ping) = server.config.websocket_ping_frequency {
                            conn_fut.http2().keep_alive_interval(ping);
                        }

                        let websocket_upgrade_fn = mk_auto_upgrade_fn(server, restrictions, None, peer_addr);
                        let upgradable =
                            conn_fut.serve_connection_with_upgrades(stream, service_fn(websocket_upgrade_fn));

                        if let Err(e) = upgradable.await {
                            error!("Error while upgrading cnx to websocket: {:?}", e);
                        }
                    }
                    .instrument(span);

                    self.executor.spawn(fut);
                }
            }
        }
    }
}

fn mk_span() -> Span {
    span!(
        Level::INFO,
        "tunnel",
        id = tracing::field::Empty,
        remote = tracing::field::Empty,
        forwarded_for = tracing::field::Empty
    )
}

impl Debug for ServerConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("socket_so_mark", &self.socket_so_mark)
            .field("bind", &self.bind)
            .field("websocket_ping_frequency", &self.websocket_ping_frequency)
            .field("timeout_connect", &self.timeout_connect)
            .field("websocket_mask_frame", &self.websocket_mask_frame)
            .field("restriction_config", &self.restriction_config)
            .field("tls", &self.tls.is_some())
            .field("remote_server_idle_timeout", &self.remote_server_idle_timeout)
            .field("enable_webtransport", &self.enable_webtransport)
            .field(
                "mTLS",
                &self
                    .tls
                    .as_ref()
                    .map(|x| x.tls_client_ca_certificates.is_some())
                    .unwrap_or(false),
            )
            .finish()
    }
}

struct TlsContext<'a> {
    tls_acceptor: Arc<TlsAcceptor>,
    tls_reloader: TlsReloader,
    tls_config: &'a TlsServerConfig,
}
impl TlsContext<'_> {
    #[inline]
    pub fn tls_acceptor(&mut self) -> &Arc<TlsAcceptor> {
        if self.tls_reloader.should_reload_certificate() {
            match tls::tls_acceptor(self.tls_config, Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()])) {
                Ok(acceptor) => self.tls_acceptor = Arc::new(acceptor),
                Err(err) => error!("Cannot reload TLS certificate {:?}", err),
            };
        }

        &self.tls_acceptor
    }
}
