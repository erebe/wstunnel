use crate::embedded_certificate;
use crate::executor::DefaultTokioExecutor;
use crate::protocols;
use crate::protocols::dns::DnsResolver;
use crate::restrictions::types;
use crate::restrictions::types::{AllowConfig, MatchConfig, RestrictionConfig, RestrictionsRules};
use crate::somark::SoMark;
use crate::tunnel::client::{Client, ClientConfig, TlsClientConfig};
use crate::tunnel::downstream_listeners::{
    HttpProxyDownstreamListener, Socks5DownstreamListener, TcpDownstreamListener, UdpDownstreamListener,
};
use crate::tunnel::server::{Server, ServerConfig, TlsServerConfig};
use crate::tunnel::transport::{TransportAddr, TransportScheme};
use crate::tunnel::upstream_connectors::TcpUpstreamConnector;
use crate::tunnel::{LocalProtocol, RemoteAddr};
use bytes::BytesMut;
use futures_util::{Stream, StreamExt};
use hyper::http::HeaderValue;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::Regex;
use rstest::{fixture, rstest};
use scopeguard::defer;
use serial_test::serial;
use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::pin;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use url::Host;

/// Ports already handed out by [`free_port`] in this process. A port becomes free again as soon
/// as the probe socket is dropped, so without this two calls could hand out the same one.
static HANDED_OUT_PORTS: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

/// Reserve a loopback port that is free for both TCP and UDP.
///
/// Webtransport serves QUIC/UDP on the same port as the TCP listener, so a port free for only
/// one of the two would make its tests flaky. Both probe sockets are dropped before returning:
/// the port is picked, not held, and the caller binds it right after.
fn free_port() -> u16 {
    loop {
        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("Cannot bind a free TCP port");
        let port = tcp.local_addr().expect("Cannot read the bound TCP port").port();
        drop(tcp);

        if HANDED_OUT_PORTS.lock().unwrap().insert(port)
            && std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
        {
            return port;
        }
    }
}

/// A loopback address on a free port, with its host apart, as tunnel listeners take both.
fn free_addr() -> (SocketAddr, Host) {
    (
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, free_port())),
        Host::Ipv4(Ipv4Addr::LOCALHOST),
    )
}

#[fixture]
fn dns_resolver() -> DnsResolver {
    // Whichever provider the crate was built with, as only one of the two is compiled in.
    // Installing twice is expected across fixtures, hence the ignored result.
    #[cfg(feature = "aws-lc-rs")]
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[allow(deprecated)] // no post-quantum key exchange in ring, see ca_reloader
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();

    DnsResolver::new_from_urls(&[], None, SoMark::new(None), true).expect("Cannot create DNS resolver")
}

#[fixture]
fn server_no_tls(dns_resolver: DnsResolver) -> Server {
    let server_config = ServerConfig {
        socket_so_mark: SoMark::new(None),
        bind: free_addr().0,
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        timeout_connect: Duration::from_secs(10),
        websocket_mask_frame: false,
        tls: None,
        dns_resolver,
        restriction_config: None,
        http_proxy: None,
        remote_server_idle_timeout: Duration::from_secs(30),
        enable_webtransport: false,
    };
    Server::new(server_config, DefaultTokioExecutor::default())
}

/// Server serving webtransport over UDP, alongside websocket/http2 over TCP.
#[fixture]
fn server_webtransport(dns_resolver: DnsResolver) -> Server {
    let server_config = ServerConfig {
        socket_so_mark: SoMark::new(None),
        bind: free_addr().0,
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        timeout_connect: Duration::from_secs(10),
        websocket_mask_frame: false,
        tls: Some(TlsServerConfig {
            tls_certificate: parking_lot::Mutex::new(embedded_certificate::TLS_CERTIFICATE.0.clone()),
            tls_key: parking_lot::Mutex::new(embedded_certificate::TLS_CERTIFICATE.1.clone_key()),
            tls_client_ca_certificates: None,
            tls_certificate_path: None,
            tls_key_path: None,
            tls_client_ca_certs_path: None,
        }),
        dns_resolver,
        restriction_config: None,
        http_proxy: None,
        remote_server_idle_timeout: Duration::from_secs(30),
        enable_webtransport: true,
    };
    Server::new(server_config, DefaultTokioExecutor::default())
}

/// Not a fixture, as the port to dial is only known once the server fixture has picked one.
async fn client_webtransport(server_port: u16, dns_resolver: DnsResolver) -> Client {
    // The embedded certificate is self-signed with no SAN, so verification must be off.
    let tls_connector =
        crate::protocols::tls::tls_connector(false, TransportScheme::Wts.alpn_protocols(), true, None, None, None)
            .unwrap();
    let tls = TlsClientConfig {
        tls_sni_disabled: false,
        tls_sni_override: None,
        tls_verify_certificate: false,
        tls_connector: Arc::new(parking_lot::RwLock::new(tls_connector)),
        tls_certificate_path: None,
        tls_key_path: None,
    };

    let client_config = ClientConfig {
        remote_addr: TransportAddr::new(TransportScheme::Wts, Host::Ipv4(Ipv4Addr::LOCALHOST), server_port, Some(tls))
            .unwrap(),
        socket_so_mark: SoMark::new(None),
        http_upgrade_path_prefix: "wstunnel".to_string(),
        http_upgrade_credentials: None,
        http_headers: HashMap::new(),
        http_headers_file: None,
        http_header_host: HeaderValue::from_str(&format!("127.0.0.1:{server_port}")).unwrap(),
        timeout_connect: Duration::from_secs(10),
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        websocket_mask_frame: false,
        dns_resolver,
        http_proxy: None,
        webtransport: Some(Arc::new(
            crate::tunnel::transport::webtransport::WebTransportEndpoint::new(
                crate::protocols::tls::quic_client_config(false, None, None).unwrap(),
                SoMark::new(None),
                Some(Duration::from_secs(10)),
            )
            .unwrap(),
        )),
    };

    Client::new(
        client_config,
        1,
        Duration::from_secs(1),
        Duration::from_secs(1),
        DefaultTokioExecutor::default(),
    )
    .await
    .unwrap()
}

/// Not a fixture, as the port to dial is only known once the server fixture has picked one.
async fn client_ws(server_port: u16, dns_resolver: DnsResolver) -> Client {
    let client_config = ClientConfig {
        remote_addr: TransportAddr::new(TransportScheme::Ws, Host::Ipv4(Ipv4Addr::LOCALHOST), server_port, None)
            .unwrap(),
        socket_so_mark: SoMark::new(None),
        http_upgrade_path_prefix: "wstunnel".to_string(),
        http_upgrade_credentials: None,
        http_headers: HashMap::new(),
        http_headers_file: None,
        http_header_host: HeaderValue::from_str(&format!("127.0.0.1:{server_port}")).unwrap(),
        timeout_connect: Duration::from_secs(10),
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        websocket_mask_frame: false,
        dns_resolver,
        http_proxy: None,
        webtransport: None,
    };

    Client::new(
        client_config,
        1,
        Duration::from_secs(1),
        Duration::from_secs(1),
        DefaultTokioExecutor::default(),
    )
    .await
    .unwrap()
}

#[fixture]
fn no_restrictions() -> RestrictionsRules {
    pub fn default_host() -> Regex {
        Regex::new("^.*$").unwrap()
    }

    pub fn default_cidr() -> Vec<IpNet> {
        vec![IpNet::V4(Ipv4Net::default()), IpNet::V6(Ipv6Net::default())]
    }

    let tunnels = types::AllowConfig::Tunnel(types::AllowTunnelConfig {
        protocol: vec![],
        port: vec![],
        host: default_host(),
        cidr: default_cidr(),
    });
    let reverse_tunnel = AllowConfig::ReverseTunnel(types::AllowReverseTunnelConfig {
        protocol: vec![],
        port: vec![],
        port_mapping: Default::default(),
        cidr: default_cidr(),
        unix_path: default_host(),
    });

    RestrictionsRules {
        restrictions: vec![RestrictionConfig {
            name: "".to_string(),
            r#match: vec![MatchConfig::Any],
            allow: vec![tunnels, reverse_tunnel],
        }],
    }
}

#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_tcp_tunnel(server_no_tls: Server, no_restrictions: RestrictionsRules, dns_resolver: DnsResolver) {
    let (tunnel_listen, tunnel_host) = free_addr();
    let (endpoint_listen, endpoint_host) = free_addr();

    let server_port = server_no_tls.config.bind.port();
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client_ws = client_ws(server_port, dns_resolver.clone()).await;

    let server = TcpDownstreamListener::new(tunnel_listen, (endpoint_host, endpoint_listen.port()), false)
        .await
        .unwrap();
    tokio::spawn(async move {
        client_ws.run_tunnel(server).await.unwrap();
    });

    let mut tcp_listener = protocols::tcp::run_server(endpoint_listen, false).await.unwrap();
    let mut client = protocols::tcp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        SoMark::new(None),
        Duration::from_secs(10),
        &dns_resolver,
    )
    .await
    .unwrap();

    client.write_all(b"Hello").await.unwrap();
    let mut dd = tcp_listener.next().await.unwrap().unwrap();
    let mut buf = BytesMut::new();
    dd.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..5], b"Hello");
    buf.clear();

    dd.write_all(b"world!").await.unwrap();
    client.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..6], b"world!");
}

#[rstest]
#[case(TransportScheme::Ws)]
#[timeout(Duration::from_secs(15))]
#[tokio::test]
#[serial]
async fn test_reverse_tunnel_timeout_recovers(
    server_no_tls: Server,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
    #[case] scheme: TransportScheme,
) {
    let server_addr = server_no_tls.config.bind;
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    let proxy = TcpListener::bind(free_addr().0).await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();
    let proxy_h = tokio::spawn(async move {
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut connections = JoinSet::new();
        loop {
            let (mut downstream, _) = proxy.accept().await.unwrap();
            let attempts = attempts.clone();
            let events = events_tx.clone();
            connections.spawn(async move {
                let mut buf = [0; 4096];
                let len = downstream.read(&mut buf).await.unwrap();
                if len == 0 {
                    return; // Ignore unused connections from the client's pool.
                }
                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let mut upstream = TcpStream::connect(server_addr).await.unwrap();
                upstream.write_all(&buf[..len]).await.unwrap();
                events.send((attempt, "opened")).unwrap();
                if attempt == 2 {
                    // Silently stall the next pending request while keeping TCP open.
                    // Established sessions and later attempts still pass through normally.
                    while let Ok(len) = downstream.read(&mut buf).await {
                        if len == 0 {
                            break;
                        }
                    }
                } else {
                    let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                }
                drop(upstream);
                drop(downstream);
                let _ = events.send((attempt, "closed"));
            });
        }
    });
    defer! { proxy_h.abort(); };

    let client = client_ws(proxy_port, dns_resolver.clone()).await;
    let mut config = (*client.config).clone();
    drop(client);
    config.remote_addr = TransportAddr::new(scheme, Host::Ipv4(Ipv4Addr::LOCALHOST), proxy_port, None).unwrap();
    // Avoid unused pooled connections so every connection belongs to one attempt.
    let client = Client::new(
        config,
        0,
        Duration::from_secs(1),
        Duration::from_secs(1),
        DefaultTokioExecutor::default(),
    )
    .await
    .unwrap();
    let endpoint = TcpListener::bind(free_addr().0).await.unwrap();
    let (reverse_addr, reverse_host) = free_addr();
    let connector = TcpUpstreamConnector::new(
        Host::Ipv4(Ipv4Addr::LOCALHOST),
        endpoint.local_addr().unwrap().port(),
        SoMark::new(None),
        Duration::from_secs(1),
        dns_resolver,
    );
    let client_h = tokio::spawn(client.run_reverse_tunnel(
        RemoteAddr {
            protocol: LocalProtocol::ReverseTcp,
            host: reverse_host,
            port: reverse_addr.port(),
        },
        connector,
    ));
    defer! { client_h.abort(); };

    assert_eq!(events_rx.recv().await, Some((1, "opened")));
    // The proxy observes the request just before the server binds the reverse listener.
    let mut first = loop {
        match TcpStream::connect(reverse_addr).await {
            Ok(stream) => break stream,
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => panic!("Cannot connect to reverse listener: {err}"),
        }
    };
    let (mut first_endpoint, _) = endpoint.accept().await.unwrap();

    assert_eq!(events_rx.recv().await, Some((2, "opened")));
    // Expiry must close the old TCP connection, not just abandon the handshake future.
    assert_eq!(events_rx.recv().await, Some((2, "closed")));
    assert_eq!(events_rx.recv().await, Some((3, "opened")));
    // Also expire a healthy idle request, to exercise cleanup of the server's waiter.
    assert_eq!(events_rx.recv().await, Some((3, "closed")));
    assert_eq!(events_rx.recv().await, Some((4, "opened")));

    first.write_all(b"still alive").await.unwrap();
    let mut buf = [0; 11];
    first_endpoint.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"still alive");
    first_endpoint.write_all(b"still alive").await.unwrap();
    first.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"still alive");

    // An expired waiter must not consume the new application connection.
    let mut second = TcpStream::connect(reverse_addr).await.unwrap();
    let (mut second_endpoint, _) = endpoint.accept().await.unwrap();
    second.write_all(b"new session").await.unwrap();
    second_endpoint.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"new session");
}

#[rstest]
#[timeout(Duration::from_secs(5))]
#[tokio::test]
async fn test_reverse_tunnel_timeout_disabled(dns_resolver: DnsResolver) {
    let server = TcpListener::bind(free_addr().0).await.unwrap();
    let client = client_ws(server.local_addr().unwrap().port(), dns_resolver.clone()).await;
    let (reverse_addr, reverse_host) = free_addr();
    let connector = TcpUpstreamConnector::new(
        Host::Ipv4(Ipv4Addr::LOCALHOST),
        free_port(),
        SoMark::new(None),
        Duration::from_secs(1),
        dns_resolver,
    );
    let client_h = tokio::spawn(client.run_reverse_tunnel(
        RemoteAddr {
            protocol: LocalProtocol::ReverseTcp,
            host: reverse_host,
            port: reverse_addr.port(),
        },
        connector,
    ));
    defer! { client_h.abort(); };

    let (mut pending, _) = server.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(pending.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"GET "));
    // Zero means unlimited waiting, rather than an immediately expired attempt.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), pending.read_u8())
            .await
            .is_err()
    );
}

#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_udp_tunnel(server_no_tls: Server, no_restrictions: RestrictionsRules, dns_resolver: DnsResolver) {
    let (tunnel_listen, tunnel_host) = free_addr();
    let (endpoint_listen, endpoint_host) = free_addr();

    let server_port = server_no_tls.config.bind.port();
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client_ws = client_ws(server_port, dns_resolver.clone()).await;

    let server = UdpDownstreamListener::new(tunnel_listen, (endpoint_host, endpoint_listen.port()), None)
        .await
        .unwrap();
    tokio::spawn(async move {
        client_ws.run_tunnel(server).await.unwrap();
    });

    let udp_listener = protocols::udp::run_server(endpoint_listen, None, |_| Ok(()), |s| Ok(s.clone()))
        .await
        .unwrap();
    let mut client = protocols::udp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        Duration::from_secs(10),
        SoMark::new(None),
        &dns_resolver,
    )
    .await
    .unwrap();

    client.write_all(b"Hello").await.unwrap();
    pin!(udp_listener);
    let dd = udp_listener.next().await.unwrap().unwrap();
    pin!(dd);
    let mut buf = BytesMut::new();
    dd.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..5], b"Hello");
    buf.clear();

    dd.writer().write_all(b"world!").await.unwrap();
    client.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..6], b"world!");
}

#[rstest]
#[timeout(Duration::from_secs(15))]
#[tokio::test]
#[serial]
async fn test_tcp_tunnel_webtransport(
    server_webtransport: Server,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
) {
    let (tunnel_listen, tunnel_host) = free_addr();
    let (endpoint_listen, endpoint_host) = free_addr();

    let server_port = server_webtransport.config.bind.port();
    let server_h = tokio::spawn(server_webtransport.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client = client_webtransport(server_port, dns_resolver.clone()).await;

    let server = TcpDownstreamListener::new(tunnel_listen, (endpoint_host, endpoint_listen.port()), false)
        .await
        .unwrap();
    tokio::spawn(async move {
        client.run_tunnel(server).await.unwrap();
    });

    let mut tcp_listener = protocols::tcp::run_server(endpoint_listen, false).await.unwrap();
    let mut client = protocols::tcp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        SoMark::new(None),
        Duration::from_secs(10),
        &dns_resolver,
    )
    .await
    .unwrap();

    client.write_all(b"Hello").await.unwrap();
    let mut dd = tcp_listener.next().await.unwrap().unwrap();
    let mut buf = BytesMut::new();
    dd.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..5], b"Hello");
    buf.clear();

    dd.write_all(b"world!").await.unwrap();
    client.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..6], b"world!");
}

/// Read exactly one datagram from `reader`, while keeping `listener` polled.
///
/// The UDP server stream is what dispatches incoming datagrams to the streams it already handed
/// out (it peeks the sender, then notifies that peer), so a read that is not raced with a poll of
/// the listener would block forever on the second datagram. In production the listener is polled
/// by its own accept loop; a test that holds a single stream has to drive it by hand.
async fn read_one_datagram(
    listener: &mut (impl Stream<Item = std::io::Result<protocols::udp::UdpStream>> + Unpin),
    reader: &mut (impl AsyncReadExt + Unpin),
    buf: &mut BytesMut,
) {
    // Reserved up front: `read_buf` only grows a `BytesMut` by a small increment, and a UDP recv
    // truncates whatever does not fit, which would read as a boundary bug rather than a short buffer.
    buf.reserve(64 * 1024);
    tokio::select! {
        biased;
        res = reader.read_buf(buf) => { res.unwrap(); }
        next = listener.next() => panic!("unexpected second UDP connection: {:?}", next.map(|r| r.map(|_| ()))),
    }
}

#[rstest]
#[timeout(Duration::from_secs(15))]
#[tokio::test]
#[serial]
async fn test_udp_tunnel_webtransport(
    server_webtransport: Server,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
) {
    let (tunnel_listen, tunnel_host) = free_addr();
    let (endpoint_listen, endpoint_host) = free_addr();

    let server_port = server_webtransport.config.bind.port();
    let server_h = tokio::spawn(server_webtransport.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client = client_webtransport(server_port, dns_resolver.clone()).await;

    let server = UdpDownstreamListener::new(tunnel_listen, (endpoint_host, endpoint_listen.port()), None)
        .await
        .unwrap();
    tokio::spawn(async move {
        client.run_tunnel(server).await.unwrap();
    });

    let udp_listener = protocols::udp::run_server(endpoint_listen, None, |_| Ok(()), |s| Ok(s.clone()))
        .await
        .unwrap();
    let mut client = protocols::udp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        Duration::from_secs(10),
        SoMark::new(None),
        &dns_resolver,
    )
    .await
    .unwrap();

    client.write_all(b"Hello").await.unwrap();
    client.write_all(b"John").await.unwrap();
    client.flush().await.unwrap();
    pin!(udp_listener);
    let dd = udp_listener.next().await.unwrap().unwrap();
    pin!(dd);
    let mut buf = BytesMut::new();
    // Compared on the whole buffer, not a prefix: the two datagrams were sent back to back, so a
    // transport that lost their boundaries would hand over "HelloJohn" in one read, and a prefix
    // comparison would accept it here and only hang on the read that follows.
    read_one_datagram(&mut udp_listener, &mut dd, &mut buf).await;
    assert_eq!(&buf[..], b"Hello");
    buf.clear();
    read_one_datagram(&mut udp_listener, &mut dd, &mut buf).await;
    assert_eq!(&buf[..], b"John");
    buf.clear();

    dd.writer().write_all(b"world!").await.unwrap();
    client.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..], b"world!");
}

/// Perform a SOCKS5 no-auth greeting + CONNECT to `dst`, and return the reply code byte (0x00 =
/// success, non-zero = failure per RFC 1928). Drains the full reply, including the bound address.
async fn socks5_handshake_connect(
    stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin),
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> u8 {
    // Greeting: version 5, one method offered: no-auth (0x00).
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00], "server must select no-auth");

    // CONNECT (0x01) to an IPv4 destination.
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&dst_ip.octets());
    req.extend_from_slice(&dst_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    // Reply: VER REP RSV ATYP BND.ADDR BND.PORT.
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05, "reply must be SOCKS5");
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.unwrap();
            len[0] as usize
        }
        other => panic!("unexpected ATYP in reply: {other}"),
    };
    let mut rest = vec![0u8; addr_len + 2];
    stream.read_exact(&mut rest).await.unwrap();
    head[1]
}

#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_socks5_tunnel(server_no_tls: Server, no_restrictions: RestrictionsRules, dns_resolver: DnsResolver) {
    let (tunnel_listen, tunnel_host) = free_addr();
    let (endpoint_listen, _endpoint_host) = free_addr();

    let server_port = server_no_tls.config.bind.port();
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client_ws = client_ws(server_port, dns_resolver.clone()).await;

    let server = Socks5DownstreamListener::new(tunnel_listen, None, None).await.unwrap();
    tokio::spawn(async move {
        client_ws.run_tunnel(server).await.unwrap();
    });

    // Reachable endpoint: the wstunnel server must connect to it before the SOCKS5 reply is sent.
    let mut tcp_listener = protocols::tcp::run_server(endpoint_listen, false).await.unwrap();
    let mut client = protocols::tcp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        SoMark::new(None),
        Duration::from_secs(10),
        &dns_resolver,
    )
    .await
    .unwrap();

    let rep = socks5_handshake_connect(&mut client, Ipv4Addr::LOCALHOST, endpoint_listen.port()).await;
    assert_eq!(rep, 0x00, "reply must be success once the tunnel is established");

    client.write_all(b"Hello").await.unwrap();
    let mut dd = tcp_listener.next().await.unwrap().unwrap();
    let mut buf = BytesMut::new();
    dd.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..5], b"Hello");
    buf.clear();

    dd.write_all(b"world!").await.unwrap();
    client.read_buf(&mut buf).await.unwrap();
    assert_eq!(&buf[..6], b"world!");
}

#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_socks5_tunnel_unreachable_target_replies_error(
    server_no_tls: Server,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
) {
    let (tunnel_listen, tunnel_host) = free_addr();
    // A reserved-but-unbound port: the wstunnel server's connect to it is refused.
    let (dead_endpoint, _) = free_addr();

    let server_port = server_no_tls.config.bind.port();
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    let client_ws = client_ws(server_port, dns_resolver.clone()).await;

    let server = Socks5DownstreamListener::new(tunnel_listen, None, None).await.unwrap();
    tokio::spawn(async move {
        client_ws.run_tunnel(server).await.unwrap();
    });

    let mut client = protocols::tcp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        SoMark::new(None),
        Duration::from_secs(10),
        &dns_resolver,
    )
    .await
    .unwrap();

    // The target is unreachable, so the reply must report failure (not a premature success).
    let rep = socks5_handshake_connect(&mut client, Ipv4Addr::LOCALHOST, dead_endpoint.port()).await;
    assert_ne!(rep, 0x00, "reply must report failure when the target is unreachable");
    assert_eq!(rep, 0x01, "expected GeneralFailure reply code");
}

/// Log records captured through the `log` facade (tracing events are bridged to it),
/// so tests can assert on what was actually logged.
static CAPTURED_LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct CapturingLogger;

impl log::Log for CapturingLogger {
    fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        if let Ok(mut logs) = CAPTURED_LOGS.lock() {
            logs.push(format!("{} {}", record.level(), record.args()));
        }
    }

    fn flush(&self) {}
}

static CAPTURING_LOGGER: CapturingLogger = CapturingLogger;
static LOG_CAPTURE_INIT: std::sync::Once = std::sync::Once::new();

fn init_log_capture() {
    LOG_CAPTURE_INIT.call_once(|| {
        let _ = log::set_logger(&CAPTURING_LOGGER);
        log::set_max_level(log::LevelFilter::Trace);
    });
    CAPTURED_LOGS.lock().unwrap().clear();
}

/// Regression test for https://github.com/erebe/wstunnel/issues/562
///
/// With certificate verification enabled, a server presenting an untrusted (self-signed)
/// certificate made the client fail without logging anything: the connection pool retries
/// the connection and discards the handshake error. The rejection, with its reason, must
/// be logged on the client side.
#[rstest]
#[timeout(Duration::from_secs(30))]
#[tokio::test]
#[serial]
async fn test_tls_rejected_certificate_is_logged_on_client(
    server_webtransport: Server,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
) {
    use bb8::ManageConnection;

    init_log_capture();

    let server_port = server_webtransport.config.bind.port();
    let server_h = tokio::spawn(server_webtransport.serve(no_restrictions));
    defer! { server_h.abort(); };

    // The server fixture serves TLS with the embedded self-signed certificate, which a
    // verifying client must reject (unknown CA).
    let tls_connector =
        crate::protocols::tls::tls_connector(true, TransportScheme::Wss.alpn_protocols(), true, None, None, None)
            .unwrap();
    let tls = TlsClientConfig {
        tls_sni_disabled: false,
        tls_sni_override: None,
        tls_verify_certificate: true,
        tls_connector: Arc::new(parking_lot::RwLock::new(tls_connector)),
        tls_certificate_path: None,
        tls_key_path: None,
    };
    let client_config = ClientConfig {
        remote_addr: TransportAddr::new(TransportScheme::Wss, Host::Ipv4(Ipv4Addr::LOCALHOST), server_port, Some(tls))
            .unwrap(),
        socket_so_mark: SoMark::new(None),
        http_upgrade_path_prefix: "wstunnel".to_string(),
        http_upgrade_credentials: None,
        http_headers: HashMap::new(),
        http_headers_file: None,
        http_header_host: HeaderValue::from_str(&format!("127.0.0.1:{server_port}")).unwrap(),
        timeout_connect: Duration::from_secs(10),
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        websocket_mask_frame: false,
        dns_resolver,
        http_proxy: None,
        webtransport: None,
    };

    let manager = crate::tunnel::client::connection_pool::L4StreamManager::new(Arc::new(client_config));
    let err = match manager.connect().await {
        Ok(_) => panic!("the client must reject the server's self-signed certificate"),
        Err(err) => err,
    };

    assert!(
        format!("{err:?}").contains("UnknownIssuer"),
        "the handshake error should name the certificate rejection reason, got: {err:?}"
    );

    let logs = CAPTURED_LOGS.lock().unwrap().join("\n");
    assert!(
        logs.lines()
            .any(|line| line.contains("TLS handshake") && line.contains("UnknownIssuer")),
        "the certificate rejection should be logged on the client, captured logs:\n{logs}"
    );
}

/// Helper: build a WS client with custom retry backoff and min-idle settings.
async fn client_ws_with_backoff(
    server_port: u16,
    connection_min_idle: u32,
    connection_retry_max_backoff: Duration,
    dns_resolver: DnsResolver,
) -> Client {
    let client_config = ClientConfig {
        remote_addr: TransportAddr::new(TransportScheme::Ws, Host::Ipv4(Ipv4Addr::LOCALHOST), server_port, None)
            .unwrap(),
        socket_so_mark: SoMark::new(None),
        http_upgrade_path_prefix: "wstunnel".to_string(),
        http_upgrade_credentials: None,
        http_headers: HashMap::new(),
        http_headers_file: None,
        http_header_host: HeaderValue::from_str(&format!("127.0.0.1:{server_port}")).unwrap(),
        timeout_connect: Duration::from_secs(10),
        websocket_ping_frequency: Some(Duration::from_secs(10)),
        websocket_mask_frame: false,
        dns_resolver,
        http_proxy: None,
        webtransport: None,
    };

    Client::new(
        client_config,
        connection_min_idle,
        connection_retry_max_backoff,
        Duration::from_secs(1),
        DefaultTokioExecutor::default(),
    )
    .await
    .unwrap()
}

/// Regression test for https://github.com/erebe/wstunnel/issues/569
///
/// When the upstream server is unreachable and a local HTTP CONNECT proxy client writes
/// initial bytes (e.g. a TLS ClientHello) and then closes its socket, wstunnel must cancel
/// the pending upstream connect and close the local socket promptly instead of holding it
/// in CLOSE-WAIT for the full `connection_retry_max_backoff`.
#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_http_proxy_closes_local_socket_when_peer_closes_during_upstream_retry(dns_resolver: DnsResolver) {
    let (proxy_listen, proxy_host) = free_addr();
    // Unbound port: dialing the upstream server fails and the pool keeps retrying.
    let unreachable_server_port = free_port();

    let client_ws =
        client_ws_with_backoff(unreachable_server_port, 0, Duration::from_secs(30), dns_resolver.clone()).await;
    let proxy = HttpProxyDownstreamListener::new(proxy_listen, None, None, false)
        .await
        .unwrap();
    let tunnel_h = tokio::spawn(async move {
        let _ = client_ws.run_tunnel(proxy).await;
    });
    defer! { tunnel_h.abort(); };

    let mut local_client = protocols::tcp::connect(
        &proxy_host,
        proxy_listen.port(),
        SoMark::new(None),
        Duration::from_secs(5),
        &dns_resolver,
    )
    .await
    .unwrap();

    // Perform HTTP CONNECT handshake and wait for the 200 response.
    local_client
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    while !resp.ends_with(b"\r\n\r\n") {
        resp.push(local_client.read_u8().await.unwrap());
    }
    assert!(
        resp.starts_with(b"HTTP/1.1 200"),
        "expected HTTP 200 from proxy, got: {:?}",
        String::from_utf8_lossy(&resp)
    );

    // Write payload (mimicking a TLS ClientHello left in Recv-Q) and then close our write half
    // (sending FIN) as a timed-out client does.
    let client_hello = vec![0x16u8; 1570];
    local_client.write_all(&client_hello).await.unwrap();
    local_client.shutdown().await.unwrap();

    // wstunnel must detect the peer's FIN and close its end promptly, well before the 30s backoff.
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), local_client.read(&mut buf))
        .await
        .expect("local socket stayed open (CLOSE-WAIT) instead of closing when local peer closed");
    assert_eq!(read_res.unwrap(), 0, "expected EOF from wstunnel closing local socket");
}

/// Regression test for https://github.com/erebe/wstunnel/issues/569
///
/// Same prompt-cancellation guarantee for plain TCP `--local-to-remote` when the local peer
/// disconnects before sending any bytes while upstream is unreachable.
#[rstest]
#[timeout(Duration::from_secs(10))]
#[tokio::test]
#[serial]
async fn test_tcp_tunnel_closes_local_socket_when_peer_closes_during_upstream_retry(dns_resolver: DnsResolver) {
    let (tunnel_listen, tunnel_host) = free_addr();
    let (endpoint_listen, endpoint_host) = free_addr();
    let unreachable_server_port = free_port();

    let client_ws =
        client_ws_with_backoff(unreachable_server_port, 0, Duration::from_secs(30), dns_resolver.clone()).await;
    let listener = TcpDownstreamListener::new(tunnel_listen, (endpoint_host, endpoint_listen.port()), false)
        .await
        .unwrap();
    let tunnel_h = tokio::spawn(async move {
        let _ = client_ws.run_tunnel(listener).await;
    });
    defer! { tunnel_h.abort(); };

    let mut local_client = protocols::tcp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        SoMark::new(None),
        Duration::from_secs(5),
        &dns_resolver,
    )
    .await
    .unwrap();
    local_client.shutdown().await.unwrap();

    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), local_client.read(&mut buf))
        .await
        .expect("local TCP socket stayed open (CLOSE-WAIT) instead of closing when local peer closed");
    assert_eq!(read_res.unwrap(), 0, "expected EOF from wstunnel closing local socket");
}

/// Ensures that bytes written by a local TCP client while wstunnel is still establishing the
/// upstream tunnel are preserved and delivered intact once the upstream becomes available.
#[rstest]
#[timeout(Duration::from_secs(15))]
#[tokio::test]
#[serial]
async fn test_tcp_tunnel_preserves_early_client_bytes_written_before_upstream_connects(
    server_no_tls: Server,
    no_restrictions: RestrictionsRules,
    dns_resolver: DnsResolver,
) {
    let (tunnel_listen, tunnel_host) = free_addr();
    let (endpoint_listen, endpoint_host) = free_addr();
    let server_port = server_no_tls.config.bind.port();
    let server_h = tokio::spawn(server_no_tls.serve(no_restrictions));
    defer! { server_h.abort(); };

    // A tiny TCP forwarder that pauses briefly before connecting to the real wstunnel server,
    // guaranteeing the local client's initial bytes arrive while `connect_to_server` is pending.
    let delayed_proxy = TcpListener::bind(free_addr().0).await.unwrap();
    let delayed_proxy_port = delayed_proxy.local_addr().unwrap().port();
    let forwarder_h = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = delayed_proxy.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Ok(mut outbound) = TcpStream::connect((Ipv4Addr::LOCALHOST, server_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    defer! { forwarder_h.abort(); };

    let client_ws = client_ws_with_backoff(delayed_proxy_port, 0, Duration::from_secs(5), dns_resolver.clone()).await;
    let listener = TcpDownstreamListener::new(tunnel_listen, (endpoint_host, endpoint_listen.port()), false)
        .await
        .unwrap();
    let tunnel_h = tokio::spawn(async move {
        let _ = client_ws.run_tunnel(listener).await;
    });
    defer! { tunnel_h.abort(); };

    let mut tcp_listener = protocols::tcp::run_server(endpoint_listen, false).await.unwrap();
    let mut local_client = protocols::tcp::connect(
        &tunnel_host,
        tunnel_listen.port(),
        SoMark::new(None),
        Duration::from_secs(5),
        &dns_resolver,
    )
    .await
    .unwrap();

    let early_payload: Vec<u8> = (0..1570).map(|i| (i % 251) as u8).collect();
    local_client.write_all(&early_payload).await.unwrap();

    let mut endpoint = tcp_listener.next().await.unwrap().unwrap();
    let mut received = vec![0u8; early_payload.len()];
    endpoint.read_exact(&mut received).await.unwrap();
    assert_eq!(
        received, early_payload,
        "early bytes written before upstream connected must arrive intact"
    );

    // Verify subsequent bidirectional traffic still flows after the prefetched buffer drains.
    local_client.write_all(b"after-connect").await.unwrap();
    let mut tail = [0u8; 13];
    endpoint.read_exact(&mut tail).await.unwrap();
    assert_eq!(&tail, b"after-connect");

    endpoint.write_all(b"reply-ok").await.unwrap();
    let mut reply = [0u8; 8];
    local_client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply-ok");
}
