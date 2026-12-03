use anyhow::{Context, anyhow, bail, ensure};
use http_auth::{PasswordClient, PasswordParams};
use std::sync::LazyLock;
use std::{io, vec};
use tokio::task::JoinSet;

use log::warn;
use socket2::{SockRef, TcpKeepalive};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::protocols::dns::DnsResolver;
use crate::somark::SoMark;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_stream::wrappers::TcpListenerStream;
use tracing::log::info;
use tracing::{debug, instrument};
use url::{Host, Url};

pub fn configure_socket(socket: SockRef, so_mark: SoMark) -> Result<(), anyhow::Error> {
    socket
        .set_tcp_nodelay(true)
        .with_context(|| format!("cannot set no_delay on socket: {:?}", io::Error::last_os_error()))?;

    #[cfg(not(any(target_os = "windows", target_os = "openbsd")))]
    let tcp_keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);

    #[cfg(target_os = "windows")]
    let tcp_keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));

    #[cfg(target_os = "openbsd")]
    let tcp_keepalive = TcpKeepalive::new().with_time(Duration::from_secs(60));

    socket
        .set_tcp_keepalive(&tcp_keepalive)
        .with_context(|| format!("cannot set tcp_keepalive on socket: {:?}", io::Error::last_os_error()))?;

    so_mark.set_mark(socket).context("cannot set SO_MARK on socket")?;

    Ok(())
}

pub async fn connect(
    host: &Host<String>,
    port: u16,
    so_mark: SoMark,
    connect_timeout: Duration,
    dns_resolver: &DnsResolver,
) -> Result<TcpStream, anyhow::Error> {
    info!("Opening TCP connection to {host}:{port}");

    let socket_addrs: Vec<SocketAddr> = match host {
        Host::Domain(domain) => dns_resolver
            .lookup_host(domain.as_str(), port)
            .await
            .with_context(|| format!("cannot resolve domain: {domain}"))?,
        Host::Ipv4(ip) => vec![SocketAddr::V4(SocketAddrV4::new(*ip, port))],
        Host::Ipv6(ip) => vec![SocketAddr::V6(SocketAddrV6::new(*ip, port, 0, 0))],
    };

    let mut cnx = None;
    let mut last_err = None;
    let mut join_set = JoinSet::new();

    for (ix, addr) in socket_addrs.into_iter().enumerate() {
        let socket = match &addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        };
        let socket = match socket {
            Ok(s) => s,
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        };
        configure_socket(socket2::SockRef::from(&socket), so_mark)?;

        // Spawn the connection attempt in the join set.
        // We include a delay of ix * 250 milliseconds, as per RFC8305.
        // See https://datatracker.ietf.org/doc/html/rfc8305#section-5
        let fut = async move {
            if ix > 0 {
                sleep(Duration::from_millis(250 * ix as u64)).await;
            }
            debug!("Connecting to {}", addr);
            match timeout(connect_timeout, socket.connect(addr)).await {
                Ok(Ok(s)) => Ok(Ok(s)),
                Ok(Err(e)) => Ok(Err((addr, e))),
                Err(e) => Err((addr, e)),
            }
        };
        join_set.spawn(fut);
    }

    // Wait for the next future that finishes in the join set, until we got one
    // that resulted in a successful connection.
    // If cnx is no longer None, we exit the loop, since this means that we got
    // a successful connection.
    while let (None, Some(res)) = (&cnx, join_set.join_next().await) {
        match res? {
            Ok(Ok(stream)) => {
                // We've got a successful connection, so we can abort all other
                // ongoing attempts.
                join_set.abort_all();

                debug!(
                    "Connected to tcp endpoint {}, aborted all other connection attempts",
                    stream.peer_addr()?
                );
                cnx = Some(stream);
            }
            Ok(Err((addr, err))) => {
                debug!("Cannot connect to tcp endpoint {addr} reason {err}");
                last_err = Some(err);
            }
            Err((addr, _)) => {
                warn!(
                    "Cannot connect to tcp endpoint {addr} due to timeout of {}s elapsed",
                    connect_timeout.as_secs()
                );
            }
        }
    }

    cnx.ok_or_else(|| anyhow!("Cannot connect to tcp endpoint {host}:{port} reason {last_err:?}"))
}

#[instrument(level = "info", name = "http_proxy", skip_all)]
pub async fn connect_with_http_proxy(
    proxy: &Url,
    host: &Host<String>,
    port: u16,
    so_mark: SoMark,
    connect_timeout: Duration,
    dns_resolver: &DnsResolver,
) -> Result<TcpStream, anyhow::Error> {
    let proxy_host = proxy.host().context("Cannot parse proxy host")?.to_owned();
    let proxy_port = proxy.port_or_known_default().unwrap_or(80);
    let open_proxy = || connect(&proxy_host, proxy_port, so_mark, connect_timeout, dns_resolver);
    let authority = format!("{host}:{port}");

    info!("Connecting to http proxy {}:{}", proxy_host, proxy_port);
    let mut socket = open_proxy().await?;
    debug!("Connected to http proxy {}", socket.peer_addr()?);

    let mut auth = None;
    let mut stale_retry = false;
    let mut reused = false;
    let mut head = Vec::new();
    loop {
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(auth) = &mut auth {
            let authorization = proxy_authorization(auth, proxy, &authority)?;
            request.push_str("Proxy-Authorization: ");
            request.push_str(&authorization);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");

        let exchange = timeout(connect_timeout, async {
            socket
                .write_all(request.as_bytes())
                .await
                .context("Cannot write HTTP proxy CONNECT")?;
            loop {
                read_proxy_head(&mut socket, &mut head)
                    .await
                    .context("Cannot read HTTP proxy response")?;
                let mut headers = [httparse::EMPTY_HEADER; 128];
                let mut response = httparse::Response::new(&mut headers);
                ensure!(response.parse(&head)?.is_complete(), "Incomplete HTTP proxy response");
                match response.code.context("Missing HTTP proxy status")? {
                    status @ 100..=199 if status != 101 => continue,
                    200..=299 => return Ok(None),
                    407 if !stale_retry => {
                        let next_auth = proxy_authentication(response.headers, auth.as_ref())?;
                        return Ok(Some((next_auth, reusable_proxy_body_length(&response))));
                    }
                    407 => bail!("HTTP proxy rejected authentication"),
                    status => bail!("HTTP proxy CONNECT returned status {status}"),
                }
            }
        })
        .await
        .context("HTTP proxy CONNECT timed out")?;
        if reused
            && exchange
                .as_ref()
                .err()
                .and_then(|err| err.downcast_ref::<io::Error>())
                .is_some_and(|err| {
                    matches!(
                        err.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::NotConnected
                    )
                })
        {
            // The proxy may close the connection after delivering the 407 body.
            drop(socket);
            socket = open_proxy().await?;
            reused = false;
            continue;
        }
        let Some((next_auth, body_length)) = exchange? else {
            info!("Http proxy accepted connection to remote host {}:{}", host, port);
            return Ok(socket);
        };

        stale_retry = auth.replace(next_auth).is_some();
        reused = false;
        if let Some(length) = body_length {
            let drained = timeout(
                connect_timeout,
                tokio::io::copy(&mut (&mut socket).take(length), &mut tokio::io::sink()),
            )
            .await;
            reused = matches!(drained, Ok(Ok(n)) if n == length)
                && socket
                    .try_read(&mut [0])
                    .is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock);
        }
        if !reused {
            drop(socket);
            socket = open_proxy().await?;
        }
    }
}

const MAX_PROXY_RESPONSE_SIZE: usize = 50 * 1024;

async fn read_proxy_head(socket: &mut TcpStream, head: &mut Vec<u8>) -> io::Result<()> {
    head.clear();
    let mut buffer = [0; 1024];
    while head.len() < MAX_PROXY_RESPONSE_SIZE {
        // Peek so bytes following the CONNECT headers stay in the returned socket.
        let limit = buffer.len().min(MAX_PROXY_RESPONSE_SIZE - head.len());
        let count = socket.peek(&mut buffer[..limit]).await?;
        if count == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "HTTP proxy closed the connection"));
        }
        let previous_len = head.len();
        let scan_start = previous_len.saturating_sub(3);
        head.extend_from_slice(&buffer[..count]);
        let end = head[scan_start..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|offset| scan_start + offset + 4);
        head.truncate(end.unwrap_or(head.len()));
        socket.read_exact(&mut buffer[..head.len() - previous_len]).await?;
        if end.is_some() {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTP proxy response headers are too large",
    ))
}

fn reusable_proxy_body_length(response: &httparse::Response<'_, '_>) -> Option<u64> {
    let mut keep_alive = response.version == Some(1);
    let mut length = None;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("connection") || header.name.eq_ignore_ascii_case("proxy-connection") {
            for token in std::str::from_utf8(header.value).ok()?.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    return None;
                }
                keep_alive |= token.eq_ignore_ascii_case("keep-alive");
            }
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        } else if header.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !header.value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            length = Some(std::str::from_utf8(header.value).ok()?.parse().ok()?);
        }
    }
    length.filter(|&length| keep_alive && length <= MAX_PROXY_RESPONSE_SIZE as u64)
}

fn proxy_authentication(
    headers: &[httparse::Header<'_>],
    previous: Option<&PasswordClient>,
) -> anyhow::Result<PasswordClient> {
    let challenges = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("proxy-authenticate"))
        .flat_map(|header| proxy_challenges(header.value));
    let mut basic = None;
    for challenge in challenges {
        let Some((scheme, parameters)) = challenge.split_once(' ') else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case("Digest") && !scheme.eq_ignore_ascii_case("Basic") {
            continue;
        }
        // http-auth expects exactly one space between the scheme and its parameters.
        let challenge = format!("{scheme} {}", parameters.trim_start_matches(' '));
        match PasswordClient::try_from(challenge.as_str()) {
            Ok(PasswordClient::Digest(next))
                if previous.is_none()
                    || matches!(previous, Some(PasswordClient::Digest(old)) if next.stale() && next.nonce() != old.nonce()) =>
            {
                return Ok(PasswordClient::Digest(next));
            }
            Ok(auth @ PasswordClient::Basic(_)) if previous.is_none() && basic.is_none() => basic = Some(auth),
            _ => {}
        }
    }
    basic.context(if previous.is_some() {
        "HTTP proxy rejected authentication"
    } else {
        "HTTP proxy did not offer supported authentication"
    })
}

fn proxy_challenges(field: &[u8]) -> impl Iterator<Item = &str> {
    // Skip quoted strings and comma runs followed by a parameter name and '='.
    // This also lets us skip token68 challenges, which http-auth cannot parse.
    static SEPARATOR: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(r#"(?-u:"(?:[^"\\]|\\.)*"|(?:,[ \t]*)+(?:[!#$%&'*+.^_`|~0-9A-Za-z-]+[ \t]*=)?)"#)
            .unwrap()
    });
    let mut start = 0;
    SEPARATOR
        .find_iter(field)
        .filter_map(|m| (m.as_bytes().starts_with(b",") && !m.as_bytes().ends_with(b"=")).then_some(m.range()))
        .chain(std::iter::once(field.len()..field.len()))
        .filter_map(move |boundary| {
            let challenge = &field[start..boundary.start];
            start = boundary.end;
            std::str::from_utf8(challenge).ok().map(str::trim)
        })
}

fn proxy_authorization(auth: &mut PasswordClient, proxy: &Url, authority: &str) -> anyhow::Result<String> {
    ensure!(
        !proxy.username().is_empty() || proxy.password().is_some(),
        "HTTP proxy requires credentials"
    );
    let username =
        urlencoding::decode(proxy.username()).map_err(|_| anyhow!("Invalid HTTP proxy username encoding"))?;
    let password = urlencoding::decode(proxy.password().unwrap_or_default())
        .map_err(|_| anyhow!("Invalid HTTP proxy password encoding"))?;
    auth.respond(&PasswordParams {
        username: &username,
        password: &password,
        method: "CONNECT",
        uri: authority,
        body: Some(&[]),
    })
    .map_err(|_| anyhow!("Cannot generate HTTP proxy authorization"))
}

/// Size of the listen queue for incoming connections.
/// The OS default (128 on Linux) is too small for a reverse tunnel: a burst of visitors fills it
/// faster than connections are handed over to the client, and the kernel then silently drops SYNs.
/// Clients only notice that after seconds of SYN retransmission, which looks like a hang.
const LISTEN_BACKLOG: u32 = 1024;

#[cfg_attr(not(target_os = "linux"), expect(unused_variables))]
pub async fn run_server(bind: SocketAddr, ip_transparent: bool) -> Result<TcpListenerStream, anyhow::Error> {
    let socket = if bind.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .with_context(|| format!("Cannot create TCP socket {bind:?}"))?;
    // std::net::TcpListener::bind sets it too, so this keeps the previous behaviour
    socket
        .set_reuseaddr(true)
        .with_context(|| format!("Cannot set SO_REUSEADDR on {bind:?}"))?;
    socket
        .bind(bind)
        .with_context(|| format!("Cannot bind TCP server {bind:?}"))?;
    let listener = socket
        .listen(LISTEN_BACKLOG)
        .with_context(|| format!("Cannot create TCP server {bind:?}"))?;

    info!("Starting TCP server listening cnx on {}", listener.local_addr().unwrap_or(bind));

    #[cfg(target_os = "linux")]
    if ip_transparent {
        info!("TCP server listening in TProxy mode");
        socket2::SockRef::from(&listener).set_ip_transparent_v4(ip_transparent)?;
    }

    Ok(TcpListenerStream::new(listener))
}

#[cfg(test)]
mod proxy_auth_tests {
    use super::*;

    #[test]
    fn digest_proxy_auth_uses_connect_authority_and_defaults_to_md5() {
        let challenge = r#"Digest realm="Organization Proxy", nonce="nonce", qop="auth", stale=false"#;
        let challenges = [
            b"Basic realm=\"proxy\", Negotiate YIIB==, Other realm=\"\xff\", ".as_slice(),
            challenge.as_bytes(),
        ]
        .concat();
        let headers = [httparse::Header {
            name: "Proxy-Authenticate",
            value: &challenges,
        }];
        let proxy = Url::parse("http://test%2Duser:test%40password@proxy.example").unwrap();
        let mut auth = proxy_authentication(&headers, None).unwrap();
        let authorization = proxy_authorization(&mut auth, &proxy, "[::1]:443").unwrap();

        let response = http_auth::parse_challenges(&authorization).unwrap();
        assert_eq!(response[0].scheme, "Digest");
        let cnonce = response[0].params.iter().find(|(k, _)| *k == "cnonce").unwrap().1;
        let challenge = http_auth::parse_challenges(challenge).unwrap();
        let mut expected = http_auth::DigestClient::try_from(&challenge[0]).unwrap();
        assert_eq!(expected.algorithm(), http_auth::digest::Algorithm::Md5);
        let expected = expected
            .respond_with_testing_cnonce(
                &http_auth::PasswordParams {
                    username: "test-user",
                    password: "test@password",
                    uri: "[::1]:443",
                    method: "CONNECT",
                    body: None,
                },
                cnonce.as_escaped(),
            )
            .unwrap();
        assert_eq!(authorization, expected);
    }

    #[test]
    fn digest_proxy_auth_retries_only_with_a_new_stale_nonce() {
        let select = |value: &[u8], previous: Option<&http_auth::PasswordClient>| {
            proxy_authentication(
                &[httparse::Header {
                    name: "Proxy-Authenticate",
                    value,
                }],
                previous,
            )
        };
        let auth = select(br#"Digest realm="proxy", nonce="old""#, None).unwrap();
        assert!(
            select(
                br#"Digest realm="proxy", nonce="old", Digest  realm="proxy",, nonce="new", stale=true"#,
                Some(&auth)
            )
            .is_ok()
        );
        assert!(select(br#"Digest realm="proxy", nonce="old", stale=true"#, Some(&auth)).is_err());
        assert!(select(br#"Digest realm="proxy", nonce="new", stale=false"#, Some(&auth)).is_err());
        assert!(select(br#"Basic realm="proxy""#, Some(&auth)).is_err());
    }
}

// there is no docker on OpenBSD
#[cfg(all(test, not(target_os = "openbsd")))]
mod tests {
    use super::*;
    use futures_util::pin_mut;
    use std::borrow::Cow;
    use std::net::IpAddr;
    use testcontainers::core::WaitFor;
    use testcontainers::runners::AsyncRunner;
    use testcontainers::{ContainerAsync, Image, ImageExt};
    use tokio::net::TcpListener;

    #[derive(Debug, Clone, Default)]
    pub struct MitmProxy;

    impl Image for MitmProxy {
        fn name(&self) -> &str {
            "mitmproxy/mitmproxy"
        }

        fn tag(&self) -> &str {
            "12.2.3"
        }

        fn ready_conditions(&self) -> Vec<WaitFor> {
            vec![WaitFor::Duration {
                length: Duration::from_secs(5),
            }]
        }

        fn cmd(&self) -> impl IntoIterator<Item = impl Into<Cow<'_, str>>> {
            ["mitmdump"]
        }
    }

    #[tokio::test]
    async fn test_proxy_connection() {
        let (network_name, host) = if cfg!(not(target_os = "macos")) {
            ("host", "127.0.0.1".parse::<IpAddr>().unwrap())
        } else {
            let host = get_if_addrs::get_if_addrs()
                .unwrap()
                .into_iter()
                .map(|iface| iface.addr.ip())
                .find(|ip| ip.is_ipv4() && !ip.is_loopback())
                .unwrap();
            ("wstunnel_test_proxy_connection", host)
        };

        let mitm_proxy: ContainerAsync<MitmProxy> = MitmProxy.with_network(network_name).start().await.unwrap();

        let proxy_port = match network_name {
            "host" => 8080,
            _ => mitm_proxy.get_host_port_ipv4(8080).await.unwrap(),
        };

        // bind to a dynamic port - avoid conflicts
        let server = TcpListener::bind((host, 0)).await.unwrap();
        let server_port = server.local_addr().unwrap().port();

        let mut client = connect_with_http_proxy(
            &Url::parse(&format!("http://127.0.0.1:{proxy_port}")).unwrap(),
            &Host::Domain(host.to_string()),
            server_port,
            SoMark::new(None),
            Duration::from_secs(1),
            &DnsResolver::System,
        )
        .await
        .unwrap();

        client.write_all(b"GET / HTTP/1.1\r\n\r\n".as_slice()).await.unwrap();
        let client_srv = server.accept().await.unwrap().0;
        pin_mut!(client_srv);

        let mut buf = [0u8; 25];
        let ret = client_srv.read(&mut buf).await;
        assert!(matches!(ret, Ok(18)));
        client_srv.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();

        client_srv.get_mut().shutdown().await.unwrap();
        let _ = client.read(&mut buf).await.unwrap();
        assert!(buf.starts_with(b"HTTP/1.1 200 OK\r\n\r\n"));
    }
}
