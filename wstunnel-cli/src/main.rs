use clap::Parser;
use std::io;
use std::str::FromStr;
use std::time::Duration;
use tracing::warn;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::Directive;
use wstunnel::LocalProtocol;
use wstunnel::config::{ClientCreationRequest, ServerCreationRequest};
use wstunnel::executor::DefaultTokioExecutor;
use wstunnel::tunnel::ca_reloader::SystemCaReloader;
use wstunnel::{run_client_with_websocket_handshake_timeout, run_server};

#[cfg(feature = "jemalloc")]
use tikv_jemallocator::Jemalloc;

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Use Websocket or HTTP2 protocol to tunnel {TCP,UDP} traffic
/// wsTunnelClient <---> wsTunnelServer <---> RemoteHost
#[derive(clap::Parser, Debug)]
#[command(author, version, about, verbatim_doc_comment, long_about = None)]
pub struct Wstunnel {
    #[command(subcommand)]
    commands: Commands,

    /// Disable color output in logs
    #[arg(long, global = true, verbatim_doc_comment, env = "NO_COLOR")]
    no_color: bool,

    /// Control the number of threads that will be used.
    /// By default, it is equal the number of cpus
    #[arg(
        long,
        global = true,
        value_name = "INT",
        verbatim_doc_comment,
        env = "TOKIO_WORKER_THREADS"
    )]
    nb_worker_threads: Option<u32>,

    /// Control the log verbosity. i.e: TRACE, DEBUG, INFO, WARN, ERROR, OFF
    /// for more details: https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html#example-syntax
    #[arg(
        long,
        global = true,
        value_name = "LOG_LEVEL",
        verbatim_doc_comment,
        env = "RUST_LOG",
        default_value = "INFO"
    )]
    log_lvl: String,
}

#[derive(clap::Subcommand, Debug)]
pub enum Commands {
    Client {
        #[command(flatten)]
        args: Box<ClientCreationRequest>,

        /// Time allowed for a forward WS/WSS handshake after obtaining a connection from the pool.
        /// Set to zero to disable. Reverse tunnels have their own timeout.
        #[arg(
            long,
            value_name = "DURATION(s|m|h)",
            default_value = "30s",
            value_parser = parse_handshake_timeout,
            verbatim_doc_comment
        )]
        websocket_handshake_timeout: Duration,
    },
    Server(Box<ServerCreationRequest>),
}

fn parse_handshake_timeout(value: &str) -> Result<Duration, &'static str> {
    let (digits, scale) = if let Some(hours) = value.strip_suffix('h') {
        (hours, 3600)
    } else if let Some(minutes) = value.strip_suffix('m') {
        (minutes, 60)
    } else {
        (value.strip_suffix('s').unwrap_or(value), 1)
    };
    let seconds = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .ok_or("expected a whole number of seconds, minutes (m), or hours (h)")?;
    let timeout = Duration::from_secs(seconds);
    if std::time::Instant::now().checked_add(timeout).is_none() {
        return Err("WebSocket handshake timeout is too large");
    }
    Ok(timeout)
}

fn main() -> anyhow::Result<()> {
    let args = Wstunnel::parse();

    // Setup logging
    let mut env_filter = EnvFilter::builder().parse(&args.log_lvl).expect("Invalid log level");
    if !(args.log_lvl.contains("h2::") || args.log_lvl.contains("h2=")) {
        env_filter = env_filter.add_directive(Directive::from_str("h2::codec=off").expect("Invalid log directive"));
    }
    let logger = tracing_subscriber::fmt()
        .with_ansi(!args.no_color)
        .with_env_filter(env_filter);

    // stdio tunnel capture stdio, so need to log into stderr
    if let Commands::Client { args, .. } = &args.commands {
        if args
            .local_to_remote
            .iter()
            .filter(|x| matches!(x.local_protocol, LocalProtocol::Stdio { .. }))
            .count()
            > 0
        {
            logger.with_writer(io::stderr).init();
        } else {
            logger.init()
        }
    } else {
        logger.init();
    };
    if let Err(err) = fdlimit::raise_fd_limit() {
        warn!("Failed to set soft file limit to hard file limit: {}", err)
    }

    // Build the Tokio runtime
    let mut builder = match args.nb_worker_threads {
        Some(1) => tokio::runtime::Builder::new_current_thread(),
        Some(n) => {
            let mut b = tokio::runtime::Builder::new_multi_thread();
            b.worker_threads(n as usize);
            b
        }
        None => tokio::runtime::Builder::new_multi_thread(),
    };
    let rt = builder.enable_all().build()?;

    rt.block_on(async move {
        // Start system CA reloader
        SystemCaReloader::start(None);

        let run = async {
            match args.commands {
                Commands::Client {
                    args,
                    websocket_handshake_timeout,
                } => {
                    run_client_with_websocket_handshake_timeout(
                        *args,
                        DefaultTokioExecutor::default(),
                        websocket_handshake_timeout,
                    )
                    .await
                    .unwrap_or_else(|err| {
                        panic!("Cannot start wstunnel client: {err:?}");
                    });
                }
                Commands::Server(args) => {
                    run_server(*args, DefaultTokioExecutor::default())
                        .await
                        .unwrap_or_else(|err| {
                            panic!("Cannot start wstunnel server: {err:?}");
                        });
                }
            }
        };

        run.await;

        Ok(())
    })
}

#[test]
fn forward_handshake_timeout_cli() {
    use clap::{CommandFactory, FromArgMatches};

    // Parse only the test arguments, regardless of NO_COLOR, HTTP_PROXY or other ambient settings.
    let without_env = |arg: clap::Arg| arg.env(None::<&'static str>);
    let command = Wstunnel::command()
        .mut_args(without_env)
        .mut_subcommand("client", |cmd| cmd.mut_args(without_env));
    let parse = |options: &[&str]| {
        let args = ["wstunnel", "client"]
            .into_iter()
            .chain(options.iter().copied())
            .chain(["ws://127.0.0.1:8080"]);
        let Commands::Client {
            websocket_handshake_timeout,
            ..
        } = Wstunnel::from_arg_matches(&command.clone().try_get_matches_from(args)?)?.commands
        else {
            unreachable!()
        };
        Ok::<_, clap::Error>(websocket_handshake_timeout)
    };
    let flag = "--websocket-handshake-timeout";
    assert_eq!(parse(&[]).unwrap(), wstunnel::config::DEFAULT_WEBSOCKET_HANDSHAKE_TIMEOUT);
    assert_eq!(parse(&[flag, "0"]).unwrap(), Duration::ZERO);
    assert_eq!(parse(&[flag, "1m"]).unwrap(), Duration::from_secs(60));
    assert_eq!(parse(&[flag, "12"]).unwrap(), Duration::from_secs(12));
    assert_eq!(parse(&[flag, "5s"]).unwrap(), Duration::from_secs(5));
    assert_eq!(parse(&[flag, "2h"]).unwrap(), Duration::from_secs(7200));
    for bad in [
        "",
        "invalid",
        "30秒",
        "1ms",
        "1.5s",
        "h",
        "18446744073709551616", // overflows u64
        "307445734561825861m",  // overflows when converted to seconds
        "5124095576030432h",
        "18446744073709551615s", // fits in seconds but overflows the deadline
    ] {
        assert!(parse(&[flag, bad]).is_err(), "accepted {bad:?}");
    }
}
