use crate::executor::TokioExecutorRef;
use crate::tunnel::RemoteAddr;
use crate::tunnel::downstream_listeners::{DownstreamListener, DownstreamWrite};
use ahash::AHashMap;
use anyhow::anyhow;
use futures_util::{StreamExt, pin_mut};
use log::warn;
use parking_lot::Mutex;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::task::AbortHandle;
use tokio::{select, time};
use tracing::{Instrument, Span, info};

/// How many accepted connections are buffered while they wait for a client to pick them up.
/// It has to absorb a burst of visitors: with a small buffer the accept loop blocks, the listen
/// queue of the server socket overflows and the kernel starts dropping SYNs.
const PENDING_CONNECTIONS_BUFFER: usize = 1024;

type Visitor<T> = (
    (<T as DownstreamListener>::Reader, <T as DownstreamListener>::Writer),
    RemoteAddr,
);

/// Holding the receiver keeps the listener alive. Dropping it unregisters this waiter,
/// including when the WebSocket closes before a visitor arrives.
pub(super) struct ReverseWaiter<T: DownstreamListener>(async_channel::Receiver<Visitor<T>>);

impl<T: DownstreamListener> ReverseWaiter<T> {
    pub(super) async fn accept(self) -> anyhow::Result<Visitor<T>> {
        self.0
            .recv()
            .await
            .map_err(|_| anyhow!("listening reverse server stopped"))
    }
}

struct ReverseTunnelItem<T: DownstreamListener> {
    receiver: async_channel::Receiver<Visitor<T>>,
    nb_seen_clients: Arc<AtomicUsize>,
    server_task: AbortHandle,
}

impl<T: DownstreamListener> ReverseTunnelItem<T> {
    fn get_cnx_awaiter(&self) -> ReverseWaiter<T> {
        self.nb_seen_clients.fetch_add(1, Ordering::Relaxed);
        ReverseWaiter(self.receiver.clone())
    }
}

impl<T: DownstreamListener> Drop for ReverseTunnelItem<T> {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

pub struct ReverseTunnelServer<T: DownstreamListener> {
    servers: Arc<Mutex<AHashMap<SocketAddr, ReverseTunnelItem<T>>>>,
}

impl<T: DownstreamListener> ReverseTunnelServer<T> {
    pub fn new() -> Self {
        Self {
            servers: Arc::new(Mutex::new(AHashMap::with_capacity(1))),
        }
    }

    pub(super) async fn prepare_listener(
        &self,
        executor: &impl TokioExecutorRef,
        bind_addr: SocketAddr,
        idle_timeout: Duration,
        gen_listening_server: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<ReverseWaiter<T>>
    where
        T: DownstreamListener + Send + 'static,
    {
        let listening_server = self
            .servers
            .lock()
            .get(&bind_addr)
            .map(|server| server.get_cnx_awaiter());
        let cnx = if let Some(listening_server) = listening_server {
            listening_server
        } else {
            let listening_server = gen_listening_server.await?;
            let (tx, rx) = async_channel::bounded(PENDING_CONNECTIONS_BUFFER);
            let nb_seen_clients = Arc::new(AtomicUsize::new(1));
            let seen_clients = nb_seen_clients.clone();
            let server = self.servers.clone();
            let local_srv2 = bind_addr;

            let fut = async move {
                scopeguard::defer!({
                    server.lock().remove(&local_srv2);
                });

                let mut timer = time::interval(idle_timeout);
                let mut buffer_is_full = false;
                pin_mut!(listening_server);
                loop {
                    select! {
                        biased;
                        cnx = listening_server.next() => {
                           match cnx {
                                None => {
                                    warn!("Error while listening for incoming connections. Server stopped");
                                    break
                                },
                                Some(Err(err)) => {
                                    warn!("Error while listening for incoming connections {err:?}");
                                    continue;
                                }
                                Some(Ok(cnx)) => {
                                    // Keep accepting while clients pick connections up: if this loop
                                    // blocks, the listen queue overflows and the kernel drops SYNs.
                                    let cnx = match tx.try_send(cnx) {
                                        Ok(()) => {
                                            buffer_is_full = false;
                                            continue;
                                        }
                                        Err(async_channel::TrySendError::Full(cnx)) => {
                                            if !buffer_is_full {
                                                buffer_is_full = true;
                                                warn!(
                                                    "{PENDING_CONNECTIONS_BUFFER} connections are waiting for a client to pick them up, new connections are going to stall"
                                                );
                                            }
                                            cnx
                                        }
                                        Err(async_channel::TrySendError::Closed(_)) => break,
                                    };
                                    if time::timeout(idle_timeout, tx.send(cnx)).await.is_err() {
                                        info!("New reverse connection failed to be picked by client after {}s. Closing reverse tunnel server", idle_timeout.as_secs());
                                        break;
                                    }
                                }
                            }
                        },
                        _ = timer.tick() => {

                            // if no client connected to the reverse tunnel server, close it
                            // <= 1 because the server itself has a receiver
                            if seen_clients.swap(0, Ordering::Relaxed) == 0 && tx.receiver_count() <= 1 {
                                info!("No client connected to reverse tunnel server for {}s. Closing reverse tunnel server", idle_timeout.as_secs());
                                break;
                            }
                        },
                    }
                }
                info!("Stopping listening reverse server");
            }.instrument(Span::current());

            let cnx_awaiter = ReverseWaiter(rx.clone());
            let item = ReverseTunnelItem {
                receiver: rx,
                nb_seen_clients,
                server_task: executor.spawn(fut),
            };
            self.servers.lock().insert(bind_addr, item);
            cnx_awaiter
        };
        Ok(cnx)
    }

    pub async fn run_listening_server(
        &self,
        executor: &impl TokioExecutorRef,
        bind_addr: SocketAddr,
        idle_timeout: Duration,
        gen_listening_server: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<Visitor<T>>
    where
        T: DownstreamListener + Send + 'static,
    {
        let waiter = self
            .prepare_listener(executor, bind_addr, idle_timeout, gen_listening_server)
            .await?;
        waiter.accept_with_timeout(idle_timeout).await
    }
}

impl<T: DownstreamListener> ReverseWaiter<T> {
    pub(super) async fn accept_with_timeout(self, idle_timeout: Duration) -> anyhow::Result<Visitor<T>> {
        // Waiting for a visitor cannot last forever: nothing here notices that the client went
        // away, because the request is still pending and hyper keeps this future alive instead of
        // cancelling it. A client that died while waiting would stay in the pool of awaiters and
        // take incoming connections away from the live ones, which then fail with a closed
        // session. Giving up after the idle timeout drops that awaiter; a client that is still
        // alive simply re-sends its reverse tunnel request.
        let mut cnx = time::timeout(idle_timeout, self.accept()).await.map_err(|_| {
            anyhow!(
                "no connection to forward after {}s, client should ask again",
                idle_timeout.as_secs()
            )
        })??;
        let _ = cnx.0.1.on_tunnel_ready(Ok(())).await;
        Ok(cnx)
    }
}
