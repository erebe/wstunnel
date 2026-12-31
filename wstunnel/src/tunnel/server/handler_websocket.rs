use super::server::PreparedTunnel;
use crate::executor::TokioExecutorRef;
use crate::restrictions::types::RestrictionsRules;
use crate::tunnel::server::Server;
use crate::tunnel::server::utils::{HttpResponse, bad_request, inject_cookie};
use crate::tunnel::transport;
use crate::tunnel::transport::websocket::{REVERSE_PROTOCOL, mk_websocket_tunnel, wait_for_visitor};
use fastwebsockets::Role;
use http_body_util::Either;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::header::{HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use hyper::{Request, Response};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::oneshot;
use tracing::{Instrument, Span, error, warn};

pub(super) async fn ws_server_upgrade(
    server: Server<impl TokioExecutorRef>,
    restrictions: Arc<RestrictionsRules>,
    restrict_path_prefix: Option<String>,
    client_addr: SocketAddr,
    mut req: Request<Incoming>,
) -> HttpResponse {
    if !fastwebsockets::upgrade::is_upgrade_request(&req) {
        warn!("Rejecting connection with bad upgrade request: {}", req.uri());
        return bad_request();
    }

    let mask_frame = server.config.websocket_mask_frame;
    let persistent_reverse_tcp = req
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|s| s.split(',').any(|p| p.trim() == REVERSE_PROTOCOL));
    let tunnel = match server
        .prepare_tunnel(restrictions, restrict_path_prefix, client_addr, &req, persistent_reverse_tcp)
        .await
    {
        Ok(ret) => ret,
        Err(err) => return err,
    };

    let (response, fut) = match fastwebsockets::upgrade::upgrade(&mut req) {
        Ok(ret) => ret,
        Err(err) => {
            warn!("Rejecting connection with bad upgrade request: {} {}", err, req.uri());
            return bad_request();
        }
    };

    let mut response = Response::from_parts(response.into_parts().0, Either::Right(BoxBody::default()));
    let protocol = match &tunnel {
        PreparedTunnel::Waiting(_) => REVERSE_PROTOCOL,
        PreparedTunnel::Connected(remote, _, _, cookie) => {
            if *cookie && inject_cookie(&mut response, remote).is_err() {
                return bad_request();
            }
            "v1"
        }
    };
    response
        .headers_mut()
        .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(protocol));
    let executor = server.executor.clone();
    server.executor.spawn(
        async move {
            let (mut ws_rx, mut ws_tx) = match fut.await {
                Ok(ws) => match mk_websocket_tunnel(ws, Role::Server, mask_frame) {
                    Ok(ws) => ws,
                    Err(err) => {
                        error!("Error during http upgrade request: {:?}", err);
                        return Err(err);
                    }
                },
                Err(err) => {
                    error!("Error during http upgrade request: {:?}", err);
                    return Err(anyhow::Error::from(err));
                }
            };
            let (local_rx, local_tx) = match tunnel {
                PreparedTunnel::Connected(_, rx, tx, _) => (rx, tx),
                PreparedTunnel::Waiting(waiter) => {
                    let frequency = server.config.websocket_ping_frequency;
                    wait_for_visitor(&mut ws_rx, &mut ws_tx, frequency, waiter.accept()).await?
                }
            };
            let (close_tx, close_rx) = oneshot::channel::<()>();

            executor
                .spawn(transport::io::propagate_remote_to_local(local_tx, ws_rx, close_rx).instrument(Span::current()));

            let _ = transport::io::propagate_local_to_remote(
                local_rx,
                ws_tx,
                close_tx,
                server.config.websocket_ping_frequency,
            )
            .await;
            Ok(())
        }
        .instrument(Span::current()),
    );

    response
}
