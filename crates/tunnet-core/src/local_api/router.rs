//! Axum router for the Local Management API (`/v1/...`).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tunnet_common::local_api::permissions::{
    DATA_PLANE_WRITE, DIAG_READ, DNS_READ, EVENTS_READ, FIREWALL_WRITE, NETWORK_ADMIT,
    NETWORK_INVITE, POLICY_WRITE, ROUTES_READ, SEND, SERVE, SSH, STATUS_READ, TUNNEL,
};
use tunnet_common::local_api::{
    ApiError, ApiErrorCode, DataPlaneStatus, DirectConnectContactRequest,
    DirectConnectPendingResponse, DirectConnectRequest, DirectContactResponse,
    DirectFirewallAddRequest, DirectFirewallPendingResponse, DirectFirewallRemoveRequest,
    DirectFirewallResponse, DirectInviteRequest, DirectInviteResponse, DirectKeepAliveRequest,
    DirectNetworkRequest, DirectPendingResponse, DirectPolicyResponse, DirectPolicySetRequest,
    DirectRelayTokenRequest, DirectRelaysResponse, DirectRelaysSetRequest, MetaInfo,
    NetworkCreateRequest, NetworkJoinRequest, NetworkLeaveRequest, NetworksResponse, NodeSummary,
    OkResponse, PeersResponse, ResetRequest, RouteAddRequest, RouteAddedResponse,
    SendAcceptRequest, SendRejectRequest, SendSetConfigRequest, ServeStartRequest, ServesResponse,
    SshAuthPollRequest, SshAuthPollResponse, SshCastResponse, SshRecordingsParams,
    SshRecordingsResponse, SshSessionsParams, SshSessionsResponse, TransfersResponse,
    TunnelOffRequest, TunnelStartRequest, TunnelsResponse, UpdateRequest, ValidateConfigRequest,
};
use tunnet_common::send::SendConsentMode;
use tunnet_common::upload::UPLOAD_CONTENT_TYPE;

use super::auth::PeerIdentity;
use super::handlers::{self, map_anyhow, result_ok};
use super::server::{Successor, until_replaced};
use super::state::LocalApiState;
use crate::send::SendConfigChange;

type ApiState = Arc<LocalApiState>;

/// How long a client whose upload was refused may go on writing.
const REFUSAL_GRACE: Duration = Duration::from_secs(5);

pub fn app(state: ApiState) -> Router {
    let router = Router::new()
        .route("/v1/meta", get(meta))
        .route("/v1/node", get(node_summary))
        .route("/v1/networks", get(networks_list).post(network_create))
        .route("/v1/networks/{network_id}", get(network_get))
        .route("/v1/networks/{network_id}/peers", get(network_peers))
        .route("/v1/networks/{network_id}/routes", get(network_routes))
        .route(
            "/v1/networks/{network_id}/join-requests",
            get(network_join_requests),
        )
        .route(
            "/v1/networks/{network_id}/join-requests/{peer_id}/accept",
            post(network_join_accept),
        )
        .route(
            "/v1/networks/{network_id}/join-requests/{peer_id}/deny",
            post(network_join_deny),
        )
        .route(
            "/v1/networks/{network_id}/firewall",
            get(network_firewall_show),
        )
        .route("/v1/events", get(events_stream))
        .route("/v1/dns", get(dns))
        .route("/v1/routes", get(routes_list).post(routes_add))
        .route("/v1/ping/{peer}", get(ping))
        .route("/v1/diag", get(diag))
        .route("/v1/acl/denies", get(acl_denies))
        .route("/v1/netcheck", get(netcheck))
        .route("/v1/reload", post(reload))
        .route("/v1/data-plane", get(data_plane_status))
        .route("/v1/data-plane/up", post(data_plane_up))
        .route("/v1/data-plane/down", post(data_plane_down))
        .route("/v1/serves", get(serves_list).post(serves_start))
        .route("/v1/serves/{port}", delete(serves_off))
        .route("/v1/tunnels", get(tunnels_list).post(tunnels_start))
        .route("/v1/tunnels/{port}", delete(tunnels_off))
        .route("/v1/ssh/sessions", get(ssh_sessions))
        .route("/v1/ssh/recordings", get(ssh_recordings))
        .route("/v1/ssh/recordings/{session_id}/cast", get(ssh_cast))
        .route("/v1/ssh/auth/poll", post(ssh_auth_poll))
        .route("/v1/transfers", get(transfers_list))
        .route("/v1/transfers/send", post(transfers_send))
        .route("/v1/transfers/history", get(transfers_history))
        .route("/v1/transfers/{id}/accept", post(transfers_accept))
        .route("/v1/transfers/{id}/reject", post(transfers_reject))
        .route("/v1/send/config", get(send_config).put(send_set_config))
        .route("/v1/direct/invites", post(direct_invite))
        .route("/v1/direct/requests", get(direct_requests))
        .route("/v1/direct/requests/{peer_id}/accept", post(direct_accept))
        .route("/v1/direct/requests/{peer_id}/deny", post(direct_deny))
        .route("/v1/direct/peers/{peer_id}/kick", post(direct_kick))
        .route("/v1/direct/firewall", get(direct_firewall_show))
        .route("/v1/direct/firewall/off", post(direct_firewall_off))
        .route("/v1/direct/firewall/rules", post(direct_firewall_add))
        .route(
            "/v1/direct/firewall/rules/{index}",
            delete(direct_firewall_remove),
        )
        .route("/v1/direct/firewall/reset", post(direct_firewall_reset))
        .route(
            "/v1/direct/firewall/conntrack/flush",
            post(direct_firewall_flush),
        )
        .route("/v1/direct/firewall/pending", get(direct_firewall_pending))
        .route(
            "/v1/direct/firewall/pending/accept",
            post(direct_firewall_accept),
        )
        .route(
            "/v1/direct/firewall/pending/reject",
            post(direct_firewall_reject),
        )
        .route(
            "/v1/direct/policy",
            get(direct_policy_show)
                .put(direct_policy_set)
                .delete(direct_policy_clear),
        )
        .route(
            "/v1/direct/relays",
            get(direct_relays_show).put(direct_relays_set),
        )
        .route("/v1/direct/relays/token", post(direct_relays_rotate_token))
        .route("/v1/direct/keep-alive", post(direct_keep_alive))
        .route("/v1/direct/connect", post(direct_connect))
        .route("/v1/direct/connect/allow", post(direct_connect_allow))
        .route("/v1/direct/connect/pending", get(direct_connect_pending))
        .route(
            "/v1/direct/connect/pending/{id}/accept",
            post(direct_connect_accept),
        )
        .route(
            "/v1/direct/connect/pending/{id}/deny",
            post(direct_connect_deny),
        )
        .route("/v1/direct/connect/rotate", post(direct_connect_rotate))
        .route("/v1/networks/join", post(network_join))
        .route("/v1/networks/leave", post(network_leave))
        .route("/v1/reset", post(reset))
        .route("/v1/config/validate", post(validate_config))
        .route("/v1/update", get(update_check).post(update));
    #[cfg(feature = "managed")]
    let router = router.merge(managed_routes::routes());
    router.with_state(state)
}

fn api_status(code: &ApiErrorCode) -> StatusCode {
    match code {
        ApiErrorCode::DaemonNotRunning => StatusCode::SERVICE_UNAVAILABLE,
        ApiErrorCode::DataPlaneDown => StatusCode::SERVICE_UNAVAILABLE,
        ApiErrorCode::NotEnrolled => StatusCode::CONFLICT,
        ApiErrorCode::NotFound => StatusCode::NOT_FOUND,
        ApiErrorCode::Denied => StatusCode::FORBIDDEN,
        ApiErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
        ApiErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

struct ApiErrorResponse(ApiError);

impl IntoResponse for ApiErrorResponse {
    fn into_response(self) -> Response {
        let status = api_status(&self.0.code);
        (status, Json(self.0)).into_response()
    }
}

impl From<ApiError> for ApiErrorResponse {
    fn from(e: ApiError) -> Self {
        Self(e)
    }
}

type ApiResult<T> = Result<T, ApiErrorResponse>;

async fn network_create(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<NetworkCreateRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_elevated()?;
    Ok(Json(state.bootstrap.network_create(body).await?))
}

async fn network_join(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<NetworkJoinRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_elevated()?;
    Ok(Json(state.bootstrap.network_join(body).await?))
}

async fn network_leave(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<NetworkLeaveRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_elevated()?;
    Ok(Json(state.bootstrap.network_leave(body).await?))
}

async fn reset(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<ResetRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_elevated()?;
    Ok(Json(state.bootstrap.reset(body).await?))
}

async fn validate_config(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<ValidateConfigRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(STATUS_READ)?;
    Ok(Json(state.bootstrap.validate_config(body).await?))
}

async fn update_check(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<tunnet_common::local_api::CoreUpdateStatus>> {
    peer.require_cap(STATUS_READ)?;
    Ok(Json(state.bootstrap.update_check().await?))
}

async fn update(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<UpdateRequest>,
) -> ApiResult<Json<tunnet_common::local_api::CoreUpdateStatus>> {
    peer.require_elevated()?;
    Ok(Json(state.bootstrap.update(body).await?))
}

async fn meta(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<MetaInfo>> {
    peer.require_cap(STATUS_READ)?;
    Ok(Json(handlers::build_meta(&state, &peer)))
}

async fn node_summary(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<NodeSummary>> {
    peer.require_cap(STATUS_READ)?;
    Ok(Json(handlers::build_node_summary(&state)))
}

async fn networks_list(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<NetworksResponse>> {
    peer.require_cap(STATUS_READ)?;
    let node = handlers::build_node_summary(&state);
    Ok(Json(NetworksResponse {
        networks: node.networks,
    }))
}

async fn network_get(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(network_id): Path<String>,
) -> ApiResult<Json<tunnet_common::local_api::NetworkSummary>> {
    peer.require_cap(STATUS_READ)?;
    let id = handlers::parse_network_id(&network_id)?;
    Ok(Json(handlers::build_network_summary(&state, id)?))
}

async fn network_peers(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(network_id): Path<String>,
) -> ApiResult<Json<PeersResponse>> {
    peer.require_cap(STATUS_READ)?;
    let id = handlers::parse_network_id(&network_id)?;
    Ok(Json(PeersResponse {
        peers: handlers::peer_summaries(&state, Some(id)),
    }))
}

async fn network_routes(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(network_id): Path<String>,
) -> ApiResult<Json<tunnet_common::local_api::RoutesInfo>> {
    peer.require_cap(ROUTES_READ)?;
    let id = handlers::parse_network_id(&network_id)?;
    Ok(Json(handlers::build_routes(&state, id)))
}

async fn network_join_requests(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(network_id): Path<String>,
) -> ApiResult<Json<DirectPendingResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let id = handlers::parse_network_id(&network_id)?;
    let requests = handlers::direct_requests_for_network(&state, id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(DirectPendingResponse { requests }))
}

async fn network_join_accept(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path((network_id, peer_id)): Path<(String, String)>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let id = handlers::parse_network_id(&network_id)?;
    let message = handlers::direct_accept_for_network(&state, id, &peer_id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn network_join_deny(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path((network_id, peer_id)): Path<(String, String)>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let id = handlers::parse_network_id(&network_id)?;
    let message = handlers::direct_deny_for_network(&state, id, &peer_id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn network_firewall_show(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(network_id): Path<String>,
) -> ApiResult<Json<DirectFirewallResponse>> {
    peer.require_cap(STATUS_READ)?;
    let id = handlers::parse_network_id(&network_id)?;
    let info = handlers::direct_firewall_for_network(&state, id).map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn events_stream(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    successor: Option<Extension<Successor>>,
) -> ApiResult<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>> {
    peer.require_cap(EVENTS_READ)?;
    let rx = state.events.subscribe();
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let data = serde_json::to_string(&ev).ok()?;
                    return Some((Ok(Event::default().data(data)), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    let stream = until_replaced(stream, successor);
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn dns(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<tunnet_common::local_api::DnsStatusInfo>> {
    peer.require_cap(DNS_READ)?;
    Ok(Json(handlers::build_dns_status(&state)))
}

#[derive(Debug, serde::Deserialize)]
struct RoutesQuery {
    network_id: Option<String>,
}

async fn routes_list(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<RoutesQuery>,
) -> ApiResult<Json<tunnet_common::local_api::RoutesInfo>> {
    peer.require_cap(ROUTES_READ)?;
    let network_id = if let Some(id) = q.network_id {
        handlers::parse_network_id(&id)?
    } else {
        state.node.persisted.primary_network_id().ok_or_else(|| {
            handlers::api_err(
                ApiErrorCode::InvalidRequest,
                "multiple networks joined; pass ?network_id=<uuid>",
            )
        })?
    };
    Ok(Json(handlers::build_routes(&state, network_id)))
}

async fn routes_add(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<RouteAddRequest>,
) -> ApiResult<Json<RouteAddedResponse>> {
    peer.require_cap(DATA_PLANE_WRITE)?;
    let net: ipnet::Ipv4Net = body.cidr.parse().map_err(|e| {
        handlers::api_err(ApiErrorCode::InvalidRequest, format!("invalid cidr: {e}"))
    })?;
    let cidr = handlers::advertise_subnet_route(&state, &net.to_string(), body.description)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(RouteAddedResponse { cidr }))
}

async fn ping(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(peer_name): Path<String>,
    Query(q): Query<PingQuery>,
) -> ApiResult<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>> {
    peer.require_cap(DIAG_READ)?;
    let count = q.count.unwrap_or(4);
    let interval_ms = q.interval_ms.unwrap_or(1000);
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(handlers::run_ping(peer_name, count, interval_ms, state, tx));

    let stream = ReceiverStream::new(rx).filter_map(|item| match item {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).ok()?;
            Some(Ok(Event::default().data(data)))
        }
        Err(err) => {
            let data = serde_json::to_string(&err).ok()?;
            Some(Ok(Event::default().event("error").data(data)))
        }
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Debug, serde::Deserialize)]
struct PingQuery {
    count: Option<u32>,
    interval_ms: Option<u64>,
}

async fn diag(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<tunnet_common::local_api::DiagInfo>> {
    peer.require_cap(DIAG_READ)?;
    Ok(Json(handlers::build_diag(&state).await))
}

async fn acl_denies(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<serde_json::Value>> {
    peer.require_cap(DIAG_READ)?;
    Ok(Json(serde_json::json!({
        "denies": state.node.acl.recent_denies(),
    })))
}

async fn netcheck(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<tunnet_common::local_api::NetcheckInfo>> {
    peer.require_cap(DIAG_READ)?;
    Ok(Json(handlers::build_netcheck(&state).await))
}

async fn reload(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(DATA_PLANE_WRITE)?;
    let message = handlers::reload_config(&state).await.map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn data_plane_status(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<DataPlaneStatus>> {
    peer.require_cap(STATUS_READ)?;
    Ok(Json(DataPlaneStatus {
        up: state.data_plane.is_up(),
    }))
}

async fn data_plane_up(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(DATA_PLANE_WRITE)?;
    state.data_plane.bring_up().await.map_err(map_anyhow)?;
    Ok(Json(result_ok("data plane up")))
}

async fn data_plane_down(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(DATA_PLANE_WRITE)?;
    state.data_plane.bring_down().await.map_err(map_anyhow)?;
    Ok(Json(result_ok("data plane down")))
}

async fn serves_list(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<ServesResponse>> {
    peer.require_cap(SERVE)?;
    Ok(Json(ServesResponse {
        serves: state.serves.list(),
    }))
}

async fn serves_start(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<ServeStartRequest>,
) -> ApiResult<Json<tunnet_common::local_api::ServeInfo>> {
    peer.require_cap(SERVE)?;
    let info = handlers::start_serve(
        &state,
        body.port,
        &body.protocol,
        body.certificate_pem.as_deref(),
        body.private_key_pem.as_deref(),
        body.internal_hostname.as_deref(),
        body.serve_id,
        body.access_mode,
        body.allowed_tags,
        body.allowed_endpoint_ids,
    )
    .await
    .map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn serves_off(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(port): Path<u16>,
) -> ApiResult<Json<tunnet_common::local_api::ServeInfo>> {
    peer.require_cap(SERVE)?;
    let info = state.serves.stop(port).await.map_err(map_anyhow)?;
    if let Some(tx) = state.serves.client_tx() {
        let _ = tx.try_send(tunnet_common::ws::ClientMsg::ServeStopped {
            serve_id: info.id.clone(),
        });
    }
    Ok(Json(info))
}

async fn tunnels_list(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<TunnelsResponse>> {
    peer.require_cap(TUNNEL)?;
    Ok(Json(TunnelsResponse {
        tunnels: state.tunnels.list(),
    }))
}

async fn tunnels_start(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<TunnelStartRequest>,
) -> ApiResult<Json<tunnet_common::local_api::TunnelInfo>> {
    peer.require_cap(TUNNEL)?;
    let info = handlers::start_tunnel(
        &state,
        body.port,
        &body.protocol,
        body.edge.as_deref(),
        body.subdomain.as_deref(),
        body.inspect,
        body.inspect_addr.as_deref(),
    )
    .await
    .map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn tunnels_off(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(port): Path<u16>,
) -> ApiResult<Json<tunnet_common::local_api::TunnelInfo>> {
    peer.require_cap(TUNNEL)?;
    let _ = TunnelOffRequest { port };
    let info = handlers::stop_tunnel(&state, port)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn ssh_sessions(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<SshSessionsParams>,
) -> ApiResult<Json<SshSessionsResponse>> {
    peer.require_cap(SSH)?;
    let sessions = handlers::list_ssh_sessions(&state, q.limit, q.status.as_deref())
        .await
        .map_err(map_anyhow)?;
    Ok(Json(SshSessionsResponse { sessions }))
}

async fn ssh_recordings(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<SshRecordingsParams>,
) -> ApiResult<Json<SshRecordingsResponse>> {
    peer.require_cap(SSH)?;
    let recordings = handlers::list_ssh_recordings(&state, q.limit)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(SshRecordingsResponse { recordings }))
}

async fn ssh_cast(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(session_id): Path<String>,
) -> ApiResult<Json<SshCastResponse>> {
    peer.require_cap(SSH)?;
    let (session_id, cast_text, content_sha256) = handlers::get_ssh_cast(&state, &session_id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(SshCastResponse {
        session_id,
        cast_text,
        content_sha256,
    }))
}

async fn ssh_auth_poll(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<SshAuthPollRequest>,
) -> ApiResult<Json<SshAuthPollResponse>> {
    peer.require_cap(SSH)?;
    let (status, proof_token) = handlers::poll_ssh_auth(&state, &body.challenge_token)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(SshAuthPollResponse {
        status,
        proof_token,
    }))
}

async fn transfers_list(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<TransfersResponse>> {
    peer.require_cap(SEND)?;
    let mut transfers: Vec<_> = state
        .send
        .list_active()
        .into_iter()
        .chain(state.send.list_pending())
        .map(handlers::transfer_info)
        .collect();
    transfers.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
    transfers.dedup_by(|a, b| a.transfer_id == b.transfer_id);
    Ok(Json(TransfersResponse { transfers }))
}

async fn transfers_send(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    request: Request,
) -> ApiResult<Json<TransfersResponse>> {
    let content_type = request.headers().get(header::CONTENT_TYPE).cloned();
    let mut body = request.into_body().into_data_stream();
    let sent = async {
        peer.require_cap(SEND)?;
        if content_type.is_none_or(|t| t != UPLOAD_CONTENT_TYPE) {
            return Err(handlers::api_err(
                ApiErrorCode::InvalidRequest,
                "this daemon only sends files whose contents the client uploads; update the client",
            ));
        }
        state
            .uploads
            .receive(&state.send, &mut body)
            .await
            .map_err(handlers::upload_error)
    }
    .await;
    match sent {
        Ok(records) => Ok(Json(TransfersResponse {
            transfers: records.into_iter().map(handlers::transfer_info).collect(),
        })),
        Err(refusal) => {
            // Closing the connection while the client still writes could lose the answer.
            tokio::spawn(tokio::time::timeout(REFUSAL_GRACE, async move {
                while let Some(Ok(_)) = body.next().await {}
            }));
            Err(refusal.into())
        }
    }
}

async fn transfers_history(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<TransfersResponse>> {
    peer.require_cap(SEND)?;
    Ok(Json(TransfersResponse {
        transfers: state
            .send
            .list_history()
            .into_iter()
            .map(handlers::transfer_info)
            .collect(),
    }))
}

async fn transfers_accept(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Json(_body): Json<Option<SendAcceptRequest>>,
) -> ApiResult<Json<tunnet_common::local_api::TransferInfo>> {
    peer.require_cap(SEND)?;
    let r = state.send.accept_pending(&id).await.map_err(map_anyhow)?;
    Ok(Json(handlers::transfer_info(r)))
}

async fn transfers_reject(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Json(body): Json<Option<SendRejectRequest>>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(SEND)?;
    let reason = body.and_then(|b| b.reason);
    state
        .send
        .reject_pending(&id, reason)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok("rejected")))
}

async fn send_config(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<tunnet_common::local_api::SendConfigInfo>> {
    peer.require_cap(SEND)?;
    Ok(Json(handlers::send_config_info(&state.send)))
}

async fn send_set_config(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<SendSetConfigRequest>,
) -> ApiResult<Json<tunnet_common::local_api::SendConfigInfo>> {
    peer.require_elevated()?;
    let refused = |reason: String| handlers::api_err(ApiErrorCode::InvalidRequest, reason);
    let consent = match body.consent {
        Some(mode) => Some(
            SendConsentMode::parse(&mode)
                .ok_or_else(|| refused(format!("invalid consent mode: {mode}")))?,
        ),
        None => None,
    };
    state
        .send
        .change_config(SendConfigChange {
            consent,
            inbox: body.inbox_path.map(Into::into),
            pin_blobs: body.pin_blobs,
        })
        .map_err(|e| refused(format!("cannot use the inbox: {e}")))?;
    Ok(Json(handlers::send_config_info(&state.send)))
}

async fn direct_invite(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectInviteRequest>,
) -> ApiResult<Json<DirectInviteResponse>> {
    peer.require_cap(NETWORK_INVITE)?;
    let (code, warning) = handlers::direct_invite(
        &state,
        body.network.as_deref(),
        body.reusable,
        body.require_approval,
        &body.expires,
    )
    .await
    .map_err(map_anyhow)?;
    Ok(Json(DirectInviteResponse { code, warning }))
}

async fn direct_requests(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<DirectPendingResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let requests = handlers::direct_requests(&state, q.network.as_deref())
        .await
        .map_err(map_anyhow)?;
    Ok(Json(DirectPendingResponse { requests }))
}

async fn direct_accept(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(peer_id): Path<String>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let message = handlers::direct_accept(&state, q.network.as_deref(), &peer_id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_deny(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(peer_id): Path<String>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let message = handlers::direct_deny(&state, q.network.as_deref(), &peer_id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_kick(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(peer_id): Path<String>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let message = handlers::direct_kick(&state, q.network.as_deref(), &peer_id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_firewall_show(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<DirectFirewallResponse>> {
    peer.require_cap(STATUS_READ)?;
    let info = handlers::direct_firewall_show(&state, q.network.as_deref()).map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn direct_firewall_off(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(FIREWALL_WRITE)?;
    let message =
        handlers::direct_firewall_off(&state, body.network.as_deref()).map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_firewall_add(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectFirewallAddRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(FIREWALL_WRITE)?;
    let message = handlers::direct_firewall_add(
        &state,
        body.network.as_deref(),
        &body.direction,
        &body.action,
        &body.protocol,
        body.port.as_deref(),
        body.peer,
    )
    .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_firewall_remove(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(index): Path<usize>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(FIREWALL_WRITE)?;
    let _ = DirectFirewallRemoveRequest {
        network: q.network.clone(),
        index,
    };
    let message = handlers::direct_firewall_remove(&state, q.network.as_deref(), index)
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_firewall_reset(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(FIREWALL_WRITE)?;
    let message =
        handlers::direct_firewall_reset(&state, body.network.as_deref()).map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_firewall_flush(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(FIREWALL_WRITE)?;
    let message =
        handlers::direct_firewall_flush(&state, body.network.as_deref()).map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_firewall_pending(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<DirectFirewallPendingResponse>> {
    peer.require_cap(STATUS_READ)?;
    let info =
        handlers::direct_firewall_pending(&state, q.network.as_deref()).map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn direct_firewall_accept(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(FIREWALL_WRITE)?;
    let message =
        handlers::direct_firewall_accept(&state, body.network.as_deref()).map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_firewall_reject(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(FIREWALL_WRITE)?;
    let message = handlers::direct_firewall_reject_suggestion(&state, body.network.as_deref())
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_policy_show(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<DirectPolicyResponse>> {
    peer.require_cap(STATUS_READ)?;
    let info = handlers::direct_policy_show(&state, q.network.as_deref())
        .await
        .map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn direct_policy_set(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectPolicySetRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(POLICY_WRITE)?;
    let message = handlers::direct_policy_set(&state, body.network.as_deref(), &body.toml)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_policy_clear(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(POLICY_WRITE)?;
    let message = handlers::direct_policy_clear(&state, q.network.as_deref())
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_relays_show(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Query(q): Query<DirectNetworkRequest>,
) -> ApiResult<Json<DirectRelaysResponse>> {
    peer.require_cap(STATUS_READ)?;
    let info = handlers::direct_relays_show(&state, q.network.as_deref()).map_err(map_anyhow)?;
    Ok(Json(info))
}

async fn direct_relays_set(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectRelaysSetRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(POLICY_WRITE)?;
    let message =
        handlers::direct_relays_set(&state, body.network.as_deref(), body.mode, &body.urls)
            .await
            .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_relays_rotate_token(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectRelayTokenRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(POLICY_WRITE)?;
    let message = handlers::direct_relays_rotate_token(
        &state,
        body.network.as_deref(),
        &body.url,
        body.token.as_deref(),
    )
    .await
    .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_keep_alive(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectKeepAliveRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(DATA_PLANE_WRITE)?;
    let message =
        handlers::direct_keep_alive(&state, &body.hostname, body.enable).map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_connect(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectConnectRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(SEND)?;
    let message = crate::direct::connect::request_connect(&state, &body.contact_id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_connect_allow(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Json(body): Json<DirectConnectContactRequest>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let message =
        crate::direct::connect::allow_contact(&state, &body.contact_id).map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_connect_pending(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<DirectConnectPendingResponse>> {
    peer.require_cap(STATUS_READ)?;
    let requests = crate::direct::connect::list_pending(&state).map_err(map_anyhow)?;
    Ok(Json(DirectConnectPendingResponse { requests }))
}

async fn direct_connect_accept(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let message = crate::direct::connect::accept_pending(&state, &id)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_connect_deny(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> ApiResult<Json<OkResponse>> {
    peer.require_cap(NETWORK_ADMIT)?;
    let message = crate::direct::connect::deny_pending(&state, &id).map_err(map_anyhow)?;
    Ok(Json(result_ok(message)))
}

async fn direct_connect_rotate(
    Extension(peer): Extension<PeerIdentity>,
    State(state): State<ApiState>,
) -> ApiResult<Json<DirectContactResponse>> {
    peer.require_elevated()?;
    let contact_id = crate::direct::connect::rotate_identity(&state)
        .await
        .map_err(map_anyhow)?;
    Ok(Json(DirectContactResponse { contact_id }))
}

/// Control-plane (Managed mode) endpoints.
#[cfg(feature = "managed")]
mod managed_routes {
    use super::*;
    use tunnet_common::local_api::{
        AuthLoginRequest, DeviceExpiryRequest, DeviceLabelDeleteRequest, DeviceLabelPatchRequest,
        DeviceLabelRequest, DeviceTagAddRequest, DeviceTagRemoveRequest, JsonPayload,
        LocalEnrollRequest, NetworkUpgradeRequest, PolicyOpRequest, PostureCheckRequest,
    };

    pub(super) fn routes() -> Router<ApiState> {
        Router::new()
            .route("/v1/enroll", post(enroll))
            .route("/v1/networks/upgrade", post(network_upgrade))
            .route("/v1/auth/login", post(auth_login))
            .route("/v1/auth/logout", post(auth_logout))
            .route("/v1/device/labels", post(device_set_labels))
            .route("/v1/device/labels/patch", post(device_patch_labels))
            .route("/v1/device/labels/delete", post(device_delete_label))
            .route("/v1/device/tags", post(device_add_tag))
            .route("/v1/device/tags/remove", post(device_remove_tag))
            .route("/v1/device/expiry", post(device_set_expiry))
            .route("/v1/device", get(device_info))
            .route("/v1/posture", get(posture_status))
            .route("/v1/posture/check", post(posture_check))
            .route("/v1/policy", post(policy_op))
    }

    async fn enroll(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<LocalEnrollRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_elevated()?;
        Ok(Json(state.bootstrap.enroll(body).await?))
    }

    async fn network_upgrade(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<NetworkUpgradeRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_elevated()?;
        Ok(Json(state.bootstrap.network_upgrade(body).await?))
    }

    async fn auth_login(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<AuthLoginRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(STATUS_READ)?;
        Ok(Json(state.bootstrap.auth_login(body).await?))
    }

    async fn auth_logout(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(STATUS_READ)?;
        Ok(Json(state.bootstrap.auth_logout().await?))
    }

    async fn device_set_labels(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<DeviceLabelRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(DATA_PLANE_WRITE)?;
        Ok(Json(state.bootstrap.device_set_labels(body).await?))
    }

    async fn device_patch_labels(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<DeviceLabelPatchRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(DATA_PLANE_WRITE)?;
        Ok(Json(state.bootstrap.device_patch_labels(body).await?))
    }

    async fn device_delete_label(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<DeviceLabelDeleteRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(DATA_PLANE_WRITE)?;
        Ok(Json(state.bootstrap.device_delete_label(body).await?))
    }

    async fn device_add_tag(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<DeviceTagAddRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(DATA_PLANE_WRITE)?;
        Ok(Json(state.bootstrap.device_add_tag(body).await?))
    }

    async fn device_remove_tag(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<DeviceTagRemoveRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(DATA_PLANE_WRITE)?;
        Ok(Json(state.bootstrap.device_remove_tag(body).await?))
    }

    async fn device_set_expiry(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<DeviceExpiryRequest>,
    ) -> ApiResult<Json<OkResponse>> {
        peer.require_cap(DATA_PLANE_WRITE)?;
        Ok(Json(state.bootstrap.device_set_expiry(body).await?))
    }

    async fn device_info(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
    ) -> ApiResult<Json<JsonPayload>> {
        peer.require_cap(STATUS_READ)?;
        Ok(Json(state.bootstrap.device_info().await?))
    }

    async fn posture_status(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
    ) -> ApiResult<Json<JsonPayload>> {
        peer.require_cap(DIAG_READ)?;
        Ok(Json(state.bootstrap.posture_status().await?))
    }

    async fn posture_check(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<PostureCheckRequest>,
    ) -> ApiResult<Json<JsonPayload>> {
        peer.require_cap(DIAG_READ)?;
        Ok(Json(state.bootstrap.posture_check(body).await?))
    }

    async fn policy_op(
        Extension(peer): Extension<PeerIdentity>,
        State(state): State<ApiState>,
        Json(body): Json<PolicyOpRequest>,
    ) -> ApiResult<Json<JsonPayload>> {
        peer.require_cap(POLICY_WRITE)?;
        Ok(Json(state.bootstrap.policy_op(body).await?))
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Method;
    use rstest::rstest;
    use serde_json::json;
    use tunnet_common::local_api::permissions::LIFECYCLE;
    use tunnet_common::upload::{SendContent, SendFileRequest, UploadEntry, encode_upload_header};

    use super::super::test_support::{
        ApiFixture, ApiRouter, body_text, expect_denied, json_request,
    };
    use super::*;
    use crate::agent_config::load_connect_allowlist;
    use crate::direct::contact::{contact_id_from_endpoint, contact_id_from_hex};
    use crate::direct::{JoinDecision, JoinPublisher};

    #[rstest]
    #[tokio::test]
    async fn replacing_the_identity_is_refused_without_the_administrator_role(
        #[values(
            PeerIdentity::OtherUser,
            PeerIdentity::AdminUser,
            PeerIdentity::Unverified
        )]
        caller: PeerIdentity,
    ) {
        let api = ApiFixture::new().await;
        let before = api.stored_endpoint_id();

        let request = json_request(Method::POST, "/v1/direct/connect/rotate", json!({}));
        let response = api.call(ApiRouter::Mesh, caller, request).await;

        expect_denied(response, LIFECYCLE).await;
        assert_eq!(api.stored_endpoint_id(), before);
    }

    #[rstest]
    #[tokio::test]
    async fn an_administrator_replaces_the_identity(
        #[values(PeerIdentity::Elevated, PeerIdentity::Owner)] caller: PeerIdentity,
    ) {
        let api = ApiFixture::new().await;
        let before = api.stored_endpoint_id();

        let request = json_request(Method::POST, "/v1/direct/connect/rotate", json!({}));
        let response = api.call(ApiRouter::Mesh, caller, request).await;

        assert_eq!(response.status(), StatusCode::OK);
        let replaced: DirectContactResponse =
            serde_json::from_str(&body_text(response).await).unwrap();
        let after = api.stored_endpoint_id();
        assert_ne!(after, before);
        assert_eq!(replaced.contact_id, contact_id_from_hex(&after).unwrap());
    }

    #[rstest]
    #[tokio::test]
    async fn changing_the_send_settings_is_refused_without_the_administrator_role(
        #[values(PeerIdentity::OtherUser, PeerIdentity::AdminUser)] caller: PeerIdentity,
        #[values(
            json!({ "consent": "auto_accept" }),
            json!({ "inbox_path": "/dev/null/inbox" }),
            json!({ "pin_blobs": true })
        )]
        change: serde_json::Value,
    ) {
        let api = ApiFixture::new().await;
        let before = send_settings(&api).await;

        let request = json_request(Method::PUT, "/v1/send/config", change);
        let response = api.call(ApiRouter::Mesh, caller, request).await;

        expect_denied(response, LIFECYCLE).await;
        assert_eq!(send_settings(&api).await, before);
    }

    #[rstest]
    #[tokio::test]
    async fn an_administrator_changes_the_send_settings(
        #[values(PeerIdentity::Elevated, PeerIdentity::Owner)] caller: PeerIdentity,
    ) {
        let api = ApiFixture::new().await;
        let before = send_settings(&api).await;

        let change = json!({ "consent": "deny", "pin_blobs": true });
        let request = json_request(Method::PUT, "/v1/send/config", change);
        let response = api.call(ApiRouter::Mesh, caller, request).await;

        assert_eq!(response.status(), StatusCode::OK);
        let changed = json!({
            "consent": "deny",
            "inbox_path": before["inbox_path"],
            "pin_blobs": true,
        });
        assert_eq!(send_settings(&api).await, changed);
    }

    #[tokio::test]
    async fn a_request_to_send_a_path_is_refused_whatever_the_path_leads_to() {
        let api = ApiFixture::new().await;
        api.add_peer("receiver");
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, "secret").unwrap();
        let mut answers = Vec::new();

        for path in [secret, dir.path().join("missing.txt")] {
            let body = json!({ "path": path, "target": "receiver" });
            let request = json_request(Method::POST, "/v1/transfers/send", body);
            let response = api
                .call(ApiRouter::Mesh, PeerIdentity::OtherUser, request)
                .await;
            answers.push((response.status(), body_text(response).await));
        }

        assert!(answers[0].0.is_client_error(), "not refused: {answers:?}");
        assert_eq!(answers[0], answers[1], "the daemon looked at the path");
        let send = &api.state.send;
        let transfers = [send.list_active(), send.list_history()].concat();
        assert!(transfers.is_empty(), "{transfers:?}");
    }

    async fn join_requests(api: &ApiFixture) -> Vec<serde_json::Value> {
        let request = Request::builder()
            .uri("/v1/direct/requests")
            .body(Body::empty())
            .unwrap();
        let response = api.call(ApiRouter::Mesh, PeerIdentity::Owner, request);
        let answer: serde_json::Value =
            serde_json::from_str(&body_text(response.await).await).unwrap();
        answer["requests"].as_array().unwrap().clone()
    }

    #[tokio::test]
    async fn a_join_by_someone_who_may_have_been_removed_is_marked_for_the_approver() {
        let api = ApiFixture::new().await;
        let network = api.state.node.direct.values().next().unwrap();
        let (docs, authority) = (&network.docs, network.authority.as_ref().unwrap());
        let expires = jiff::Span::new().hours(1);
        let invite = authority.issue_invite("c", true, true, expires).await;
        let secret = invite.unwrap().invite_secret;
        let [removed, newcomer] = [7, 8].map(|seed| {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            hex::encode(key.verifying_key().to_bytes())
        });
        for endpoint_id in [&removed, &newcomer] {
            let asked = authority
                .decide(endpoint_id, "h".into(), &secret, &docs.snapshot())
                .await;
            assert!(matches!(asked, JoinDecision::Pending));
        }
        let doubts = async || -> Vec<serde_json::Value> {
            let requests = join_requests(&api).await;
            requests.iter().map(|r| r["doubt"].clone()).collect()
        };
        assert_eq!(doubts().await, [json!(null), json!(null)]);

        // It arrives while they wait, as it does at a restored coordinator.
        let engine = docs.docs_protocol();
        let doc = engine.open(docs.namespace_id()).await.unwrap().unwrap();
        let author = engine.author_default().await.unwrap();
        let content = iroh_blobs::Hash::new("not arrived");
        doc.set_hash(author, format!("revocations/{}", &removed[..6]), content, 9)
            .await
            .unwrap();
        docs.rebuild_from_doc().await.unwrap();

        assert_eq!(
            doubts().await,
            [json!("may_have_been_removed"), json!(null)]
        );
    }

    /// Their removal arrives while they wait, as it does at a restored coordinator.
    #[tokio::test]
    async fn someone_removed_can_no_longer_be_approved() {
        let api = ApiFixture::new().await;
        let network = api.state.node.direct.values().next().unwrap();
        let (docs, authority) = (&network.docs, network.authority.as_ref().unwrap());
        let expires = jiff::Span::new().hours(1);
        let invite = authority.issue_invite("c", true, true, expires).await;
        let secret = invite.unwrap().invite_secret;
        let removed = iroh::SecretKey::generate().public();
        let ask_to_join = async || {
            let id = removed.to_string();
            let snapshot = docs.snapshot();
            authority.decide(&id, "h".into(), &secret, &snapshot).await
        };
        assert!(matches!(ask_to_join().await, JoinDecision::Pending));
        assert_eq!(join_requests(&api).await.len(), 1);

        api.remove(removed).await;

        assert_eq!(join_requests(&api).await, [] as [serde_json::Value; 0]);
        let path = format!("/v1/direct/requests/{removed}/accept");
        let request = json_request(Method::POST, &path, json!({}));
        let response = api.call(ApiRouter::Mesh, PeerIdentity::Owner, request);
        let answer = body_text(response.await).await;
        assert!(answer.contains("was removed"), "{answer}");
        // Nor does the request stay once they ask again.
        assert_eq!(authority.pending().await.len(), 1);
        let asked = ask_to_join().await;
        assert!(matches!(asked, JoinDecision::Denied { reason: "revoked" }));
        assert_eq!(authority.pending().await.len(), 0);
    }

    #[tokio::test]
    async fn whoever_approves_or_removes_is_told_that_the_coordinator_catches_up() {
        let member = iroh::SecretKey::generate().public();
        let api = ApiFixture::catching_up(member).await;
        let network = api.state.node.direct.values().next().unwrap();
        let authority = network.authority.as_ref().unwrap();
        let expires = jiff::Span::new().hours(1);
        let invite = authority.issue_invite("c", true, true, expires).await;
        let secret = invite.unwrap().invite_secret;
        let joiner = iroh::SecretKey::generate().public().to_string();
        authority
            .decide(&joiner, "h".into(), &secret, &network.docs.snapshot())
            .await;
        let ask = async |path: String| {
            let request = json_request(Method::POST, &path, json!({}));
            let response = api.call(ApiRouter::Mesh, PeerIdentity::Owner, request);
            let answer: serde_json::Value =
                serde_json::from_str(&body_text(response.await).await).unwrap();
            answer["message"].as_str().unwrap().to_string()
        };

        let approved = ask(format!("/v1/direct/requests/{joiner}/accept")).await;
        assert!(approved.contains("once it has caught up"), "{approved}");
        let removed = ask(format!("/v1/direct/peers/{member}/kick")).await;
        assert!(removed.contains("they are out"), "{removed}");
        assert!(removed.contains("new records once"), "{removed}");
        let revoked = network.docs.revoked_snapshot();
        assert!(revoked.contains(&member.to_string()));
        let auth = api.state.node.direct_auth.as_ref().unwrap();
        assert!(!auth.contains(&member.to_string()));
    }

    #[tokio::test]
    async fn whoever_removes_is_told_if_the_rest_of_it_cannot_be_saved() {
        let member = iroh::SecretKey::generate().public();
        let api = ApiFixture::catching_up(member).await;
        let network = api.state.node.direct.values().next().unwrap();
        let network_id = network.docs.current_grant().unwrap().network_id;
        let queue = api.state.node.paths.pending_kick_file(network_id);
        std::fs::create_dir_all(queue.join("in the way")).unwrap();

        let path = format!("/v1/direct/peers/{member}/kick");
        let request = json_request(Method::POST, &path, json!({}));
        let response = api.call(ApiRouter::Mesh, PeerIdentity::Owner, request);
        let removed = body_text(response.await).await;

        let revoked = network.docs.revoked_snapshot();
        assert!(revoked.contains(&member.to_string()));
        assert!(removed.contains("they are out"), "{removed}");
        assert!(removed.contains("could not be saved"), "{removed}");
    }

    /// An upload of one empty file.
    fn upload_request(name: &str) -> Request<Body> {
        let request = SendFileRequest {
            target: "receiver".into(),
            message: None,
            name: name.into(),
            content: SendContent::File { size: 0 },
        };
        let headers = [
            encode_upload_header(&request).unwrap(),
            encode_upload_header(&UploadEntry::End).unwrap(),
        ];
        Request::builder()
            .method(Method::POST)
            .uri("/v1/transfers/send")
            .header(header::CONTENT_TYPE, UPLOAD_CONTENT_TYPE)
            .body(Body::from(headers.concat()))
            .unwrap()
    }

    #[tokio::test]
    async fn an_ordinary_account_uploads_a_file_to_send() {
        let api = ApiFixture::new().await;
        api.add_peer("receiver");

        let request = upload_request("photo.jpg");
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::OtherUser, request)
            .await;

        assert_eq!(response.status(), StatusCode::OK);
        let sent: TransfersResponse = serde_json::from_str(&body_text(response).await).unwrap();
        assert_eq!(sent.transfers[0].file_name, "photo.jpg");
    }

    #[tokio::test]
    async fn an_upload_with_an_unsafe_name_is_an_invalid_request() {
        let api = ApiFixture::new().await;
        api.add_peer("receiver");

        let request = upload_request("../x");
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::OtherUser, request)
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error: ApiError = serde_json::from_str(&body_text(response).await).unwrap();
        assert_eq!(error.code, ApiErrorCode::InvalidRequest);
        let reason = r#"unsafe file name "../x": it has a `.` or `..` component"#;
        assert_eq!(error.message, reason);
    }

    #[tokio::test]
    async fn an_upload_is_refused_to_a_caller_without_the_right_to_send() {
        let api = ApiFixture::new().await;
        api.add_peer("receiver");

        let request = upload_request("photo.jpg");
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::Unverified, request)
            .await;

        expect_denied(response, SEND).await;
        assert!(api.state.send.list_active().is_empty());
    }

    #[rstest]
    #[tokio::test]
    async fn a_request_to_validate_a_path_is_refused(
        #[values(ApiRouter::Mesh, ApiRouter::Bootstrap)] router: ApiRouter,
        #[values(
            json!({ "path": "/etc/shadow" }),
            json!({ "path": "/etc/shadow", "contents": "" })
        )]
        body: serde_json::Value,
    ) {
        let api = ApiFixture::new().await;

        let request = json_request(Method::POST, "/v1/config/validate", body);
        let response = api.call(router, PeerIdentity::OtherUser, request).await;

        let status = response.status();
        let answer = body_text(response).await;
        assert!(status.is_client_error(), "let through: {status} {answer}");
        assert!(answer.contains("unknown field `path`"), "{answer}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_privileged_daemon_refuses_an_unsafe_inbox_and_keeps_its_settings() {
        use crate::send::ProcessRights;
        use std::os::unix::fs::PermissionsExt;

        let api = ApiFixture::with_rights(ProcessRights::Privileged).await;
        let before = send_settings(&api).await;
        let inbox = api.state.node.paths.root().with_file_name("open to all");
        std::fs::create_dir(&inbox).unwrap();
        std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o777)).unwrap();

        let change = json!({ "consent": "auto_accept", "inbox_path": inbox, "pin_blobs": true });
        let request = json_request(Method::PUT, "/v1/send/config", change);
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::Elevated, request)
            .await;

        let status = response.status();
        let body = body_text(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "not refused: {body}");
        let error: ApiError = serde_json::from_str(&body).unwrap();
        assert_eq!(error.code, ApiErrorCode::InvalidRequest);
        let reason = error
            .message
            .strip_prefix("cannot use the inbox: ")
            .unwrap();
        // The user running the tests owns the first step of the path that is refused.
        let foreign = reason.contains(" is owned by uid ");
        assert!(
            foreign || reason.ends_with(" is writable by group or others"),
            "{reason}"
        );
        assert_eq!(send_settings(&api).await, before);
    }

    /// The send settings, as the API shows them to an ordinary account.
    async fn send_settings(api: &ApiFixture) -> serde_json::Value {
        let request = json_request(Method::GET, "/v1/send/config", json!(null));
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::OtherUser, request)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_str(&body_text(response).await).unwrap()
    }

    #[rstest]
    #[tokio::test]
    async fn preapproving_a_contact_is_refused_to_callers_who_may_not_accept_one(
        #[values(PeerIdentity::OtherUser, PeerIdentity::Unverified)] caller: PeerIdentity,
    ) {
        let api = ApiFixture::new().await;
        let contact = contact_id_from_endpoint(&iroh::SecretKey::generate().public());
        let mut refusals = Vec::new();

        for (path, body) in [
            (
                format!("/v1/direct/connect/pending/{contact}/accept"),
                json!({}),
            ),
            (
                format!("/v1/direct/connect/pending/{contact}/deny"),
                json!({}),
            ),
            (
                "/v1/direct/connect/allow".into(),
                json!({ "contact_id": contact }),
            ),
        ] {
            let request = json_request(Method::POST, &path, body);
            let response = api.call(ApiRouter::Mesh, caller, request).await;
            refusals.push(expect_denied(response, NETWORK_ADMIT).await.message);
        }

        assert_eq!(refusals[2], refusals[0]);
        assert_eq!(refusals[2], refusals[1]);
        assert!(load_connect_allowlist(&api.state.node.paths).is_empty());
    }

    #[tokio::test]
    async fn a_local_api_admin_user_preapproves_a_contact() {
        let api = ApiFixture::new().await;
        let contact = contact_id_from_endpoint(&iroh::SecretKey::generate().public());

        let request = json_request(
            Method::POST,
            "/v1/direct/connect/allow",
            json!({ "contact_id": contact }),
        );
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::AdminUser, request)
            .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert!(load_connect_allowlist(&api.state.node.paths).contains(&contact));
    }

    #[tokio::test]
    async fn a_reload_applies_the_ssh_users() {
        let api = ApiFixture::new().await;
        let node = &api.state.node;
        let network = node.direct.values().next().unwrap();
        let mut config = crate::TunnetConfig::ensure(&node.paths).unwrap();
        let section = config.direct.entry(network.state.network_name.clone());
        let ssh = &mut section.or_default().ssh;
        ssh.enabled = true;
        ssh.users = vec!["alice".into()];
        let expected = ssh.clone();
        config.save(&node.paths).unwrap();

        let request = json_request(Method::POST, "/v1/reload", json!({}));
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::Elevated, request)
            .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(*network.ssh.borrow(), expected);
    }

    /// Whatever else it wrote back would be as old as when it was read, and could
    /// undo a removal.
    #[cfg(feature = "managed")]
    #[tokio::test]
    async fn a_reload_of_a_managed_node_changes_only_the_dns_settings() {
        let mut api = ApiFixture::new().await;
        // Only a Direct node has any.
        Arc::get_mut(&mut api.state).unwrap().node.direct.clear();
        let node = &api.state.node;
        let gateway = iroh::SecretKey::generate().public().to_string();
        let address = "10.0.0.2".parse().unwrap();
        let dns = |suffix: &str| tunnet_common::DnsConfig {
            suffix: suffix.into(),
            ..Default::default()
        };
        let peer = tunnet_common::PeerEntry {
            ip: address,
            endpoint_id: gateway.clone(),
            hostname: "gateway".into(),
            tags: vec![],
            ssh_host_key: None,
        };
        let subnet = tunnet_common::SubnetRoute {
            cidr: "192.168.7.0/24".parse().unwrap(),
            via_endpoint_id: gateway.clone(),
            via_ip: address,
        };
        node.routes.replace(
            &[peer],
            &[subnet],
            &[],
            &[],
            &Default::default(),
            &dns("before"),
            node.persisted.primary_network_name().unwrap(),
            node.persisted.primary_network_id().unwrap(),
            &node.endpoint_id_hex(),
            1,
        );

        let request = json_request(Method::POST, "/v1/reload", json!({}));
        let response = api.call(ApiRouter::Mesh, PeerIdentity::Elevated, request);

        assert_eq!(response.await.status(), StatusCode::OK);
        assert_eq!(node.routes.dns_suffix(), dns("tunnet").suffix);
        let through = |address: &str| {
            let peer = node.routes.lookup_ip(&address.parse().unwrap());
            peer.map(|peer| peer.endpoint_hex.clone())
        };
        assert_eq!(through("10.0.0.2"), Some(gateway.clone()));
        assert_eq!(through("192.168.7.1"), Some(gateway));
    }

    #[tokio::test]
    async fn removing_a_member_by_hostname_is_refused() {
        let api = ApiFixture::new().await;
        let network_id = api.state.node.persisted.primary_network_id().unwrap();
        let epoch = || api.state.node.docs_for(network_id).unwrap().network_epoch();
        assert_eq!(epoch(), 0);

        let request = json_request(
            Method::POST,
            "/v1/direct/peers/some-hostname/kick",
            json!({}),
        );
        let response = api
            .call(ApiRouter::Mesh, PeerIdentity::Elevated, request)
            .await;

        let status = response.status();
        let body = body_text(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("full endpoint id"), "{body}");
        assert_eq!(epoch(), 0);
    }
}
