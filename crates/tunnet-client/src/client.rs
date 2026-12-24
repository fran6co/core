//! Typed HTTP client for the Tunnet Local Management API (`/v1/...`).

use std::path::Path;
use std::pin::pin;

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use http_body_util::channel::Channel;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tunnet_common::local_api::{
    ApiError, ApiErrorCode, CoreUpdateStatus, DataPlaneStatus, DiagInfo,
    DirectConnectContactRequest, DirectConnectPendingResponse, DirectConnectRequest,
    DirectContactResponse, DirectFirewallAddRequest, DirectFirewallPendingResponse,
    DirectFirewallResponse, DirectInviteRequest, DirectInviteResponse, DirectKeepAliveRequest,
    DirectNetworkRequest, DirectPendingResponse, DirectPolicyResponse, DirectPolicySetRequest,
    DirectRelayTokenRequest, DirectRelaysResponse, DirectRelaysSetRequest, DnsStatusInfo,
    LocalEvent, MetaInfo, NetcheckInfo, NetworkCreateRequest, NetworkJoinRequest,
    NetworkLeaveRequest, NetworkSummary, NetworksResponse, NodeSummary, OkResponse, PeersResponse,
    PingEvent, ResetRequest, RouteAddRequest, RouteAddedResponse, RoutesInfo, SendAcceptRequest,
    SendConfigInfo, SendRejectRequest, SendSetConfigRequest, ServeInfo, ServeStartRequest,
    ServesResponse, SshAuthPollRequest, SshAuthPollResponse, SshCastResponse,
    SshRecordingsResponse, SshSessionsResponse, TransferInfo, TransfersResponse, TunnelInfo,
    TunnelStartRequest, TunnelsResponse, UpdateRequest, ValidateConfigRequest, format_api_error,
};

use tunnet_common::upload::{UPLOAD_API_VERSION, UPLOAD_CONTENT_TYPE};

use crate::daemon::{ConnectError, Daemon};
use crate::transport::ClientStream;
use crate::upload::{Interrupted, Upload};

const UPLOAD_CHUNKS_IN_FLIGHT: usize = 4;

#[derive(Serialize)]
pub(crate) struct EmptyBody {}

/// HTTP client for the Local Management API (Unix socket / named pipe).
#[derive(Clone, Debug)]
pub struct TunnetClient {
    daemon: Daemon,
}

impl TunnetClient {
    /// A client of the daemon at `TUNNET_API_PATH`, or where one usually listens.
    ///
    /// The client only talks to a daemon that root, SYSTEM, an administrator or
    /// its own account runs. On Unix, that variable allows any other.
    pub fn connect() -> Self {
        Self::of(Daemon::usual())
    }

    /// A client of the daemon at `path`: on Unix a socket, whoever listens there;
    /// on Windows a pipe or a file with the name of one, which is checked as in
    /// [`Self::connect`].
    pub fn with_path(path: impl Into<std::path::PathBuf>) -> Self {
        Self::of(Daemon::at(path.into()))
    }

    pub(crate) fn of(daemon: Daemon) -> Self {
        Self { daemon }
    }

    /// Whether a daemon listens. Fails if another account listens in its place.
    pub async fn is_daemon_running(&self) -> anyhow::Result<bool> {
        match self.daemon.connect().await {
            Ok(_) => Ok(true),
            Err(ConnectError::NotRunning) => Ok(false),
            Err(ConnectError::Refused(refusal)) => bail!(refusal),
        }
    }

    // -----------------------------------------------------------------------
    // Status / networking
    // -----------------------------------------------------------------------

    pub async fn meta(&self) -> anyhow::Result<MetaInfo> {
        self.get_json("/v1/meta").await
    }

    pub async fn node(&self) -> anyhow::Result<NodeSummary> {
        self.get_json("/v1/node").await
    }

    pub async fn networks(&self) -> anyhow::Result<NetworksResponse> {
        self.get_json("/v1/networks").await
    }

    pub async fn network(&self, network_id: &str) -> anyhow::Result<NetworkSummary> {
        self.get_json(&format!("/v1/networks/{}", urlencoding(network_id)))
            .await
    }

    pub async fn network_peers(&self, network_id: &str) -> anyhow::Result<PeersResponse> {
        self.get_json(&format!("/v1/networks/{}/peers", urlencoding(network_id)))
            .await
    }

    pub async fn network_routes(&self, network_id: &str) -> anyhow::Result<RoutesInfo> {
        self.get_json(&format!("/v1/networks/{}/routes", urlencoding(network_id)))
            .await
    }

    pub async fn network_firewall(
        &self,
        network_id: &str,
    ) -> anyhow::Result<DirectFirewallResponse> {
        self.get_json(&format!(
            "/v1/networks/{}/firewall",
            urlencoding(network_id)
        ))
        .await
    }

    pub async fn network_join_requests(
        &self,
        network_id: &str,
    ) -> anyhow::Result<DirectPendingResponse> {
        self.get_json(&format!(
            "/v1/networks/{}/join-requests",
            urlencoding(network_id)
        ))
        .await
    }

    pub async fn network_join_accept(
        &self,
        network_id: &str,
        peer_id: &str,
    ) -> anyhow::Result<OkResponse> {
        self.post_json(
            &format!(
                "/v1/networks/{}/join-requests/{}/accept",
                urlencoding(network_id),
                urlencoding(peer_id)
            ),
            &EmptyBody {},
        )
        .await
    }

    pub async fn network_join_deny(
        &self,
        network_id: &str,
        peer_id: &str,
    ) -> anyhow::Result<OkResponse> {
        self.post_json(
            &format!(
                "/v1/networks/{}/join-requests/{}/deny",
                urlencoding(network_id),
                urlencoding(peer_id)
            ),
            &EmptyBody {},
        )
        .await
    }

    /// Stream local daemon events from `GET /v1/events` (SSE).
    pub async fn events<F>(&self, mut on_event: F) -> anyhow::Result<()>
    where
        F: FnMut(LocalEvent) -> anyhow::Result<()>,
    {
        self.sse("/v1/events", "events", &mut on_event, |_: &LocalEvent| {
            false
        })
        .await
    }

    pub async fn dns(&self) -> anyhow::Result<DnsStatusInfo> {
        self.get_json("/v1/dns").await
    }

    pub async fn routes_list(&self, network_id: Option<&str>) -> anyhow::Result<RoutesInfo> {
        let uri = match network_id {
            Some(id) => format!("/v1/routes?network_id={}", urlencoding(id)),
            None => "/v1/routes".to_string(),
        };
        self.get_json(&uri).await
    }

    pub async fn routes_add(
        &self,
        cidr: impl Into<String>,
        description: Option<String>,
    ) -> anyhow::Result<RouteAddedResponse> {
        let body = RouteAddRequest {
            cidr: cidr.into(),
            description,
        };
        self.post_json("/v1/routes", &body).await
    }

    /// Stream ping probes and a final summary from `GET /v1/ping/{peer}` (SSE).
    pub async fn ping<F>(
        &self,
        peer: &str,
        count: u32,
        interval_ms: u64,
        mut on_event: F,
    ) -> anyhow::Result<()>
    where
        F: FnMut(PingEvent) -> anyhow::Result<()>,
    {
        let uri = format!(
            "/v1/ping/{}?count={count}&interval_ms={interval_ms}",
            urlencoding(peer)
        );
        self.sse(&uri, "ping", &mut on_event, |event| {
            matches!(event, PingEvent::Summary(_))
        })
        .await
    }

    pub async fn diag(&self) -> anyhow::Result<DiagInfo> {
        self.get_json("/v1/diag").await
    }

    pub async fn netcheck(&self) -> anyhow::Result<NetcheckInfo> {
        self.get_json("/v1/netcheck").await
    }

    pub async fn reload(&self) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/reload", &EmptyBody {}).await
    }

    // -----------------------------------------------------------------------
    // Data plane
    // -----------------------------------------------------------------------

    pub async fn data_plane_status(&self) -> anyhow::Result<DataPlaneStatus> {
        self.get_json("/v1/data-plane").await
    }

    pub async fn data_plane_up(&self) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/data-plane/up", &EmptyBody {}).await
    }

    pub async fn data_plane_down(&self) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/data-plane/down", &EmptyBody {}).await
    }

    // -----------------------------------------------------------------------
    // Serve / tunnel
    // -----------------------------------------------------------------------

    pub async fn serves_list(&self) -> anyhow::Result<ServesResponse> {
        self.get_json("/v1/serves").await
    }

    pub async fn serves_start(&self, body: &ServeStartRequest) -> anyhow::Result<ServeInfo> {
        self.post_json("/v1/serves", body).await
    }

    pub async fn serves_off(&self, port: u16) -> anyhow::Result<ServeInfo> {
        self.delete_json(&format!("/v1/serves/{port}")).await
    }

    pub async fn tunnels_list(&self) -> anyhow::Result<TunnelsResponse> {
        self.get_json("/v1/tunnels").await
    }

    pub async fn tunnels_start(&self, body: &TunnelStartRequest) -> anyhow::Result<TunnelInfo> {
        self.post_json("/v1/tunnels", body).await
    }

    pub async fn tunnels_off(&self, port: u16) -> anyhow::Result<TunnelInfo> {
        self.delete_json(&format!("/v1/tunnels/{port}")).await
    }

    // -----------------------------------------------------------------------
    // SSH
    // -----------------------------------------------------------------------

    pub async fn ssh_sessions(
        &self,
        limit: u32,
        status: Option<&str>,
    ) -> anyhow::Result<SshSessionsResponse> {
        let mut uri = format!("/v1/ssh/sessions?limit={limit}");
        if let Some(s) = status {
            uri.push_str(&format!("&status={}", urlencoding(s)));
        }
        self.get_json(&uri).await
    }

    pub async fn ssh_recordings(&self, limit: u32) -> anyhow::Result<SshRecordingsResponse> {
        self.get_json(&format!("/v1/ssh/recordings?limit={limit}"))
            .await
    }

    pub async fn ssh_cast(&self, session_id: &str) -> anyhow::Result<SshCastResponse> {
        self.get_json(&format!(
            "/v1/ssh/recordings/{}/cast",
            urlencoding(session_id)
        ))
        .await
    }

    pub async fn ssh_auth_poll(
        &self,
        challenge_token: impl Into<String>,
    ) -> anyhow::Result<SshAuthPollResponse> {
        let body = SshAuthPollRequest {
            challenge_token: challenge_token.into(),
        };
        self.post_json("/v1/ssh/auth/poll", &body).await
    }

    // -----------------------------------------------------------------------
    // File transfer (send)
    // -----------------------------------------------------------------------

    /// Sends the file or directory at `path` to `target`: a hostname, a mesh
    /// IP, an endpoint id or `tag:name`. This process opens the files, so it
    /// can only send what its user may read. Links inside a directory are
    /// skipped. A file that changes meanwhile fails the whole request.
    pub async fn transfers_send(
        &self,
        path: &Path,
        target: &str,
        message: Option<String>,
    ) -> anyhow::Result<TransfersResponse> {
        let path = path.to_path_buf();
        let upload = tokio::task::spawn_blocking(move || Upload::open(&path))
            .await
            .context("open the files to send")??;
        let daemon = self.meta().await?;
        ensure!(
            daemon.api_version >= UPLOAD_API_VERSION,
            "tunnetd {} is too old to take files from this client: update tunnetd",
            daemon.daemon_version
        );
        let (mut body, received_body) = Channel::new(UPLOAD_CHUNKS_IN_FLIGHT);
        let uri = "/v1/transfers/send";
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", UPLOAD_CONTENT_TYPE)
            .body(received_body)?;
        let mut answer = pin!(async {
            let response = self.send_request(request).await?;
            decode_response("POST", uri, response).await
        });
        let streamed = tokio::select! {
            // A daemon that refuses the upload answers before its end.
            answer = &mut answer => return answer,
            streamed = upload.stream(target, message, &mut body) => streamed,
        };
        if let Err(Interrupted::BySource(error)) = streamed {
            body.abort(std::io::Error::other("the upload was interrupted"));
            return Err(error);
        }
        drop(body);
        answer.await
    }

    pub async fn transfers_list(&self) -> anyhow::Result<TransfersResponse> {
        self.get_json("/v1/transfers").await
    }

    pub async fn transfers_history(&self) -> anyhow::Result<TransfersResponse> {
        self.get_json("/v1/transfers/history").await
    }

    pub async fn transfers_accept(&self, transfer_id: &str) -> anyhow::Result<TransferInfo> {
        let body = SendAcceptRequest {
            transfer_id: transfer_id.to_string(),
        };
        self.post_json(
            &format!("/v1/transfers/{}/accept", urlencoding(transfer_id)),
            &body,
        )
        .await
    }

    pub async fn transfers_reject(
        &self,
        transfer_id: &str,
        reason: Option<String>,
    ) -> anyhow::Result<OkResponse> {
        let body = SendRejectRequest {
            transfer_id: transfer_id.to_string(),
            reason,
        };
        self.post_json(
            &format!("/v1/transfers/{}/reject", urlencoding(transfer_id)),
            &body,
        )
        .await
    }

    pub async fn send_config(&self) -> anyhow::Result<SendConfigInfo> {
        self.get_json("/v1/send/config").await
    }

    pub async fn send_set_config(
        &self,
        body: &SendSetConfigRequest,
    ) -> anyhow::Result<SendConfigInfo> {
        self.put_json("/v1/send/config", body).await
    }

    // -----------------------------------------------------------------------
    // Direct mode
    // -----------------------------------------------------------------------

    pub async fn direct_invite(
        &self,
        body: &DirectInviteRequest,
    ) -> anyhow::Result<DirectInviteResponse> {
        self.post_json("/v1/direct/invites", body).await
    }

    pub async fn direct_requests(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<DirectPendingResponse> {
        self.get_json(&network_query("/v1/direct/requests", network))
            .await
    }

    pub async fn direct_accept(
        &self,
        peer_id: &str,
        network: Option<&str>,
    ) -> anyhow::Result<OkResponse> {
        let uri = network_query(
            &format!("/v1/direct/requests/{}/accept", urlencoding(peer_id)),
            network,
        );
        self.post_json(&uri, &EmptyBody {}).await
    }

    pub async fn direct_deny(
        &self,
        peer_id: &str,
        network: Option<&str>,
    ) -> anyhow::Result<OkResponse> {
        let uri = network_query(
            &format!("/v1/direct/requests/{}/deny", urlencoding(peer_id)),
            network,
        );
        self.post_json(&uri, &EmptyBody {}).await
    }

    pub async fn direct_kick(
        &self,
        peer_id: &str,
        network: Option<&str>,
    ) -> anyhow::Result<OkResponse> {
        let uri = network_query(
            &format!("/v1/direct/peers/{}/kick", urlencoding(peer_id)),
            network,
        );
        self.post_json(&uri, &EmptyBody {}).await
    }

    pub async fn direct_firewall_show(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<DirectFirewallResponse> {
        self.get_json(&network_query("/v1/direct/firewall", network))
            .await
    }

    pub async fn direct_firewall_off(&self, network: Option<&str>) -> anyhow::Result<OkResponse> {
        let body = DirectNetworkRequest {
            network: network.map(str::to_string),
        };
        self.post_json("/v1/direct/firewall/off", &body).await
    }

    pub async fn direct_firewall_add(
        &self,
        body: &DirectFirewallAddRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/direct/firewall/rules", body).await
    }

    pub async fn direct_firewall_remove(
        &self,
        index: usize,
        network: Option<&str>,
    ) -> anyhow::Result<OkResponse> {
        let uri = network_query(&format!("/v1/direct/firewall/rules/{index}"), network);
        self.delete_json(&uri).await
    }

    pub async fn direct_firewall_reset(&self, network: Option<&str>) -> anyhow::Result<OkResponse> {
        let body = DirectNetworkRequest {
            network: network.map(str::to_string),
        };
        self.post_json("/v1/direct/firewall/reset", &body).await
    }

    pub async fn direct_firewall_flush_conntrack(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<OkResponse> {
        let body = DirectNetworkRequest {
            network: network.map(str::to_string),
        };
        self.post_json("/v1/direct/firewall/conntrack/flush", &body)
            .await
    }

    pub async fn direct_firewall_pending(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<DirectFirewallPendingResponse> {
        self.get_json(&network_query("/v1/direct/firewall/pending", network))
            .await
    }

    pub async fn direct_firewall_accept_suggestion(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<OkResponse> {
        let body = DirectNetworkRequest {
            network: network.map(str::to_string),
        };
        self.post_json("/v1/direct/firewall/pending/accept", &body)
            .await
    }

    pub async fn direct_firewall_reject_suggestion(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<OkResponse> {
        let body = DirectNetworkRequest {
            network: network.map(str::to_string),
        };
        self.post_json("/v1/direct/firewall/pending/reject", &body)
            .await
    }

    pub async fn direct_policy_show(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<DirectPolicyResponse> {
        self.get_json(&network_query("/v1/direct/policy", network))
            .await
    }

    pub async fn direct_policy_set(
        &self,
        body: &DirectPolicySetRequest,
    ) -> anyhow::Result<OkResponse> {
        self.put_json("/v1/direct/policy", body).await
    }

    pub async fn direct_policy_clear(&self, network: Option<&str>) -> anyhow::Result<OkResponse> {
        self.delete_json(&network_query("/v1/direct/policy", network))
            .await
    }

    pub async fn direct_relays_show(
        &self,
        network: Option<&str>,
    ) -> anyhow::Result<DirectRelaysResponse> {
        self.get_json(&network_query("/v1/direct/relays", network))
            .await
    }

    pub async fn direct_relays_set(
        &self,
        body: &DirectRelaysSetRequest,
    ) -> anyhow::Result<OkResponse> {
        self.put_json("/v1/direct/relays", body).await
    }

    pub async fn direct_relays_rotate_token(
        &self,
        body: &DirectRelayTokenRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/direct/relays/token", body).await
    }

    pub async fn direct_keep_alive(
        &self,
        body: &DirectKeepAliveRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/direct/keep-alive", body).await
    }

    pub async fn direct_connect(
        &self,
        contact_id: impl Into<String>,
    ) -> anyhow::Result<OkResponse> {
        let body = DirectConnectRequest {
            contact_id: contact_id.into(),
        };
        self.post_json("/v1/direct/connect", &body).await
    }

    pub async fn direct_connect_allow(
        &self,
        contact_id: impl Into<String>,
    ) -> anyhow::Result<OkResponse> {
        let body = DirectConnectContactRequest {
            contact_id: contact_id.into(),
        };
        self.post_json("/v1/direct/connect/allow", &body).await
    }

    pub async fn direct_connect_pending(&self) -> anyhow::Result<DirectConnectPendingResponse> {
        self.get_json("/v1/direct/connect/pending").await
    }

    pub async fn direct_connect_accept(&self, contact_id: &str) -> anyhow::Result<OkResponse> {
        self.post_json(
            &format!(
                "/v1/direct/connect/pending/{}/accept",
                urlencoding(contact_id)
            ),
            &EmptyBody {},
        )
        .await
    }

    pub async fn direct_connect_deny(&self, contact_id: &str) -> anyhow::Result<OkResponse> {
        self.post_json(
            &format!(
                "/v1/direct/connect/pending/{}/deny",
                urlencoding(contact_id)
            ),
            &EmptyBody {},
        )
        .await
    }

    pub async fn direct_connect_rotate(&self) -> anyhow::Result<DirectContactResponse> {
        self.post_json("/v1/direct/connect/rotate", &EmptyBody {})
            .await
    }

    // -----------------------------------------------------------------------
    // Bootstrap / lifecycle (phase-2 stubs on server)
    // -----------------------------------------------------------------------

    pub async fn network_create(&self, body: &NetworkCreateRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/networks", body).await
    }

    pub async fn network_join(&self, body: &NetworkJoinRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/networks/join", body).await
    }

    pub async fn network_leave(&self, body: &NetworkLeaveRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/networks/leave", body).await
    }

    pub async fn reset(&self, body: &ResetRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/reset", body).await
    }

    pub async fn validate_config(
        &self,
        body: &ValidateConfigRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/config/validate", body).await
    }

    pub async fn update(&self, body: &UpdateRequest) -> anyhow::Result<CoreUpdateStatus> {
        self.post_json("/v1/update", body).await
    }

    pub async fn update_check(&self) -> anyhow::Result<CoreUpdateStatus> {
        self.get_json("/v1/update").await
    }

    pub async fn update_status(&self) -> anyhow::Result<CoreUpdateStatus> {
        self.update_check().await
    }

    // -----------------------------------------------------------------------
    // Low-level HTTP
    // -----------------------------------------------------------------------

    pub async fn get_json<T: DeserializeOwned>(&self, uri: &str) -> anyhow::Result<T> {
        self.request_json("GET", uri, None::<()>).await
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        uri: &str,
        body: &B,
    ) -> anyhow::Result<T> {
        self.request_json("POST", uri, Some(body)).await
    }

    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        uri: &str,
        body: &B,
    ) -> anyhow::Result<T> {
        self.request_json("PUT", uri, Some(body)).await
    }

    pub async fn delete_json<T: DeserializeOwned>(&self, uri: &str) -> anyhow::Result<T> {
        self.request_json("DELETE", uri, None::<()>).await
    }

    async fn request_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: &str,
        uri: &str,
        body: Option<B>,
    ) -> anyhow::Result<T> {
        let response = self.send(method, uri, body.as_ref()).await?;
        decode_response(method, uri, response).await
    }

    /// Consume a `text/event-stream` response, handing each event to
    /// `on_event` as it arrives. Returns once `stop_on` matches an event or the
    /// daemon closes the stream.
    async fn sse<T, F>(
        &self,
        uri: &str,
        label: &str,
        on_event: &mut F,
        stop_on: impl Fn(&T) -> bool,
    ) -> anyhow::Result<()>
    where
        T: DeserializeOwned,
        F: FnMut(T) -> anyhow::Result<()>,
    {
        let res = self.send("GET", uri, None::<&EmptyBody>).await?;
        let status = res.status().as_u16();
        let mut body = res.into_body();
        if !(200..300).contains(&status) {
            let bytes = body
                .collect()
                .await
                .context("read Local API body")?
                .to_bytes();
            if let Ok(err) = serde_json::from_slice::<ApiError>(&bytes) {
                bail!("{}", format_api_error(&err.code, &err.message));
            }
            bail!("{label} SSE failed ({status})");
        }

        let mut decoder = SseDecoder::default();
        while let Some(frame) = body.frame().await {
            let frame = frame.with_context(|| format!("read {label} SSE stream"))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            for block in decoder.push(&data) {
                if dispatch_sse_block(&block, on_event, &stop_on)? {
                    return Ok(());
                }
            }
        }
        if let Some(block) = decoder.finish() {
            dispatch_sse_block(&block, on_event, &stop_on)?;
        }
        Ok(())
    }

    async fn send<B: Serialize>(
        &self,
        method: &str,
        uri: &str,
        body: Option<&B>,
    ) -> anyhow::Result<Response<Incoming>> {
        let mut builder = Request::builder().method(method).uri(uri);
        let req = if let Some(b) = body {
            builder = builder.header("content-type", "application/json");
            let bytes = serde_json::to_vec(b)?;
            builder.body(Full::new(Bytes::from(bytes)))?
        } else {
            builder.body(Full::new(Bytes::new()))?
        };
        self.send_request(req).await
    }

    async fn send_request<B>(&self, request: Request<B>) -> anyhow::Result<Response<Incoming>>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let stream = match self.daemon.connect().await {
            Ok(stream) => stream,
            Err(ConnectError::NotRunning) => {
                bail!(format_api_error(&ApiErrorCode::DaemonNotRunning, ""))
            }
            Err(ConnectError::Refused(refusal)) => bail!(refusal),
        };

        let io = match stream {
            #[cfg(unix)]
            ClientStream::Unix(s) => TokioIo::new(s),
            #[cfg(windows)]
            ClientStream::Windows(s) => TokioIo::new(s),
        };

        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .context("HTTP handshake with Local API")?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(?e, "Local API client connection closed");
            }
        });

        sender
            .send_request(request)
            .await
            .context("send Local API request")
    }
}

async fn decode_response<T: DeserializeOwned>(
    method: &str,
    uri: &str,
    response: Response<Incoming>,
) -> anyhow::Result<T> {
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .context("read Local API body")?
        .to_bytes();
    if !status.is_success() {
        if let Ok(err) = serde_json::from_slice::<ApiError>(&bytes) {
            bail!("{}", format_api_error(&err.code, &err.message));
        }
        bail!(
            "Local API {method} {uri} failed ({}): {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        );
    }
    serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "decode Local API response for {method} {uri}: {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

fn network_query(base: &str, network: Option<&str>) -> String {
    match network {
        Some(n) => format!("{base}?network={}", urlencoding(n)),
        None => base.to_string(),
    }
}

fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Splits an SSE byte stream into event blocks (separated by a blank line),
/// across arbitrary chunk boundaries.
#[derive(Default)]
struct SseDecoder {
    buf: Vec<u8>,
}

impl SseDecoder {
    fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(chunk);
        let mut blocks = Vec::new();
        while let Some(end) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let block: Vec<u8> = self.buf.drain(..end + 2).collect();
            blocks.push(String::from_utf8_lossy(&block[..end]).into_owned());
        }
        blocks
    }

    fn finish(self) -> Option<String> {
        (!self.buf.is_empty()).then(|| String::from_utf8_lossy(&self.buf).into_owned())
    }
}

/// Handles the `data:` lines of one SSE block. Returns true once `stop_on`
/// matched.
fn dispatch_sse_block<T, F>(
    block: &str,
    on_event: &mut F,
    stop_on: &impl Fn(&T) -> bool,
) -> anyhow::Result<bool>
where
    F: FnMut(T) -> anyhow::Result<()>,
    T: DeserializeOwned,
{
    for line in block.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if let Ok(event) = serde_json::from_str::<T>(data) {
            let done = stop_on(&event);
            on_event(event)?;
            if done {
                return Ok(true);
            }
        } else if let Ok(err) = serde_json::from_str::<ApiError>(data) {
            bail!("{}", format_api_error(&err.code, &err.message));
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_decoder_splits_events_across_chunks() {
        let mut decoder = SseDecoder::default();
        assert!(decoder.push(b"data: {\"a\"").is_empty());
        assert_eq!(decoder.push(b":1}\n\ndata: 2\n"), vec!["data: {\"a\":1}"]);
        assert_eq!(
            decoder.push(b"\n: keep-alive\n\n"),
            vec!["data: 2", ": keep-alive"]
        );
        assert!(decoder.finish().is_none());
    }

    #[test]
    fn sse_decoder_keeps_an_unterminated_tail() {
        let mut decoder = SseDecoder::default();
        assert!(decoder.push(b"data: 3").is_empty());
        assert_eq!(decoder.finish().as_deref(), Some("data: 3"));
    }

    #[test]
    fn dispatch_stops_on_matching_event() {
        let mut seen = Vec::new();
        let done = dispatch_sse_block::<u32, _>(
            "event: x\ndata: 1\ndata: 2",
            &mut |v| {
                seen.push(v);
                Ok(())
            },
            &|v| *v == 1,
        )
        .unwrap();
        assert!(done);
        assert_eq!(seen, vec![1]);
    }

    #[test]
    fn ping_lost_probe_does_not_end_the_stream() {
        let mut seen = Vec::new();
        let done = dispatch_sse_block::<PingEvent, _>(
            r#"data: {"type":"lost","seq":4,"reason":"ping timeout"}"#,
            &mut |event| {
                seen.push(event);
                Ok(())
            },
            &|event| matches!(event, PingEvent::Summary(_)),
        )
        .unwrap();
        assert!(!done);
        assert!(matches!(seen.as_slice(), [PingEvent::Lost(l)] if l.seq == 4));
    }

    #[test]
    fn dispatch_surfaces_api_errors() {
        let err = dispatch_sse_block::<u32, _>(
            r#"data: {"code":"internal","message":"seq=1 timeout"}"#,
            &mut |_| Ok(()),
            &|_| false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("seq=1 timeout"), "{err}");
    }

    /// Asks to send `path`. Fails if that reaches for the daemon, and returns
    /// why the client itself refused.
    #[cfg(unix)]
    async fn refusal_before_any_request(path: &Path) -> String {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let daemon = tokio::net::UnixListener::bind(&socket).unwrap();
        let client = TunnetClient::with_path(&socket);
        let error = tokio::select! {
            biased;
            _ = daemon.accept() => panic!("asked the daemon to send it"),
            sent = client.transfers_send(path, "receiver", None) => sent.unwrap_err(),
        };
        format!("{error:#}")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_the_caller_cannot_read_is_refused_before_any_request() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("photos/2024/secret.jpg");
        std::fs::create_dir_all(secret.parent().unwrap()).unwrap();
        std::fs::write(&secret, "secret").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&secret).is_ok() {
            return; // root reads everything
        }

        for path in [&secret, &dir.path().join("photos")] {
            let refusal = refusal_before_any_request(path).await;
            assert!(refusal.contains(secret.to_str().unwrap()), "{refusal}");
            assert!(refusal.contains("Permission denied"), "{refusal}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_files_and_directories_that_exist_are_sent() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.jpg");
        let special = dir.path().join("special");
        let _special = std::os::unix::net::UnixListener::bind(&special).unwrap();

        let refusal = refusal_before_any_request(&missing).await;
        assert!(refusal.contains("No such file"), "{refusal}");
        let refusal = refusal_before_any_request(&special).await;
        assert!(
            refusal.contains("neither a file nor a directory"),
            "{refusal}"
        );
    }

    /// Answers like a daemon from before uploads, until it is dropped.
    #[cfg(unix)]
    fn old_daemon(socket: &Path) -> tokio::task::JoinHandle<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        let meta = MetaInfo {
            api_version: 2,
            daemon_version: "0.10.5".into(),
            mode: tunnet_common::local_api::NodeModeApi::Direct,
            features: vec![],
            permissions: vec![],
        };
        let meta = serde_json::to_string(&meta).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut connection, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let read = connection.read(&mut request).await.unwrap();
                let (status, body) = if request[..read].starts_with(b"GET /v1/meta ") {
                    ("200 OK", meta.as_str())
                } else {
                    (
                        "415 Unsupported Media Type",
                        "Expected request with `Content-Type`",
                    )
                };
                let len = body.len();
                let answer = format!("HTTP/1.1 {status}\r\ncontent-length: {len}\r\n\r\n{body}");
                connection.write_all(answer.as_bytes()).await.unwrap();
            }
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_old_daemon_has_to_be_updated_before_it_takes_files() {
        let dir = tempfile::tempdir().unwrap();
        let photo = dir.path().join("photo.jpg");
        std::fs::write(&photo, "pixels").unwrap();
        let socket = dir.path().join("api.sock");
        let daemon = old_daemon(&socket);

        let client = TunnetClient::with_path(&socket);
        let refused = client.transfers_send(&photo, "db", None).await.unwrap_err();

        assert_eq!(
            refused.to_string(),
            "tunnetd 0.10.5 is too old to take files from this client: update tunnetd"
        );
        daemon.abort();
    }
}
