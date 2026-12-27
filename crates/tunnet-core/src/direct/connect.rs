//! 2-peer Direct connect via contact IDs (`tt_…`).

use std::collections::HashSet;

#[cfg(feature = "local_api")]
use anyhow::Context;
#[cfg(feature = "local_api")]
use iroh::{EndpointId, endpoint::RecvStream};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

#[cfg(feature = "local_api")]
use crate::direct::CONNECT_ALPN;
use crate::direct::contact::contact_id_from_hex;
#[cfg(feature = "local_api")]
use crate::direct::contact::{contact_id_from_endpoint, parse_contact_id};
#[cfg(feature = "local_api")]
use crate::direct::membership::DocsMembership;
#[cfg(feature = "local_api")]
use crate::identity::AgentIdentity;
#[cfg(feature = "local_api")]
use tunnet_common::local_api::DirectConnectPendingInfo;

#[cfg(feature = "local_api")]
use crate::local_api::LocalApiState;
#[cfg(feature = "local_api")]
use crate::state::DirectState;
use crate::state::StatePaths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectPending {
    pub contact_id: String,
    pub endpoint_id: String,
    pub hostname: String,
    pub received_at: Timestamp,
}

/// More than anyone goes through by hand. Each member has one request, and
/// beyond this new ones are refused, so nobody pushes out that of another.
const MAX_PENDING: usize = 128;
/// In bytes. A longer hostname is not valid.
const MAX_HOSTNAME_LEN: usize = 63;

/// Held from reading the list of waiting requests until it is written back.
static PENDING: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

#[cfg(feature = "local_api")]
fn load_allowlist(state: &LocalApiState) -> anyhow::Result<HashSet<String>> {
    Ok(crate::agent_config::load_connect_allowlist(
        &state.node.paths,
    ))
}

#[cfg(feature = "local_api")]
fn save_allowlist(state: &LocalApiState, set: &HashSet<String>) -> anyhow::Result<()> {
    crate::agent_config::save_connect_allowlist(&state.node.paths, set.iter().cloned())
}

fn load_pending(paths: &StatePaths) -> anyhow::Result<Vec<ConnectPending>> {
    let p = paths.connect_pending_file();
    if !p.exists() {
        return Ok(vec![]);
    }
    Ok(serde_json::from_slice(&std::fs::read(&p)?)?)
}

/// Changes the list of waiting requests, unless `change` fails. A list that
/// cannot be read counts as empty.
fn change_pending<T>(
    paths: &StatePaths,
    change: impl FnOnce(&mut Vec<ConnectPending>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let _pending = PENDING.lock();
    let mut list = load_pending(paths).unwrap_or_default();
    let changed = change(&mut list)?;
    paths.ensure()?;
    tunnet_common::persistence::atomic_write(
        paths.connect_pending_file(),
        serde_json::to_vec_pretty(&list)?,
    )?;
    Ok(changed)
}

/// Gives a member a route and lets it pass the transport check.
#[cfg(feature = "local_api")]
fn install_peer_route(
    state: &LocalApiState,
    endpoint: EndpointId,
    hostname: &str,
    ip: std::net::Ipv4Addr,
) -> anyhow::Result<()> {
    let node = &state.node;
    let network = node.persisted.require_direct_network(None)?;
    let network_id = network.network_id;
    let hex = endpoint.to_string();
    let change_route = |added: &[tunnet_common::PeerEntry], removed: &[String]| {
        node.routes.apply_peer_delta(
            network_id,
            added,
            removed,
            node.routes.version() + 1,
            &node.endpoint_id_hex(),
            &network.network_name,
        );
    };
    let route = tunnet_common::PeerEntry {
        ip,
        endpoint_id: hex.clone(),
        hostname: hostname.to_string(),
        tags: vec!["connect".into()],
        ssh_host_key: None,
    };
    change_route(&[route], &[]);
    let auth = node.direct_auth.as_ref();
    let had_access = auth.is_some_and(|auth| auth.contains_network(&hex, network_id));
    if let Some(auth) = auth {
        auth.insert(hex.clone(), network_id);
    }
    // In this order, so that a removal in the meantime wins.
    if let Err(no_member) = require_member(state, network, &endpoint) {
        let docs = node.docs_for(network_id);
        let is_removed = docs.is_none_or(|docs| docs.revoked_snapshot().contains(&hex));
        // The new record of a member may not have arrived yet.
        if let Some(auth) = auth
            && (is_removed || !had_access)
        {
            auth.remove_network(&hex, network_id);
        }
        change_route(&[], &[hex]);
        return Err(no_member);
    }
    Ok(())
}

#[cfg(feature = "local_api")]
fn peer_hostname(peer: &crate::routing::PeerInfo) -> &str {
    if peer.hostname.is_empty() {
        "peer"
    } else {
        peer.hostname.as_str()
    }
}

/// Returns the network's membership if it has `peer` as a member.
#[cfg(feature = "local_api")]
fn require_member<'a>(
    state: &'a LocalApiState,
    network: &DirectState,
    peer: &EndpointId,
) -> anyhow::Result<&'a DocsMembership> {
    let docs = state
        .node
        .docs_for(network.network_id)
        .context("the network is not running")?;
    anyhow::ensure!(
        docs.is_member(peer),
        "contact not found among the members of '{}'",
        network.network_name
    );
    Ok(docs)
}

/// Dials a member of the network and sends `message` with this node's network
/// grant. Returns the stream for the answer.
///
/// The grant holds the network's content key. So nobody else is dialled, and
/// someone removed before it is sent does not get it either.
#[cfg(feature = "local_api")]
async fn send_to_member(
    state: &LocalApiState,
    network: &DirectState,
    peer: EndpointId,
    mut message: serde_json::Value,
) -> anyhow::Result<RecvStream> {
    require_member(state, network, &peer)?;
    let conn = state
        .node
        .endpoint
        .connect(peer, CONNECT_ALPN)
        .await
        .context("dial contact")?;
    let (mut send, recv) = conn.open_bi().await.context("open bi")?;

    let docs = require_member(state, network, &peer)?;
    let grant = docs.current_grant().context("missing network grant")?;
    message["grant"] = serde_json::to_value(grant)?;
    let bytes = serde_json::to_vec(&message)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.finish()?;
    Ok(recv)
}

/// Initiate a connect dial to a remote contact id.
#[cfg(feature = "local_api")]
pub async fn request_connect(state: &LocalApiState, contact_id: &str) -> anyhow::Result<String> {
    let direct = state.node.persisted.require_direct_network(None)?;
    let peer = parse_contact_id(contact_id).context("parse contact id")?;
    let hostname = direct.hostname.clone();
    let self_hex = state.node.endpoint_id_hex();

    let request = serde_json::json!({
        "type": "connect_request",
        "contact_id": contact_id_from_endpoint(&state.node.endpoint.id()),
        "endpoint_id": self_hex,
        "hostname": hostname,
    });
    let mut recv = send_to_member(state, direct, peer, request).await?;

    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let n = u32::from_be_bytes(len_buf) as usize;
    if n > 64 * 1024 {
        anyhow::bail!("oversized connect response");
    }
    let mut body = vec![0u8; n];
    recv.read_exact(&mut body).await?;
    let resp: serde_json::Value = serde_json::from_slice(&body)?;
    match resp.get("status").and_then(|v| v.as_str()) {
        Some("accepted") => {
            let peer_hex = format!("{peer}");
            let route = state
                .node
                .routes
                .lookup_endpoint_in(direct.network_id, &peer_hex);
            let Some(verified) = route else {
                // Removed before it accepted, and its route already with it.
                require_member(state, direct, &peer)?;
                anyhow::bail!("the contact accepted, but there is no route to it");
            };
            let peer_ip = verified.ip;
            let peer_host = resp
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or(peer_hostname(&verified));
            let peer_host = peer_host.to_string();
            install_peer_route(state, peer, &peer_host, peer_ip)?;
            Ok(format!("Connected to {contact_id} ({peer_ip})"))
        }
        Some("pending") => Ok(format!(
            "Connection request sent to {contact_id}; waiting for peer approval \
             (`tunnet connect pending` on the remote side)."
        )),
        Some("denied") => anyhow::bail!("remote denied the connection"),
        other => anyhow::bail!("unexpected connect response: {other:?}"),
    }
}

#[cfg(feature = "local_api")]
pub fn allow_contact(state: &LocalApiState, contact_id: &str) -> anyhow::Result<String> {
    let _ = state.node.persisted.require_direct_network(None)?;
    let _ = parse_contact_id(contact_id)?;
    let mut set = load_allowlist(state)?;
    set.insert(contact_id.to_string());
    save_allowlist(state, &set)?;
    Ok(format!("Pre-approved {contact_id}"))
}

#[cfg(feature = "local_api")]
pub fn list_pending(state: &LocalApiState) -> anyhow::Result<Vec<DirectConnectPendingInfo>> {
    let _ = state.node.persisted.require_direct_network(None)?;
    let list = load_pending(&state.node.paths)?;
    Ok(list
        .into_iter()
        .map(|p| DirectConnectPendingInfo {
            contact_id: p.contact_id,
            endpoint_id: p.endpoint_id,
            hostname: p.hostname,
            received_at: p.received_at.to_string(),
        })
        .collect())
}

#[cfg(feature = "local_api")]
pub async fn accept_pending(state: &LocalApiState, contact_id: &str) -> anyhow::Result<String> {
    let direct = state.node.persisted.require_direct_network(None)?.clone();
    let pending = change_pending(&state.node.paths, |list| {
        let idx = list.iter().position(|p| p.contact_id == contact_id);
        let idx = idx.with_context(|| format!("no pending connect from {contact_id}"))?;
        Ok(list.remove(idx))
    })?;

    let peer: EndpointId = pending
        .endpoint_id
        .parse()
        .context("parse pending endpoint")?;
    require_member(state, &direct, &peer)?;
    let verified = state
        .node
        .routes
        .lookup_endpoint_in(direct.network_id, &peer.to_string())
        .context("there is no route to the contact")?;
    let peer_ip = verified.ip;
    install_peer_route(state, peer, &pending.hostname, peer_ip)?;

    // Best-effort: dial back to notify acceptance.
    let notice = serde_json::json!({
        "type": "connect_accepted",
        "status": "accepted",
        "ipv4": state.node.self_ipv4.to_string(),
        "hostname": direct.hostname,
    });
    let _ = send_to_member(state, &direct, peer, notice).await;

    Ok(format!(
        "Accepted {contact_id}; peer route {} installed",
        peer_ip
    ))
}

#[cfg(feature = "local_api")]
pub fn deny_pending(state: &LocalApiState, contact_id: &str) -> anyhow::Result<String> {
    let _ = state.node.persisted.require_direct_network(None)?;
    change_pending(&state.node.paths, |list| {
        let before = list.len();
        list.retain(|p| p.contact_id != contact_id);
        anyhow::ensure!(list.len() < before, "no pending connect from {contact_id}");
        Ok(())
    })?;
    Ok(format!("Denied {contact_id}"))
}

#[cfg(feature = "local_api")]
pub async fn rotate_identity(state: &LocalApiState) -> anyhow::Result<String> {
    if state.node.persisted.direct_networks().is_empty() {
        anyhow::bail!("no Direct networks joined");
    }
    let new_id = AgentIdentity::generate();
    let policy = crate::secret_store::SealPolicy::from_env_and_flag(false);
    crate::secret_store::change_agent(&state.node.paths, policy, |saved| {
        saved.identity = new_id.clone();
        Ok(())
    })?;
    let contact = contact_id_from_endpoint(
        &new_id
            .endpoint_id_hex()
            .parse()
            .context("parse new endpoint")?,
    );
    Ok(contact)
}

/// Handle an inbound connect request (CONNECT_ALPN). Grant is verified by the caller.
/// Whatever the request says, it is from `remote_hex`.
pub async fn handle_inbound_connect(
    paths: &StatePaths,
    remote_hex: &str,
    body: &[u8],
    allowlist: &HashSet<String>,
    self_hostname: &str,
    self_ipv4: std::net::Ipv4Addr,
) -> anyhow::Result<(bool, Vec<u8>)> {
    let req: serde_json::Value = serde_json::from_slice(body)?;
    if req.get("type").and_then(|v| v.as_str()) != Some("connect_request") {
        anyhow::bail!("not a connect request");
    }
    let contact_id = contact_id_from_hex(remote_hex)?;
    let mut hostname = req
        .get("hostname")
        .and_then(|v| v.as_str())
        .unwrap_or("peer")
        .to_string();
    hostname.truncate(hostname.floor_char_boundary(MAX_HOSTNAME_LEN));

    if allowlist.contains(&contact_id) {
        let resp = serde_json::json!({
            "type": "connect_response",
            "status": "accepted",
            "ipv4": self_ipv4.to_string(),
            "hostname": self_hostname,
        });
        return Ok((true, serde_json::to_vec(&resp)?));
    }

    let waits = change_pending(paths, |list| {
        let before = list.len();
        list.retain(|p| p.endpoint_id != remote_hex);
        let has_room = list.len() < before || before < MAX_PENDING;
        if has_room {
            list.push(ConnectPending {
                contact_id,
                endpoint_id: remote_hex.to_string(),
                hostname,
                received_at: Timestamp::now(),
            });
        }
        Ok(has_room)
    })?;
    if !waits {
        tracing::warn!(
            peer = remote_hex,
            "refused a connect request: too many are waiting"
        );
    }

    let resp = serde_json::json!({
        "type": "connect_response",
        "status": if waits { "pending" } else { "denied" },
    });
    Ok((false, serde_json::to_vec(&resp)?))
}

#[cfg(all(test, feature = "local_api"))]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::{Method, StatusCode};
    use axum::response::Response;
    use iroh::Endpoint;
    use iroh::address_lookup::memory::MemoryLookup;
    use iroh::endpoint::{Connection, Incoming, presets};
    use rstest::rstest;
    use serde_json::{Value, json};
    use tunnet_common::local_api::permissions::SEND;
    use tunnet_common::local_api::{ApiError, ApiErrorCode, OkResponse};

    use super::*;
    use crate::local_api::auth::PeerIdentity;
    use crate::local_api::test_support::{
        ApiFixture, ApiRouter, body_text, expect_denied, json_request,
    };

    /// Someone the node can reach, who watches who dials them on [`CONNECT_ALPN`].
    struct Contact {
        endpoint: Endpoint,
    }

    /// The content key in what a dialler sent, or `None` if it sent nothing.
    type ReceivedKey = Option<String>;

    impl Contact {
        async fn reachable_from(api: &ApiFixture) -> Self {
            let endpoint = Endpoint::builder(presets::Minimal)
                .alpns(vec![CONNECT_ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            let lookup = MemoryLookup::new();
            lookup.add_endpoint_info(endpoint.addr());
            let node = &api.state.node.endpoint;
            node.address_lookup().unwrap().add(lookup);
            Self { endpoint }
        }

        fn contact_id(&self) -> String {
            contact_id_from_endpoint(&self.endpoint.id())
        }

        /// The next dial, before its handshake. The node also dials members on
        /// other protocols, by itself.
        async fn next_dial(&self) -> Incoming {
            loop {
                let incoming = self.endpoint.accept().await.unwrap();
                let hello = incoming.decrypt().unwrap();
                let mut protocols = hello.alpns().unwrap().map(Result::unwrap);
                if protocols.any(|protocol| protocol == CONNECT_ALPN) {
                    return incoming;
                }
                incoming.refuse();
            }
        }

        /// Runs `request` and returns what each dial up to its end brought.
        /// Whoever dials gets `answer`.
        async fn watch(
            &self,
            answer: &str,
            request: impl Future<Output = Response>,
        ) -> (Response, Vec<ReceivedKey>) {
            let bystander = Endpoint::bind(presets::Minimal).await.unwrap();
            let request = async {
                let response = request.await;
                // Dials arrive in order, so every one that the request made
                // comes before this one.
                let conn = bystander.connect(self.endpoint.addr(), CONNECT_ALPN);
                conn.await.unwrap().closed().await;
                response
            };
            let watch = async {
                let mut received = Vec::new();
                loop {
                    let Ok(conn) = self.next_dial().await.await else {
                        received.push(None);
                        continue;
                    };
                    if conn.remote_id() == bystander.id() {
                        return received;
                    }
                    received.push(receive(&conn, answer).await.ok());
                }
            };
            tokio::join!(request, watch)
        }
    }

    async fn receive(conn: &Connection, answer: &str) -> anyhow::Result<String> {
        receive_and_answer_after(conn, answer, async {}).await
    }

    async fn receive_and_answer_after(
        conn: &Connection,
        answer: &str,
        meanwhile: impl Future<Output = ()>,
    ) -> anyhow::Result<String> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let mut len = [0; 4];
        recv.read_exact(&mut len).await?;
        let mut message = vec![0; u32::from_be_bytes(len) as usize];
        recv.read_exact(&mut message).await?;
        let message: Value = serde_json::from_slice(&message)?;
        let key = &message["grant"]["content_key"];
        let key = key.as_str().context("no content key")?;
        meanwhile.await;

        let answer = json!({ "status": answer }).to_string();
        let answer = [&(answer.len() as u32).to_be_bytes(), answer.as_bytes()].concat();
        // Not everyone who dials stays for the answer.
        if send.write_all(&answer).await.is_ok() && send.finish().is_ok() {
            conn.closed().await;
        }
        Ok(key.into())
    }

    fn content_key(api: &ApiFixture) -> ReceivedKey {
        let network = api.state.node.persisted.require_direct_network(None);
        network.unwrap().content_key.clone()
    }

    async fn ask_to_connect(api: &ApiFixture, caller: PeerIdentity, contact: &Contact) -> Response {
        let body = json!({ "contact_id": contact.contact_id() });
        let request = json_request(Method::POST, "/v1/direct/connect", body);
        api.call(ApiRouter::Mesh, caller, request).await
    }

    async fn expect_not_a_member(response: Response) {
        let status = response.status();
        let body = body_text(response).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "not refused: {body}");
        let error: ApiError = serde_json::from_str(&body).unwrap();
        assert_eq!(error.code, ApiErrorCode::NotFound);
        assert_eq!(
            error.message,
            "contact not found among the members of 'home'"
        );
    }

    #[derive(Debug, Clone, Copy)]
    enum Outsider {
        NeverAdmitted,
        Removed,
        MemberOfAnotherNetwork,
        RemovedMemberOfAnotherNetwork,
    }

    impl Outsider {
        async fn meet(self, api: &ApiFixture) -> Contact {
            let contact = Contact::reachable_from(api).await;
            let id = contact.endpoint.id();
            if let Self::Removed | Self::RemovedMemberOfAnotherNetwork = self {
                api.admit(id, api.address(1)).await;
                api.remove(id).await;
            }
            if let Self::MemberOfAnotherNetwork | Self::RemovedMemberOfAnotherNetwork = self {
                api.add_member_of_another_network(id, "outsider");
            }
            contact
        }
    }

    #[rstest]
    #[tokio::test]
    async fn a_request_to_connect_to_an_outsider_is_refused_without_dialling_them(
        #[values(
            Outsider::NeverAdmitted,
            Outsider::Removed,
            Outsider::MemberOfAnotherNetwork,
            Outsider::RemovedMemberOfAnotherNetwork
        )]
        outsider: Outsider,
    ) {
        let api = ApiFixture::new().await;
        let contact = outsider.meet(&api).await;

        let request = ask_to_connect(&api, PeerIdentity::OtherUser, &contact);
        let (response, received) = contact.watch("pending", request).await;

        assert_eq!(received, [], "the outsider was dialled");
        expect_not_a_member(response).await;
    }

    #[tokio::test]
    async fn a_member_removed_while_being_dialled_receives_nothing() {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        let id = contact.endpoint.id();
        api.admit(id, api.address(1)).await;

        let request = ask_to_connect(&api, PeerIdentity::OtherUser, &contact);
        let remove = async {
            let dial = contact.next_dial().await;
            // The dial cannot end before it is taken.
            api.remove(id).await;
            // The node may hang up before the handshake is over here.
            receive(&dial.await.ok()?, "pending").await.ok()
        };
        let (response, received) = tokio::join!(request, remove);

        assert_eq!(received, None);
        expect_not_a_member(response).await;
    }

    fn passes_the_transport_check(api: &ApiFixture, id: EndpointId) -> bool {
        let auth = api.state.node.direct_auth.as_ref().unwrap();
        auth.contains(&id.to_string())
    }

    fn has_a_route(api: &ApiFixture, id: EndpointId) -> bool {
        let routes = &api.state.node.routes;
        routes.lookup_endpoint(&id.to_string()).is_some()
    }

    #[tokio::test]
    async fn a_contact_removed_before_it_accepts_is_not_put_back() {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        let id = contact.endpoint.id();
        api.admit(id, api.address(1)).await;

        let request = ask_to_connect(&api, PeerIdentity::OtherUser, &contact);
        // The node is half-way through applying the removal: only the routes lag.
        let remove = async {
            api.docs().kick_peer(&id.to_string()).await.unwrap();
            let auth = api.state.node.direct_auth.as_ref().unwrap();
            api.docs().evict_revoked_from_auth(auth);
        };
        let accept = async {
            let conn = contact.next_dial().await.await.unwrap();
            receive_and_answer_after(&conn, "accepted", remove).await
        };
        let (response, received) = tokio::join!(request, accept);

        received.unwrap();
        assert!(!passes_the_transport_check(&api, id), "it is back");
        assert!(!has_a_route(&api, id));
        expect_not_a_member(response).await;
    }

    #[tokio::test]
    async fn a_contact_removed_with_its_route_before_it_accepts_is_not_a_member() {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        let id = contact.endpoint.id();
        api.admit(id, api.address(1)).await;

        let request = ask_to_connect(&api, PeerIdentity::OtherUser, &contact);
        let remove = async {
            api.docs().kick_peer(&id.to_string()).await.unwrap();
            let node = &api.state.node;
            let network = node.persisted.require_direct_network(None).unwrap();
            node.routes.apply_peer_delta(
                network.network_id,
                &[],
                &[id.to_string()],
                node.routes.version() + 1,
                &node.endpoint_id_hex(),
                &network.network_name,
            );
        };
        let accept = async {
            let conn = contact.next_dial().await.await.unwrap();
            receive_and_answer_after(&conn, "accepted", remove).await
        };
        let (response, received) = tokio::join!(request, accept);

        received.unwrap();
        assert!(!has_a_route(&api, id));
        expect_not_a_member(response).await;
    }

    #[tokio::test]
    async fn this_node_still_resolves_its_own_name_after_a_connect() {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        let address = api.address(1);
        api.admit(contact.endpoint.id(), address).await;
        let resolved = || {
            let routes = &api.state.node.routes;
            let own = api.state.node.self_ipv4;
            let name = routes.resolve_dns_ptr(own).expect("this node has no name");
            assert_eq!(routes.resolve_dns_a(&name), Some(own));
        };
        resolved();

        let request = ask_to_connect(&api, PeerIdentity::OtherUser, &contact);
        let (response, _) = contact.watch("accepted", request).await;
        assert_eq!(response.status(), StatusCode::OK);
        resolved();

        // Taking a route back must not cost it either.
        api.docs()
            .kick_peer(&contact.endpoint.id().to_string())
            .await
            .unwrap();
        install_peer_route(&api.state, contact.endpoint.id(), "contact", address).unwrap_err();
        resolved();
    }

    /// As when someone else was removed, and the new record of this member has not
    /// arrived yet.
    #[tokio::test]
    async fn a_contact_without_a_record_loses_no_access_it_had() {
        let api = ApiFixture::new().await;
        let auth = api.state.node.direct_auth.as_ref().unwrap();
        let network_id = api.state.node.persisted.primary_network_id().unwrap();
        let [member, stranger] = [(); 2].map(|()| iroh::SecretKey::generate().public());
        auth.insert(member.to_string(), network_id);

        for (id, had_access) in [(member, true), (stranger, false)] {
            let installed = install_peer_route(&api.state, id, "contact", api.address(1));

            installed.unwrap_err();
            assert_eq!(passes_the_transport_check(&api, id), had_access);
            assert!(!has_a_route(&api, id));
        }
    }

    /// The removal comes after the check that every caller makes first.
    #[tokio::test]
    async fn a_contact_removed_before_its_route_is_written_is_not_put_back() {
        let api = ApiFixture::new().await;
        let id = iroh::SecretKey::generate().public();
        let address = api.address(1);
        api.admit(id, address).await;
        api.remove(id).await;

        let installed = install_peer_route(&api.state, id, "contact", address);

        assert!(!passes_the_transport_check(&api, id), "it is back");
        assert!(!has_a_route(&api, id));
        assert!(installed.is_err());
    }

    #[rstest]
    #[case::accepted("accepted", "Connected to ")]
    #[case::pending("pending", "Connection request sent to ")]
    #[tokio::test]
    async fn an_ordinary_account_asks_a_member_to_connect(
        #[case] answer: &str,
        #[case] outcome: &str,
    ) {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        api.admit(contact.endpoint.id(), api.address(1)).await;

        let request = ask_to_connect(&api, PeerIdentity::OtherUser, &contact);
        let (response, received) = contact.watch(answer, request).await;

        assert_eq!(received, [content_key(&api)]);
        assert_eq!(response.status(), StatusCode::OK);
        let done: OkResponse = serde_json::from_str(&body_text(response).await).unwrap();
        let expected = format!("{outcome}{}", contact.contact_id());
        assert!(done.message.starts_with(&expected), "{}", done.message);
    }

    #[tokio::test]
    async fn asking_to_connect_is_refused_to_a_caller_without_the_right_to_send() {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        api.admit(contact.endpoint.id(), api.address(1)).await;

        let request = ask_to_connect(&api, PeerIdentity::Unverified, &contact);
        let (response, received) = contact.watch("accepted", request).await;

        expect_denied(response, SEND).await;
        assert_eq!(received, []);
    }

    #[tokio::test]
    async fn a_member_left_out_by_an_address_clash_is_asked_to_connect() {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        api.admit(contact.endpoint.id(), api.address(0)).await;
        let id = contact.endpoint.id().to_string();
        assert!(api.state.node.routes.lookup_endpoint(&id).is_none());

        let request = ask_to_connect(&api, PeerIdentity::OtherUser, &contact);
        let (response, received) = contact.watch("pending", request).await;

        assert_eq!(received, [content_key(&api)]);
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Has the node accept a request that names `contact` as its sender.
    async fn accept_request_from(api: &ApiFixture, contact: &Contact) -> Response {
        let contact_id = contact.contact_id();
        let pending = ConnectPending {
            contact_id: contact_id.clone(),
            endpoint_id: contact.endpoint.id().to_string(),
            hostname: "contact".into(),
            received_at: Timestamp::now(),
        };
        change_pending(&api.state.node.paths, |list| {
            list.push(pending);
            Ok(())
        })
        .unwrap();
        let path = format!("/v1/direct/connect/pending/{contact_id}/accept");
        let request = json_request(Method::POST, &path, json!({}));
        api.call(ApiRouter::Mesh, PeerIdentity::AdminUser, request)
            .await
    }

    #[rstest]
    #[tokio::test]
    async fn a_request_that_names_an_outsider_is_not_accepted(
        #[values(
            Outsider::NeverAdmitted,
            Outsider::Removed,
            Outsider::MemberOfAnotherNetwork,
            Outsider::RemovedMemberOfAnotherNetwork
        )]
        outsider: Outsider,
    ) {
        let api = ApiFixture::new().await;
        let contact = outsider.meet(&api).await;

        let request = accept_request_from(&api, &contact);
        let (response, received) = contact.watch("", request).await;

        assert_eq!(received, [], "the outsider was dialled");
        assert!(!response.status().is_success());
        let node = &api.state.node;
        let id = contact.endpoint.id().to_string();
        assert!(!node.direct_auth.as_ref().unwrap().contains(&id));
    }

    #[tokio::test]
    async fn the_request_of_a_member_is_accepted() {
        let api = ApiFixture::new().await;
        let contact = Contact::reachable_from(&api).await;
        api.admit(contact.endpoint.id(), api.address(1)).await;

        let request = accept_request_from(&api, &contact);
        let (response, received) = contact.watch("", request).await;

        // The node hangs up without waiting for the notice to arrive.
        assert_eq!(received.len(), 1, "the member was not notified");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_new_identity_does_not_undo_what_was_saved_since_the_start() {
        let api = ApiFixture::new().await;
        let member = iroh::SecretKey::generate().public();
        api.admit(member, api.address(1)).await;
        // This node's own record is signed again.
        api.remove(member).await;
        let paths = &api.state.node.paths;
        let policy = crate::secret_store::SealPolicy::from_env_and_flag(false);
        let load = || crate::secret_store::load_agent(paths, policy).unwrap();
        let (before, saved, _) = load();
        let record = saved.direct_networks()[0].self_record.clone();
        assert_eq!(record.grant.network_epoch, 1);

        rotate_identity(&api.state).await.unwrap();

        let (after, saved, _) = load();
        assert_ne!(after.endpoint_id_hex(), before.endpoint_id_hex());
        let network = &saved.direct_networks()[0];
        assert_eq!(network.self_record.sequence, record.sequence);
        assert!(network.coordinator_signing_key.is_some());
    }

    struct Inbox {
        _dir: tempfile::TempDir,
        paths: StatePaths,
    }

    impl Inbox {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let paths = StatePaths::from_dir(dir.path().to_path_buf());
            Self { _dir: dir, paths }
        }

        /// Asks as the member `id`, who claims to be `claimed`. Returns the answer.
        async fn ask(&self, id: EndpointId, claimed: EndpointId, hostname: &str) -> String {
            let request = json!({
                "type": "connect_request",
                "contact_id": contact_id_from_endpoint(&claimed),
                "endpoint_id": claimed.to_string(),
                "hostname": hostname,
            });
            let (_, answer) = handle_inbound_connect(
                &self.paths,
                &id.to_string(),
                request.to_string().as_bytes(),
                &HashSet::new(),
                "me",
                Ipv4Addr::LOCALHOST,
            )
            .await
            .unwrap();
            let answer: Value = serde_json::from_slice(&answer).unwrap();
            answer["status"].as_str().unwrap().into()
        }

        /// The endpoints that wait, each under its own contact id.
        fn waiting(&self) -> Vec<EndpointId> {
            let list = load_pending(&self.paths).unwrap();
            list.iter()
                .map(|request| {
                    let id = request.endpoint_id.parse().unwrap();
                    assert_eq!(request.contact_id, contact_id_from_endpoint(&id));
                    id
                })
                .collect()
        }
    }

    fn someone() -> EndpointId {
        iroh::SecretKey::generate().public()
    }

    #[tokio::test]
    async fn a_member_has_one_request_whoever_it_claims_to_be() {
        let inbox = Inbox::new();
        let (alice, mallory) = (someone(), someone());
        assert_eq!(inbox.ask(alice, alice, "alice").await, "pending");

        for _ in 0..5 {
            assert_eq!(inbox.ask(mallory, someone(), "m").await, "pending");
        }
        assert_eq!(inbox.ask(mallory, alice, "alice").await, "pending");

        assert_eq!(inbox.waiting(), [alice, mallory]);
    }

    #[tokio::test]
    async fn waiting_requests_are_limited_and_the_first_ones_stay() {
        let inbox = Inbox::new();
        let mut waiting = Vec::new();
        for _ in 0..150 {
            let id = someone();
            if inbox.ask(id, id, "peer").await == "pending" {
                waiting.push(id);
            }
        }

        assert!((64..150).contains(&waiting.len()), "{}", waiting.len());
        assert_eq!(inbox.waiting(), waiting);
        // Someone who waits can ask again.
        assert_eq!(inbox.ask(waiting[0], waiting[0], "a").await, "pending");
        waiting.rotate_left(1);
        assert_eq!(inbox.waiting(), waiting);
    }

    /// Before there was a limit, the list could grow above it.
    #[tokio::test]
    async fn someone_who_waits_can_ask_again_when_the_list_is_overfull() {
        let inbox = Inbox::new();
        let waiting: Vec<_> = std::iter::repeat_with(someone).take(200).collect();
        let requests = waiting.iter().map(|id| ConnectPending {
            contact_id: contact_id_from_endpoint(id),
            endpoint_id: id.to_string(),
            hostname: "peer".into(),
            received_at: Timestamp::now(),
        });
        change_pending(&inbox.paths, |list| {
            list.extend(requests);
            Ok(())
        })
        .unwrap();
        let newcomer = someone();

        assert_eq!(inbox.ask(newcomer, newcomer, "new").await, "denied");
        assert_eq!(inbox.waiting(), waiting);
        assert_eq!(inbox.ask(waiting[0], waiting[0], "a").await, "pending");

        let still: HashSet<_> = inbox.waiting().into_iter().collect();
        assert_eq!(still, waiting.into_iter().collect());
    }

    #[tokio::test]
    async fn a_waiting_request_takes_little_space() {
        let inbox = Inbox::new();
        let id = someone();

        inbox.ask(id, id, &"é".repeat(20_000)).await;

        let size = std::fs::metadata(inbox.paths.connect_pending_file()).unwrap();
        assert!(size.len() < 1024, "{} bytes", size.len());
        assert!(
            load_pending(&inbox.paths).unwrap()[0]
                .hostname
                .starts_with("éé")
        );
    }

    #[test]
    fn requests_that_arrive_together_all_wait() {
        let inbox = Inbox::new();
        let members: HashSet<_> = std::iter::repeat_with(someone).take(16).collect();
        std::thread::scope(|scope| {
            for &id in &members {
                let ask = inbox.ask(id, id, "peer");
                scope.spawn(move || futures_util::FutureExt::now_or_never(ask).unwrap());
            }
        });

        assert_eq!(inbox.waiting().into_iter().collect::<HashSet<_>>(), members);
    }
}
