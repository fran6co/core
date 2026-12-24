//! Nodes that v0.10.5 set up, started by this version.

use tunnet_core::direct::connect::list_pending;
use tunnet_core::state::CliAuthTokens;

use super::*;
use crate::state_of_v0_10_5::unpack;

impl StateDir {
    fn from_v0_10_5(node: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        unpack(node, dir.path());
        Self(dir)
    }

    fn login(&self) -> String {
        CliAuthTokens::load(&self.paths())
            .unwrap()
            .access_token
            .clone()
    }
}

/// A coordinator that could no longer sign would lose its network.
#[tokio::test(flavor = "multi_thread")]
async fn a_coordinator_keeps_its_network_and_what_waits_for_it() {
    let dir = StateDir::from_v0_10_5("coordinator");
    let before = dir.network("home");
    let id = dir.id();
    let kicks = dir.paths().pending_kick_file(before.network_id);
    let removed: Vec<String> = serde_json::from_slice(&std::fs::read(&kicks).unwrap()).unwrap();
    assert_eq!(dir.login(), "access token of the coordinator");

    let coordinator = dir.start().await;

    let docs = coordinator.docs("home").await;
    let member = docs.snapshot_members();
    let member = member.iter().find(|m| m.hostname == "member").unwrap();
    assert!(member.ssh_host_key.is_some());
    assert!(docs.read_suggested_policy().await.unwrap().is_some());
    eventually("a removal from before the update takes effect", || async {
        docs.revoked_snapshot().contains(&removed[0])
    })
    .await;
    let asks_to_connect = coordinator
        .mesh(|mesh| list_pending(&mesh.api_state).unwrap())
        .await;
    assert_eq!(asks_to_connect[0].hostname, "asks-to-connect");
    let authority = coordinator.authority("home").await;
    let waiting = authority.pending().await;
    assert_eq!(waiting[0].hostname, "waiting");
    authority.approve(&waiting[0].endpoint_id).await.unwrap();

    let newcomer = StateDir::new();
    let invite = coordinator.invite("home", Invite::OneTime).await;
    newcomer.join(Some("newcomer"), &invite).await.unwrap();
    // The others are signed again once a member has answered.
    let _newcomer = newcomer.start().await;
    eventually("the removal is done", || async { !kicks.exists() }).await;

    let coordinator = coordinator.stop().await.start().await;
    let members = coordinator.docs("home").await.snapshot_members();
    let mut names: Vec<_> = members.iter().map(|m| m.hostname.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["coordinator", "member", "newcomer"]);
    let dir = coordinator.stop().await;
    assert_eq!(dir.id(), id);
    let now = dir.network("home");
    assert_eq!(now.self_record.ipv4, before.self_record.ipv4);
    assert_eq!(now.coordinator_signing_key, before.coordinator_signing_key);
    assert_eq!(now.content_key, before.content_key);
}

/// The address of the coordinator in the member's ticket is an old one, so the
/// member asks it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_keeps_its_place_in_the_network() {
    let coordinator = StateDir::from_v0_10_5("coordinator").start().await;
    let dir = StateDir::from_v0_10_5("member");
    let (id, before) = (dir.id(), dir.network("home").self_record);
    assert_eq!(dir.login(), "access token of the member");
    let suggested = dir.paths().firewall_pending_file(before.network_id);

    let member = dir.start().await;

    assert_eq!(member.docs("home").await.snapshot_members().len(), 2);
    assert!(suggested.exists());
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join_command(&invite).await.unwrap();
    assert_eq!(coordinator.address_of("home", &id).await, Some(before.ipv4));
    let handle = member.runtime.handle();
    let coordinator_id = coordinator.dir.id();
    eventually("the coordinator answers a ping", || async {
        handle.ping_peer(&coordinator_id).await.is_ok()
    })
    .await;

    let dir = member.stop().await;
    assert_eq!(dir.id(), id);
    assert_eq!(dir.network("home").self_record.ipv4, before.ipv4);
    coordinator.stop().await;
}

#[cfg(feature = "managed")]
#[test]
fn a_managed_node_keeps_its_enrollment() {
    let dir = StateDir::from_v0_10_5("managed");

    let (_, state) = dir.load();

    let managed = state.require_managed().unwrap();
    assert_eq!(managed.control_url, "https://control.example.com");
    let snapshot = tunnet_core::state::load_snapshot_cache(&dir.paths()).unwrap();
    assert_eq!(snapshot.memberships[0].network_id, managed.network_id);
    assert_eq!(dir.login(), "access token of the managed node");
    TunnetConfig::load(&dir.paths()).unwrap();
}

/// An update is taken back if it does not load its network in 30 seconds. The time
/// limit of this request is half of that.
#[cfg(all(unix, feature = "managed"))]
#[test]
fn a_start_does_not_wait_for_its_tags() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    let test = "runtime::rejoin_tests::v0_10_5::a_start_does_not_wait_for_its_tags";
    tunnet_core::handle_shortage::run_alone(test, async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // SAFETY: this process runs only this test, on this thread.
        unsafe { std::env::set_var("TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS", "1") };
        let dir = StateDir::from_v0_10_5("managed");
        dir.stay_offline();
        let paths = dir.paths();
        let mut config = TunnetConfig::load(&paths).unwrap();
        config.tags.self_tags = vec!["server".into()];
        config.save(&paths).unwrap();
        let here = format!("http://{}", listener.local_addr().unwrap());
        let state = std::fs::read_to_string(paths.state_file()).unwrap();
        let state = state.replace("https://control.example.com", &here);
        std::fs::write(paths.state_file(), state).unwrap();

        let asked = Arc::new(Notify::new());
        let gave_up = Arc::new(Notify::new());
        let (is_asked, has_given_up) = (asked.clone(), gave_up.clone());
        // Refuses everything at once, except for the tags, to which it says nothing.
        let _control_plane = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut requests = JoinSet::new();
            loop {
                let (mut request, _) = listener.accept().await.unwrap();
                let (asked, gave_up) = (is_asked.clone(), has_given_up.clone());
                requests.spawn(async move {
                    let mut head = [0; 1024];
                    let length = request.read(&mut head).await.unwrap_or(0);
                    if !String::from_utf8_lossy(&head[..length]).contains("/v1/device/tags") {
                        let answer = "HTTP/1.1 503 Service Unavailable\r\n\
                                      content-length: 0\r\nconnection: close\r\n\r\n";
                        let _ = request.write_all(answer.as_bytes()).await;
                        return;
                    }
                    asked.notify_one();
                    while request.read(&mut head).await.is_ok_and(|length| length > 0) {}
                    gave_up.notify_one();
                });
            }
        }));

        let node = tokio::select! {
            node = dir.start() => node,
            () = gave_up.notified() => panic!("the start waited for the answer about its tags"),
        };
        asked.notified().await;
        node.stop().await;
    });
}
