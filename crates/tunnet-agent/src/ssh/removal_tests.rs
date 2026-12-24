//! What happens to someone who is logged in when the rules change.

use std::net::Ipv4Addr;
use std::time::Duration;

use rstest::rstest;
use russh::client::Handle;
use russh_sftp::protocol::{FileAttributes, Init, Open, OpenFlags, Packet, Read, Stat};
use tunnet_common::ws::ClientMsg;

use super::listener_tests::{
    Client, Mesh, PATIENCE, Shell, Started, USER, member, open_sftp, ssh_settings,
};

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Every system has it as well.
const OTHER_USER: &str = "nobody";

/// Why the session `id` ended, which has to be the next that does. `None` if
/// the report does not say.
async fn reason_of_next_end(ssh: &mut Started, id: &str) -> Option<String> {
    let report = ssh.next_report().await;
    let ClientMsg::SshSessionEnded { session_id, .. } = &report else {
        panic!("the session did not end: {report:?}");
    };
    assert_eq!(session_id, id);
    let report = serde_json::to_value(&report).unwrap();
    report["reason"].as_str().map(Into::into)
}

/// The client gets no other shell on the connection it still has.
async fn gets_no_shell(client: &Handle<Client>) {
    let shell = async {
        let Ok(mut channel) = client.channel_open_session().await else {
            return false;
        };
        if channel.exec(true, "echo started").await.is_err() {
            return false;
        }
        while let Some(message) = channel.wait().await {
            if matches!(message, russh::ChannelMsg::Data { .. }) {
                return true;
            }
        }
        false
    };
    let started = tokio::time::timeout(PATIENCE, shell).await;
    assert!(!started.expect("the server says nothing"), "a shell runs");
}

/// The removed member reads nothing of what the shell prints, and the shell
/// ignores that its terminal is gone.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_ends_the_shells_of_one_member_and_of_nobody_else() {
    let mesh = Mesh::new().await;
    let elsewhere = Ipv4Addr::new(127, 0, 0, 2);
    let (alice, bob) = (member(HERE, "alice"), member(elsewhere, "bob"));
    let members = [alice, bob.clone()];
    let mut ssh = mesh.start_with(&members, &[USER], |_, _| {}).await.unwrap();
    let (alice, _) = mesh.log_in_as(USER, HERE).await;
    let (unread, shell) = Shell::run(&alice, &mesh.stubborn("echo more")).await;
    let session = ssh.next_session().await;
    let (bob_client, _) = mesh.log_in_as(USER, elsewhere).await;
    let (bobs_channel, bobs_shell) = Shell::run(&bob_client, &mesh.idle()).await;
    let bobs_session = ssh.next_session().await;

    ssh.set_members(&[bob]);

    shell.ends().await;
    let reason = reason_of_next_end(&mut ssh, &session).await;
    assert!(reason.unwrap().contains("member"));
    drop(unread);
    gets_no_shell(&alice).await;
    let (_channel, another) = Shell::run(&bob_client, &mesh.idle()).await;
    ssh.next_session().await;
    assert!(bobs_shell.is_there() && another.is_there());
    bobs_channel.close().await.unwrap();
    assert_eq!(reason_of_next_end(&mut ssh, &bobs_session).await, None);
    ssh.server.stop().await;
}

/// It goes on, as when its client leaves, but its client is out.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_that_cannot_be_killed_does_not_hold_up_a_removal() {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (_channel, shell) = Shell::run(&client, &mesh.stubborn(&Mesh::pause())).await;
    let session = ssh.next_session().await;
    super::listener_tests::forbid_signals();

    ssh.set_members(&[member(HERE, "bob")]);

    assert!(reason_of_next_end(&mut ssh, &session).await.is_some());
    gets_no_shell(&client).await;
    let (_bob, is_in) = mesh.log_in().await;
    assert!(is_in && shell.is_there());
    ssh.server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn someone_removed_after_the_login_gets_no_shell() {
    let mesh = Mesh::new().await;
    let ssh = mesh.start(true, USER).await.unwrap();
    let (client, is_in) = mesh.log_in().await;
    assert!(is_in);

    ssh.set_members(&[]);

    gets_no_shell(&client).await;
    ssh.server.stop().await;
}

/// Someone can be authenticated and taken out again without a change of routes.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_ends_when_its_owner_is_no_longer_authenticated() {
    let mesh = Mesh::new().await;
    let ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (_channel, shell) = Shell::run(&client, &mesh.idle()).await;

    ssh.auth.forget_network(super::listener_tests::NETWORK);

    shell.ends().await;
    ssh.server.stop().await;
}

#[rstest]
#[case::one_user_less(false)]
#[case::ssh_is_turned_off(true)]
#[tokio::test(flavor = "multi_thread")]
async fn a_tightened_list_of_users_ends_the_shells_of_those_it_leaves_out(
    #[case] is_turned_off: bool,
) {
    let mesh = Mesh::new().await;
    let users = [USER, OTHER_USER];
    let members = [member(HERE, "alice")];
    let mut ssh = mesh.start_with(&members, &users, |_, _| {}).await.unwrap();
    let (client, _) = mesh.log_in_as(USER, HERE).await;
    let (_channel, shell) = Shell::run(&client, &mesh.idle()).await;
    let session = ssh.next_session().await;
    let (other, _) = mesh.log_in_as(OTHER_USER, HERE).await;
    let (others_channel, others_shell) = Shell::run(&other, &mesh.idle()).await;
    let others_session = ssh.next_session().await;

    if is_turned_off {
        ssh.settings
            .send_modify(|settings| settings.enabled = false);
        shell.ends().await;
        others_shell.ends().await;
    } else {
        ssh.settings.send_replace(ssh_settings(&[OTHER_USER]));
        shell.ends().await;
        let reason = reason_of_next_end(&mut ssh, &session).await.unwrap();
        assert!(reason.contains(USER), "{reason}");
        assert!(others_shell.is_there());
        others_channel.close().await.unwrap();
        assert_eq!(reason_of_next_end(&mut ssh, &others_session).await, None);
    }

    ssh.server.stop().await;
}

/// A pipe that an SFTP process opens for writing. Whoever reads it learns when
/// the process is gone.
struct Pipe {
    path: String,
    events: tokio::sync::mpsc::UnboundedReceiver<&'static str>,
    reading: std::sync::mpsc::Sender<()>,
}

impl Pipe {
    fn new(mesh: &Mesh, name: &str) -> Self {
        let path = mesh.dir.path().join(name).display().to_string();
        let c_path = std::ffi::CString::new(path.clone()).unwrap();
        // SAFETY: the path outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let (happened, events) = tokio::sync::mpsc::unbounded_channel();
        let (reading, may_read) = std::sync::mpsc::channel();
        let pipe = path.clone();
        // Not a task, because the runtime would wait for it.
        std::thread::spawn(move || {
            if may_read.recv().is_err() {
                return;
            }
            let mut pipe = std::fs::File::open(pipe).unwrap();
            happened.send("opened").ok();
            std::io::copy(&mut pipe, &mut std::io::sink()).unwrap();
            happened.send("gone").ok();
        });
        Self {
            path,
            events,
            reading,
        }
    }

    /// Until this, the process waits as well.
    fn read(&self) {
        self.reading.send(()).unwrap();
    }

    async fn expect(&mut self, event: &str) {
        let happened = tokio::time::timeout(PATIENCE, self.events.recv()).await;
        let happened = happened.unwrap_or_else(|_| panic!("not {event}"));
        assert_eq!(happened, Some(event));
    }
}

fn open_request(id: u32, filename: &str, pflags: OpenFlags) -> Packet {
    Packet::Open(Open {
        id,
        filename: filename.into(),
        pflags,
        attrs: FileAttributes::empty(),
    })
}

/// Sends `first`, and then more than fits in all buffers on the way. The SSH
/// library waits for room and notices nothing else, such as that its client has
/// left.
async fn keep_library_waiting(
    client: &Handle<Client>,
    channel: &russh::Channel<russh::client::Msg>,
    first: Vec<Packet>,
    then: impl Fn(u32) -> Packet,
) {
    let encode = |packets: Vec<Packet>| {
        let packets = packets.into_iter().map(bytes::Bytes::try_from);
        packets.collect::<Result<Vec<_>, _>>().unwrap().concat()
    };
    let requests = first.into_iter().chain((10..60_000).map(&then));
    let requests = encode(requests.collect());
    channel.data(&requests[..]).await.unwrap();
    // More messages than the library keeps for a channel.
    for id in 60_000..60_300 {
        channel.data(&encode(vec![then(id)])[..]).await.unwrap();
    }
    let waits = async {
        let answer = || tokio::time::timeout(Duration::from_millis(200), client.send_ping());
        while answer().await.is_ok() {}
    };
    let waits = tokio::time::timeout(PATIENCE, waits).await;
    waits.expect("the library still notices what the client does");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_ends_an_sftp_session() {
    let mesh = Mesh::new().await;
    let mut pipe = Pipe::new(&mesh, "pipe");
    let never_read = Pipe::new(&mesh, "another");
    let (ssh, client, channel) = open_sftp(&mesh, super::IDLE_LIMIT).await;
    pipe.read();
    let first = vec![
        Packet::Init(Init::new()),
        open_request(1, &pipe.path, OpenFlags::WRITE),
        open_request(2, &never_read.path, OpenFlags::WRITE),
    ];
    let stat = |id| {
        let path = ".".into();
        Packet::Stat(Stat { id, path })
    };
    keep_library_waiting(&client, &channel, first, stat).await;
    pipe.expect("opened").await;

    ssh.set_members(&[]);

    pipe.expect("gone").await;
    ssh.server.stop().await;
}

/// Whether or not the client is still there.
#[tokio::test(flavor = "multi_thread")]
async fn an_sftp_session_ends_when_its_client_takes_no_answers() {
    let mesh = Mesh::new().await;
    let mut pipe = Pipe::new(&mesh, "pipe");
    let large = mesh.dir.path().join("large").display().to_string();
    std::fs::write(&large, vec![7; 1 << 20]).unwrap();
    let (ssh, client, channel) = open_sftp(&mesh, Duration::from_secs(2)).await;
    let first = vec![
        Packet::Init(Init::new()),
        open_request(1, &pipe.path, OpenFlags::WRITE),
        open_request(2, &large, OpenFlags::READ),
    ];
    let read = |id| {
        Packet::Read(Read {
            id,
            // Of the second file.
            handle: "f2".into(),
            offset: 0,
            len: 1 << 17,
        })
    };
    keep_library_waiting(&client, &channel, first, read).await;

    pipe.read();

    pipe.expect("opened").await;
    pipe.expect("gone").await;
    ssh.server.stop().await;
}

#[cfg(feature = "managed")]
mod managed {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tunnet_common::policy::{PolicyBundle, Selector, SshAction, SshPolicyRule};
    use tunnet_common::{NetworkMembershipSnapshot, PeerEntry, SnapshotDelta};
    use tunnet_core::handle_shortage::run_alone;
    use tunnet_core::sync::{ManagedRevisions, apply_delta, apply_membership};
    use tunnet_core::{AgentIdentity, SignedClient};

    use super::super::authorize::BindingPolicy;
    use super::super::listener_tests::NETWORK;
    use super::*;
    use crate::recorder::RecordingStore;

    /// Lets everyone log in as [`USER`].
    fn rule() -> SshPolicyRule {
        SshPolicyRule {
            src: Selector::Any,
            dst: Selector::Any,
            action: SshAction::Accept,
            users: vec![USER.into()],
            record: false,
            recorder: None,
            enforce_recorder: false,
            check_period_secs: None,
            priority: 1,
        }
    }

    /// A server whose rules come from a control plane.
    struct Managed {
        ssh: Started,
        revisions: Arc<ManagedRevisions>,
    }

    impl Managed {
        async fn start(
            mesh: &Mesh,
            members: &[PeerEntry],
            rules: Vec<SshPolicyRule>,
            signed: Option<SignedClient>,
        ) -> Self {
            let recordings = RecordingStore::open(mesh.dir.path().join("recordings")).unwrap();
            let start = mesh.start_with(members, &[], |deps, binding| {
                binding.policy = BindingPolicy::Managed;
                deps.direct_auth = None;
                deps.signed = signed;
                deps.store = Some(Arc::new(recordings));
            });
            let managed = Self {
                ssh: start.await.unwrap(),
                revisions: Arc::new(ManagedRevisions::new(1, 1)),
            };
            managed.apply_snapshot(members, rules);
            managed
        }

        fn apply_snapshot(&self, members: &[PeerEntry], ssh_rules: Vec<SshPolicyRule>) {
            let version = self.revisions.load().network.0 + 1;
            let snapshot = NetworkMembershipSnapshot {
                network_id: NETWORK,
                network_name: "home".into(),
                assigned_ipv4: "10.7.0.1".parse().unwrap(),
                prefix: 24,
                mtu: 1280,
                ipv4_peers: members.to_vec(),
                subnet_routes: vec![],
                hostname_routes: vec![],
                dns: Default::default(),
                exit_nodes: vec![],
                device_profile: Default::default(),
                active_serves: vec![],
                tunnel_config: vec![],
                self_tags: vec![],
                self_hostname: "node".into(),
                policy: PolicyBundle {
                    ssh_rules,
                    ..Default::default()
                },
                gossip_bootstrap: vec![],
                gossip_topic_hex: String::new(),
                agent_policy: Default::default(),
                version,
            };
            let is_applied = apply_membership(
                &snapshot,
                &PolicyBundle::default(),
                None,
                &self.ssh.routes,
                &self.ssh.acl,
                &self.revisions,
                version,
                &self.ssh.acl.self_id.load().endpoint_hex,
                "node",
                None,
            );
            assert!(is_applied);
        }

        fn apply_delta(&self, removed: &PeerEntry) {
            let delta = SnapshotDelta {
                added: vec![],
                removed: vec![removed.endpoint_id.clone()],
                version: self.revisions.load().network.0 + 1,
            };
            let own_id = &self.ssh.acl.self_id.load().endpoint_hex;
            let (routes, revisions) = (&self.ssh.routes, &self.revisions);
            assert!(apply_delta(
                routes, revisions, &delta, own_id, NETWORK, "home"
            ));
        }
    }

    #[derive(Clone, Copy)]
    enum Change {
        SnapshotWithoutThem,
        Delta,
        /// Of this node itself.
        OwnRemoval,
        NoRule,
        RuleForOthers,
        CheckOnLogin,
    }

    #[rstest]
    #[case::a_snapshot_without_them(Change::SnapshotWithoutThem)]
    #[case::a_delta(Change::Delta)]
    #[case::the_removal_of_this_node(Change::OwnRemoval)]
    #[case::no_rule_lets_them_in(Change::NoRule)]
    #[case::the_rule_is_for_others(Change::RuleForOthers)]
    #[case::the_control_plane_has_to_check_them_first(Change::CheckOnLogin)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_from_the_control_plane_ends_a_shell(#[case] change: Change) {
        let mesh = Mesh::new().await;
        let alice = member(HERE, "alice");
        let members = std::slice::from_ref(&alice);
        let mut managed = Managed::start(&mesh, members, vec![rule()], None).await;
        let (client, _) = mesh.log_in().await;
        let (_channel, shell) = Shell::run(&client, &mesh.idle()).await;
        let session = managed.ssh.next_session().await;

        match change {
            Change::SnapshotWithoutThem => managed.apply_snapshot(&[], vec![rule()]),
            Change::Delta => managed.apply_delta(&alice),
            Change::OwnRemoval => {
                let own_id = &managed.ssh.acl.self_id.load().endpoint_hex;
                managed.ssh.routes.clear_managed(NETWORK, own_id);
            }
            Change::NoRule => managed.apply_snapshot(members, vec![]),
            Change::RuleForOthers => {
                let others = SshPolicyRule {
                    src: Selector::Tag("admin".into()),
                    ..rule()
                };
                managed.apply_snapshot(members, vec![others]);
            }
            Change::CheckOnLogin => {
                let check = SshPolicyRule {
                    action: SshAction::Check,
                    ..rule()
                };
                managed.apply_snapshot(members, vec![check]);
            }
        }

        shell.ends().await;
        let reason = reason_of_next_end(&mut managed.ssh, &session).await;
        assert!(reason.is_some());
        managed.ssh.server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_recording_says_why_its_session_ended() {
        let mesh = Mesh::new().await;
        let alice = member(HERE, "alice");
        let recorded = SshPolicyRule {
            record: true,
            recorder: Some(Selector::Any),
            ..rule()
        };
        let members = std::slice::from_ref(&alice);
        let mut managed = Managed::start(&mesh, members, vec![recorded], None).await;
        let (client, _) = mesh.log_in().await;
        let (_channel, shell) = Shell::run(&client, &mesh.idle()).await;
        let session = managed.ssh.next_session().await;

        managed.apply_delta(&alice);

        shell.ends().await;
        let saved = managed.ssh.next_report().await;
        assert!(
            matches!(saved, ClientMsg::SshRecordingSaved { .. }),
            "{saved:?}"
        );
        let reason = reason_of_next_end(&mut managed.ssh, &session).await;
        let recording = mesh.dir.path().join(format!("recordings/{session}.cast"));
        let recording = std::fs::read_to_string(recording).unwrap();
        let (_, _, last): (f64, String, String) =
            serde_json::from_str(recording.lines().last().unwrap()).unwrap();
        assert!(last.contains(&reason.unwrap()), "{last}");
        managed.ssh.server.stop().await;
    }

    /// The tags of someone and the rule for them, where neither fits what the
    /// other was before.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_snapshot_that_renames_a_tag_ends_nothing() {
        let mesh = Mesh::new().await;
        let alice = member(HERE, "alice");
        let tagged = |tag: &str| {
            let alice = PeerEntry {
                tags: vec![tag.into()],
                ..alice.clone()
            };
            let rule = SshPolicyRule {
                src: Selector::Tag(tag.into()),
                ..rule()
            };
            (alice, vec![rule])
        };
        let (member, rules) = tagged("ops");
        let mut managed = Managed::start(&mesh, &[member], rules, None).await;
        let (client, _) = mesh.log_in().await;
        let (channel, _shell) = Shell::run(&client, &mesh.idle()).await;
        let session = managed.ssh.next_session().await;

        for tag in ["admin", "ops"].repeat(500) {
            let (member, rules) = tagged(tag);
            managed.apply_snapshot(&[member], rules);
        }

        channel.close().await.unwrap();
        let reason = reason_of_next_end(&mut managed.ssh, &session).await;
        assert_eq!(reason, None);
        managed.ssh.server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_from_before_a_recording_rule_starts_recorded_shells() {
        let mesh = Mesh::new().await;
        let members = [member(HERE, "alice")];
        let mut managed = Managed::start(&mesh, &members, vec![rule()], None).await;
        let (client, _) = mesh.log_in().await;
        let (_channel, shell) = Shell::run(&client, &mesh.idle()).await;
        managed.ssh.next_session().await;

        let recorded = SshPolicyRule {
            record: true,
            recorder: Some(Selector::Any),
            ..rule()
        };
        managed.apply_snapshot(&members, vec![recorded]);
        let (_second, _) = Shell::run(&client, &mesh.idle()).await;

        let started = managed.ssh.next_report().await;
        assert!(
            matches!(started, ClientMsg::SshSessionStarted { recorded: true, .. }),
            "{started:?}"
        );
        assert!(shell.is_there(), "the first one goes on");
        managed.ssh.server.stop().await;
    }

    /// The control plane confirms them just as they are removed.
    #[test]
    fn a_removal_while_someone_logs_in_ends_the_login() {
        let test = "ssh::removal_tests::managed::a_removal_while_someone_logs_in_ends_the_login";
        run_alone(test, async {
            let mesh = Mesh::new().await;
            let alice = member(HERE, "alice");
            let control_plane = TcpListener::bind((HERE, 0)).await.unwrap();
            // SAFETY: this process runs only this test, on this thread.
            unsafe { std::env::set_var("TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS", "1") };
            let identity = AgentIdentity::generate();
            let client = SignedClient::new(
                format!("http://{}", control_plane.local_addr().unwrap()),
                identity.endpoint_id_hex(),
                identity.signing_key.clone(),
            );
            let check = SshPolicyRule {
                action: SshAction::Check,
                ..rule()
            };
            let members = std::slice::from_ref(&alice);
            let managed = Managed::start(&mesh, members, vec![check], Some(client.unwrap())).await;
            let confirm = async {
                let (mut request, _) = control_plane.accept().await.unwrap();
                let mut head = [0; 5];
                request.read_exact(&mut head).await.unwrap();
                assert_eq!(&head, b"POST ");
                managed.apply_delta(&alice);
                let answer = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                              content-length: 15\r\nconnection: close\r\n\r\n{\"status\":\"ok\"}";
                request.write_all(answer.as_bytes()).await.unwrap();
                // Closing it now could take the answer back.
                request
            };

            let ((client, _), _request) = tokio::join!(mesh.log_in(), confirm);

            gets_no_shell(&client).await;
            managed.ssh.server.stop().await;
        });
    }
}
