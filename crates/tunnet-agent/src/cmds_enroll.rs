//! Managed-mode enrollment: `enroll` and Direct-to-Managed `upgrade`, used by
//! [`api_bootstrap_managed`](crate::api_bootstrap_managed).

use std::collections::BTreeSet;

use anyhow::Context;
use clap::Args;
use tunnet_core::direct::MembershipEntry;
use tunnet_core::{
    AgentIdentity, ManagedState, PersistedState, SealPolicy, SealTier, StatePaths, change_agent,
    load_agent, persist_new_agent,
};

use crate::api_bootstrap_managed::normalize_tag;

fn paths(cli_state_dir: Option<&str>) -> StatePaths {
    StatePaths::resolve(cli_state_dir)
}

#[derive(Args, Debug)]
pub struct EnrollArgs {
    #[arg(
        long,
        env = "CONTROL_PLANE_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub control_url: String,
    #[arg(long, env = "TUNNET_ENROLL_TOKEN", conflicts_with = "org")]
    pub token: Option<String>,
    #[arg(long, env = "TUNNET_ORG_SLUG", conflicts_with = "token")]
    pub org: Option<String>,
    #[arg(long, env = "TUNNET_NETWORK")]
    pub network: Option<String>,
    #[arg(long, env = "TUNNET_HOSTNAME")]
    pub hostname: Option<String>,
    #[arg(long, default_value_t = 600)]
    pub wait_secs: u64,
    #[arg(long, env = "TUNNET_LABELS", conflicts_with = "labels_json")]
    pub labels: Option<String>,
    #[arg(long, env = "TUNNET_LABELS_JSON", conflicts_with = "labels")]
    pub labels_json: Option<String>,
    #[arg(long, env = "TUNNET_EXPIRES_IN")]
    pub expires_in: Option<String>,
    #[arg(long, env = "TUNNET_TAGS", value_delimiter = ',')]
    pub tags: Vec<String>,
    #[arg(long, env = "TUNNET_NO_ENCRYPT_STATE")]
    pub no_encrypt_state: bool,
    #[arg(long, env = "TUNNET_MANAGEMENT_URL")]
    pub management_url: Option<String>,
    #[arg(long, env = "TUNNET_DASHBOARD_URL")]
    pub dashboard_url: Option<String>,
}

#[derive(Debug)]
pub struct UpgradeArgs {
    pub control_url: String,
    pub token: Option<String>,
}

/// The identity to enroll with, saved before the control plane hears of it. An
/// attempt that ends while it waits for approval would otherwise leave behind a
/// device that nobody can be, and the next one would ask as another.
fn enrolling_identity(paths: &StatePaths, policy: SealPolicy) -> anyhow::Result<AgentIdentity> {
    let (secrets, _) = tunnet_core::secret_store::load_or_create_secrets(paths, policy)
        .context("save the identity of this node")?;
    Ok(secrets.identity())
}

/// Saves the first network of a node, whose control plane may have taken long
/// to let it in.
fn save_enrollment(
    paths: &StatePaths,
    identity: &AgentIdentity,
    managed: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<SealTier> {
    persist_new_agent(paths, identity, managed, policy)
}

/// Saves the managed network that takes the place of a Direct one. The control
/// plane knows this node as `identity`.
fn save_upgrade(
    paths: &StatePaths,
    identity: &AgentIdentity,
    managed: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<()> {
    change_agent(paths, policy, |saved| {
        anyhow::ensure!(
            saved.identity.endpoint_id_hex() == identity.endpoint_id_hex(),
            "the identity of this node was changed meanwhile"
        );
        let state = saved.state.as_ref().context("no Direct networks joined")?;
        state.require_direct_network(None)?;
        saved.state = Some(managed);
        Ok(())
    })
}

/// Returns the requested tags that the control plane did not give this node.
pub async fn run_enroll(args: EnrollArgs, state_dir: Option<&str>) -> anyhow::Result<Vec<String>> {
    let paths = paths(state_dir);
    paths.ensure()?;

    let control_loopback = args.control_url.contains("127.0.0.1")
        || args.control_url.contains("localhost")
        || args.control_url.contains("[::1]");
    if control_loopback {
        eprintln!(
            "warning: control URL is loopback ({}).\n\
             This machine can reach the control plane, but other hosts/VMs must enroll with\n\
             the control plane's LAN or public URL, e.g.:\n\
               tunnet enroll --control-url http://<this-host-lan-ip>:8080 --token …\n\
             Otherwise they stay offline on the dashboard and never appear as peers.",
            args.control_url
        );
    }

    if let Ok(existing) = PersistedState::load(&paths) {
        if existing.is_direct() {
            anyhow::bail!(
                "agent is in Direct mode; run `tunnet reset --yes` before enrolling into Managed"
            );
        }
        anyhow::bail!(
            "already enrolled in Managed network '{}'; run `tunnet reset --yes` first",
            existing.primary_network_name().unwrap_or("?")
        );
    }

    let token = args
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let org = args
        .org
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if token.is_none() && org.is_none() {
        anyhow::bail!("provide --token <TOKEN> or --org <slug>");
    }

    let hostname = args
        .hostname
        .or_else(crate::runtime::default_hostname)
        .unwrap_or_else(|| "tunnet-node".into());

    let policy = SealPolicy::from_env_and_flag(args.no_encrypt_state);
    let identity = enrolling_identity(&paths, policy)?;
    tracing::info!(endpoint_id = %identity.endpoint_id_hex(), "enrolling");

    let client = tunnet_core::UnauthedClient::new(args.control_url.clone())?;
    let metadata =
        crate::system_info::collect_system_metadata(&hostname, env!("CARGO_PKG_VERSION"));

    let (network_id, network_name) = parse_network_arg(args.network.as_deref())?;

    let labels = match (&args.labels, &args.labels_json) {
        (Some(csv), None) => Some(crate::cmds_device::parse_label_csv(csv)?),
        (None, Some(json)) => Some(crate::cmds_device::parse_labels_json(json)?),
        (None, None) => None,
        _ => unreachable!("clap conflicts_with"),
    };

    let tags = requested_tags(&args.tags);

    let mut resp = client
        .enroll(tunnet_common::EnrollRequest {
            enrollment_token: token,
            organization_slug: org,
            network_id,
            network_name,
            endpoint_id: identity.endpoint_id_hex(),
            hostname: hostname.clone(),
            os: std::env::consts::OS.to_string(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            metadata: Some(metadata),
            labels,
            expires_in: args.expires_in.clone(),
            tags: tags.clone(),
        })
        .await
        .context("enroll with control plane")?;

    if resp.status == "pending" {
        println!(
            "Quick enroll pending approval. endpoint_id={} network={} (waiting up to {}s)",
            identity.endpoint_id_hex(),
            resp.network_name,
            args.wait_secs,
        );
        resp = wait_for_approval(
            client,
            &args.control_url,
            &identity,
            resp.network_id,
            args.wait_secs,
        )
        .await?;
    }

    let membership = resp
        .snapshot
        .memberships
        .iter()
        .find(|m| m.network_id == resp.network_id)
        .context("enrolled network missing from snapshot")?;

    tracing::info!(
        assigned_ip = %membership.assigned_ipv4,
        network = %resp.network_name,
        peers = membership.ipv4_peers.len(),
        "enrollment successful"
    );
    let missing_tags = missing_tags(tags, &membership.self_tags);

    let management_url = args
        .management_url
        .or(resp.management_url)
        .filter(|s| !s.is_empty());
    let dashboard_url = args
        .dashboard_url
        .or(resp.dashboard_url)
        .filter(|s| !s.is_empty());

    let persisted = PersistedState::Managed(ManagedState {
        control_url: args.control_url,
        network_name: resp.network_name.clone(),
        network_id: resp.network_id,
        organization_id: resp.organization_id,
        enrolled_at: jiff::Timestamp::now(),
        management_url,
        dashboard_url,
        local_ui: tunnet_common::local_api::LocalUiPolicy::default(),
    });
    let tier = save_enrollment(&paths, &identity, persisted, policy)?;
    tunnet_core::state::save_snapshot_cache(&paths, &resp.snapshot)?;

    tracing::info!(
        endpoint_id = %identity.endpoint_id_hex(),
        ip = %membership.assigned_ipv4,
        network = %resp.network_name,
        seal = %tier.as_str(),
        "enrolled"
    );
    Ok(missing_tags)
}

fn requested_tags(raw: &[String]) -> Vec<String> {
    let tags: BTreeSet<String> = raw
        .iter()
        .map(|tag| normalize_tag(tag))
        .filter(|tag| !tag.is_empty())
        .collect();
    tags.into_iter().collect()
}

fn missing_tags(requested: Vec<String>, granted: &[String]) -> Vec<String> {
    requested
        .into_iter()
        .filter(|tag| !granted.contains(tag))
        .collect()
}

fn parse_network_arg(
    network: Option<&str>,
) -> anyhow::Result<(Option<uuid::Uuid>, Option<String>)> {
    let Some(raw) = network.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if let Ok(id) = uuid::Uuid::parse_str(raw) {
        return Ok((Some(id), None));
    }
    Ok((None, Some(raw.to_string())))
}

/// Waits through failures that may pass: an admin can take days, and the
/// connection of a node is not up for all of them.
async fn wait_for_approval(
    mut client: tunnet_core::UnauthedClient,
    control_url: &str,
    identity: &AgentIdentity,
    network_id: uuid::Uuid,
    wait_secs: u64,
) -> anyhow::Result<tunnet_common::EnrollResponse> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
    loop {
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for enrollment approval");
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        let status = client
            .enroll_status(tunnet_common::EnrollStatusRequest {
                endpoint_id: identity.endpoint_id_hex(),
                network_id,
            })
            .await;
        let status = match status {
            Ok(status) => status,
            Err(error) if may_pass(&error) => {
                tracing::warn!(error = %format!("{error:#}"), "cannot ask for the enroll status; trying again");
                // It keeps the address it found at first.
                if let Ok(fresh) = tunnet_core::UnauthedClient::new(control_url.to_owned()) {
                    client = fresh;
                }
                continue;
            }
            Err(error) => return Err(error.context("poll enroll status")),
        };

        match status {
            tunnet_common::EnrollStatusResponse::Pending { .. } => continue,
            tunnet_common::EnrollStatusResponse::Rejected => {
                anyhow::bail!("enrollment was rejected by an organization admin");
            }
            tunnet_common::EnrollStatusResponse::Active {
                organization_id,
                network_id,
                network_name,
                snapshot,
            } => {
                return Ok(tunnet_common::EnrollResponse {
                    organization_id,
                    network_id,
                    network_name,
                    status: "active".into(),
                    snapshot: *snapshot,
                    management_url: None,
                    dashboard_url: None,
                });
            }
        }
    }
}

/// Whether a request may work later as it is: no answer came, or one that blames
/// the server.
fn may_pass(error: &anyhow::Error) -> bool {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
        .is_some_and(|error| {
            error.status().is_none_or(|status| {
                status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS
            })
        })
}

pub async fn run_upgrade(args: UpgradeArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    let paths = paths(state_dir);
    let policy = SealPolicy::from_env_and_flag(false);
    let (identity, persisted, _) = load_agent(&paths, policy)?;
    let direct = persisted.require_direct_network(None)?.clone();
    if !direct.coordinator {
        anyhow::bail!("only the coordinator should run upgrade-to-managed first");
    }

    let members_path = paths.members_cache_file();
    let members: Vec<MembershipEntry> = if members_path.exists() {
        serde_json::from_slice(&std::fs::read(&members_path)?).unwrap_or_default()
    } else {
        vec![]
    };

    let token = args
        .token
        .context("provide --token <enrollment token> from the dashboard")?;

    let import = serde_json::json!({
        "direct_network_name": direct.network_name,
        "topic_hash": direct.topic_hash,
        "namespace_id": direct.namespace_id,
        "members": members,
        "coordinator_endpoint_id": identity.endpoint_id_hex(),
    });

    let client = tunnet_core::UnauthedClient::new(args.control_url.clone())?;
    let meta =
        crate::system_info::collect_system_metadata(&direct.hostname, env!("CARGO_PKG_VERSION"));
    let resp = client
        .enroll(tunnet_common::EnrollRequest {
            enrollment_token: Some(token.clone()),
            organization_slug: None,
            network_id: None,
            network_name: Some(direct.network_name.clone()),
            endpoint_id: identity.endpoint_id_hex(),
            hostname: direct.hostname.clone(),
            os: std::env::consts::OS.to_string(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            metadata: Some(serde_json::json!({
                "direct_upgrade": import,
                "system": meta,
            })),
            labels: None,
            expires_in: None,
            tags: Vec::new(),
        })
        .await
        .context("enroll into Managed during upgrade")?;

    if resp.status == "pending" {
        anyhow::bail!("upgrade enroll is pending approval; approve in the dashboard then re-run");
    }

    let managed = PersistedState::Managed(tunnet_core::ManagedState {
        control_url: args.control_url.clone(),
        network_name: resp.network_name.clone(),
        network_id: resp.network_id,
        organization_id: resp.organization_id,
        enrolled_at: jiff::Timestamp::now(),
        management_url: None,
        dashboard_url: None,
        local_ui: tunnet_common::local_api::LocalUiPolicy::default(),
    });
    save_upgrade(&paths, &identity, managed, policy)?;
    tunnet_core::state::save_snapshot_cache(&paths, &resp.snapshot)?;

    let notice = serde_json::json!({
        "type": "upgrade_to_managed",
        "control_url": args.control_url,
        "enrollment_token": token,
        "network_id": resp.network_id,
        "network_name": resp.network_name,
    });
    tunnet_common::persistence::atomic_write(
        paths.upgrade_notice_file(),
        serde_json::to_vec_pretty(&notice)?,
    )?;

    println!(
        "Upgraded to Managed network '{}'. Restart with `tunnetd`. \
         Peers should pick up the upgrade notice or re-enroll with the same token.",
        resp.network_name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use tunnet_core::persist_agent;

    use super::*;
    use crate::cmds_direct::{CreateArgs, persist_direct_create};

    const POLICY: SealPolicy = SealPolicy {
        allow_encrypt: false,
    };

    fn managed() -> PersistedState {
        PersistedState::Managed(ManagedState {
            control_url: "https://control.example.com".into(),
            network_name: "managed".into(),
            network_id: uuid::Uuid::nil(),
            organization_id: "org".into(),
            enrolled_at: jiff::Timestamp::now(),
            management_url: None,
            dashboard_url: None,
            local_ui: Default::default(),
        })
    }

    async fn node_with_a_direct_network() -> (tempfile::TempDir, StatePaths) {
        let dir = tempfile::tempdir().unwrap();
        let args = CreateArgs {
            hostname: Some("me".into()),
            open: false,
            network_name: Some("home".into()),
            secret: None,
            cidr: None,
            no_encrypt_state: true,
        };
        let paths = paths(dir.path().to_str());
        persist_direct_create(args, dir.path().to_str())
            .await
            .unwrap();
        (dir, paths)
    }

    #[test]
    fn requested_tags_are_normalized_once() {
        let raw = ["tag:Camera", " camera ", "", "edge"].map(String::from);
        assert_eq!(requested_tags(&raw), ["camera", "edge"]);
    }

    #[test]
    fn tags_the_control_plane_left_out_are_reported() {
        let requested = vec!["camera".to_string(), "edge".to_string()];
        let granted = ["edge".to_string(), "lab".to_string()];
        assert_eq!(missing_tags(requested, &granted), ["camera"]);
    }

    #[tokio::test]
    async fn a_network_created_while_an_enrollment_waits_is_kept() {
        let (_dir, paths) = node_with_a_direct_network().await;
        let (before, _, _) = load_agent(&paths, POLICY).unwrap();

        let saved = save_enrollment(&paths, &AgentIdentity::generate(), managed(), POLICY);

        let error = saved.expect_err("the enrollment replaced the network");
        assert!(error.to_string().contains("home"), "{error:#}");
        let (identity, state, _) = load_agent(&paths, POLICY).unwrap();
        assert_eq!(identity.endpoint_id_hex(), before.endpoint_id_hex());
        assert!(state.direct_networks()[0].coordinator_signing_key.is_some());
    }

    #[test]
    fn an_enrollment_that_is_tried_again_asks_as_the_same_node() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path().to_str());

        let first = enrolling_identity(&paths, POLICY).unwrap();
        let second = enrolling_identity(&paths, POLICY).unwrap();

        assert_eq!(first.endpoint_id_hex(), second.endpoint_id_hex());
        save_enrollment(&paths, &second, managed(), POLICY).unwrap();
        let (enrolled, _, _) = load_agent(&paths, POLICY).unwrap();
        assert_eq!(enrolled.endpoint_id_hex(), first.endpoint_id_hex());
    }

    #[tokio::test]
    async fn an_upgrade_does_not_bring_an_earlier_identity_back() {
        let (_dir, paths) = node_with_a_direct_network().await;
        let (earlier, state, _) = load_agent(&paths, POLICY).unwrap();
        let identity = AgentIdentity::generate();
        persist_agent(&paths, &identity, state, POLICY).unwrap();

        assert!(save_upgrade(&paths, &earlier, managed(), POLICY).is_err());

        let (now, state, _) = load_agent(&paths, POLICY).unwrap();
        assert_eq!(now.endpoint_id_hex(), identity.endpoint_id_hex());
        assert!(state.is_direct());
        save_upgrade(&paths, &identity, managed(), POLICY).unwrap();
        assert!(load_agent(&paths, POLICY).unwrap().1.is_managed());
    }

    /// Answers one request with each of `answers`, in order. `None` hangs up.
    async fn control_plane(answers: Vec<Option<(u16, &'static str)>>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // SAFETY: every test that sets this gives it the same value.
        unsafe { std::env::set_var("TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS", "1") };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            for answer in answers {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = stream.read(&mut [0; 4096]).await;
                if let Some((status, body)) = answer {
                    let length = body.len();
                    let answer = format!(
                        "HTTP/1.1 {status} -\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
                    );
                    stream.write_all(answer.as_bytes()).await.unwrap();
                }
            }
        });
        url
    }

    async fn wait_at(url: &str) -> String {
        let client = tunnet_core::UnauthedClient::new(url.into()).unwrap();
        let identity = AgentIdentity::generate();
        let error = wait_for_approval(client, url, &identity, uuid::Uuid::nil(), 60)
            .await
            .expect_err("nobody approved it");
        format!("{error:#}")
    }

    #[tokio::test]
    async fn waiting_for_approval_goes_on_after_a_failure_that_may_pass() {
        let rejected = Some((200, r#"{"status":"rejected"}"#));
        let url = control_plane(vec![None, Some((502, "bad gateway")), rejected]).await;

        let error = wait_at(&url).await;

        assert!(
            error.contains("rejected by an organization admin"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn waiting_for_approval_ends_when_the_control_plane_refuses() {
        let url = control_plane(vec![Some((403, "device membership is suspended"))]).await;

        let error = wait_at(&url).await;

        assert!(error.contains("device membership is suspended"), "{error}");
    }
}
