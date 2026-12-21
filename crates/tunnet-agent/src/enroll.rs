//! Managed enrollment: register with a control plane and persist the result.
//! The daemon's local API and the mobile runtime both enroll through it.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context;
use tokio_util::sync::CancellationToken;
use tunnet_core::{
    AgentIdentity, ManagedState, PersistedState, SealPolicy, StatePaths, persist_agent,
};

pub(crate) struct ManagedEnroll {
    pub control_url: String,
    pub token: Option<String>,
    pub org: Option<String>,
    /// Network UUID or name.
    pub network: Option<String>,
    pub hostname: String,
    pub wait_secs: u64,
    pub labels: Option<HashMap<String, String>>,
    pub expires_in: Option<String>,
    pub no_encrypt_state: bool,
    pub management_url: Option<String>,
    pub dashboard_url: Option<String>,
    /// Called once when the control plane holds the enrollment for approval.
    pub on_pending: Option<Arc<dyn Fn() + Send + Sync>>,
    pub cancel: Option<CancellationToken>,
}

/// Enroll with the control plane, waiting while approval is pending, and
/// persist the identity, managed state and first snapshot.
pub(crate) async fn persist_managed_enroll(
    req: ManagedEnroll,
    paths: &StatePaths,
) -> anyhow::Result<()> {
    paths.ensure()?;

    if ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .any(|host| req.control_url.contains(host))
    {
        tracing::warn!(
            control_url = %req.control_url,
            "control URL is loopback: other hosts must enroll with the control plane's LAN or \
             public URL, or they stay offline and never appear as peers"
        );
    }

    if let Ok(existing) = PersistedState::load(paths) {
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

    let token = trimmed(req.token);
    let org = trimmed(req.org);
    if token.is_none() && org.is_none() {
        anyhow::bail!("provide an enrollment token or an organization slug");
    }

    let identity = AgentIdentity::generate();
    tracing::info!(endpoint_id = %identity.endpoint_id_hex(), "generated new agent identity");

    let client = tunnet_core::UnauthedClient::new(req.control_url.clone())?;
    let metadata =
        crate::system_info::collect_system_metadata(&req.hostname, env!("CARGO_PKG_VERSION"));
    let (network_id, network_name) = parse_network_arg(req.network.as_deref());

    let enroll = client.enroll(tunnet_common::EnrollRequest {
        enrollment_token: token,
        organization_slug: org,
        network_id,
        network_name,
        endpoint_id: identity.endpoint_id_hex(),
        hostname: req.hostname.clone(),
        os: std::env::consts::OS.to_string(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        metadata: Some(metadata),
        labels: req.labels,
        expires_in: req.expires_in,
    });
    let mut resp = cancellable(req.cancel.as_ref(), enroll)
        .await?
        .context("enroll with control plane")?;

    if resp.status == "pending" {
        tracing::info!(
            endpoint_id = %identity.endpoint_id_hex(),
            network = %resp.network_name,
            wait_secs = req.wait_secs,
            "enrollment pending approval"
        );
        if let Some(on_pending) = &req.on_pending {
            on_pending();
        }
        resp = cancellable(
            req.cancel.as_ref(),
            wait_for_approval(&client, &identity, resp, req.wait_secs),
        )
        .await??;
    }

    let membership = resp
        .snapshot
        .memberships
        .iter()
        .find(|m| m.network_id == resp.network_id)
        .context("enrolled network missing from snapshot")?;

    let persisted = PersistedState::Managed(ManagedState {
        control_url: req.control_url,
        network_name: resp.network_name.clone(),
        network_id: resp.network_id,
        organization_id: resp.organization_id,
        enrolled_at: jiff::Timestamp::now(),
        management_url: req
            .management_url
            .or(resp.management_url)
            .filter(|s| !s.is_empty()),
        dashboard_url: req
            .dashboard_url
            .or(resp.dashboard_url)
            .filter(|s| !s.is_empty()),
        local_ui: tunnet_common::local_api::LocalUiPolicy::default(),
    });
    let policy = SealPolicy::from_env_and_flag(req.no_encrypt_state);
    let tier = persist_agent(paths, &identity, persisted, policy)?;
    tunnet_core::state::save_snapshot_cache(paths, &resp.snapshot)?;

    tracing::info!(
        endpoint_id = %identity.endpoint_id_hex(),
        ip = %membership.assigned_ipv4,
        network = %resp.network_name,
        peers = membership.ipv4_peers.len(),
        seal = %tier.as_str(),
        "enrolled"
    );
    Ok(())
}

async fn cancellable<T>(
    cancel: Option<&CancellationToken>,
    future: impl Future<Output = T>,
) -> anyhow::Result<T> {
    match cancel {
        Some(cancel) => tokio::select! {
            _ = cancel.cancelled() => anyhow::bail!("enrollment cancelled"),
            value = future => Ok(value),
        },
        None => Ok(future.await),
    }
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_network_arg(network: Option<&str>) -> (Option<uuid::Uuid>, Option<String>) {
    let Some(raw) = network.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    match uuid::Uuid::parse_str(raw) {
        Ok(id) => (Some(id), None),
        Err(_) => (None, Some(raw.to_string())),
    }
}

async fn wait_for_approval(
    client: &tunnet_core::UnauthedClient,
    identity: &AgentIdentity,
    pending: tunnet_common::EnrollResponse,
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
                network_id: pending.network_id,
            })
            .await
            .context("poll enroll status")?;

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
