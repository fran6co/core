//! Live Direct relay policy: resolved at startup against the persisted network
//! relay config, then re-applied to the endpoint whenever a membership sync
//! changes `config/relays`.

use std::sync::Arc;

use iroh::{Endpoint, RelayMap, RelayUrl};
use parking_lot::Mutex;
use tunnet_common::EffectiveRelayPolicy;

use super::connectivity::relay_map_from_configs;
use super::relay_docs::{SignedRelayConfig, load_persisted_relay_config};
use super::relay_policy::{
    DirectRelayInput, DirectRelayResolution, RelayDivergence, RelayResolveError,
    apply_network_relay_policy, combine_network_relay_policies, describe_relay_policy,
};
use crate::state::{DirectState, StatePaths};

/// Relay policy this node runs with, and how it relates to the network's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectRelayStatus {
    pub policy: EffectiveRelayPolicy,
    /// Combined policy of the joined networks that publish one.
    pub network: Option<EffectiveRelayPolicy>,
    /// Looser than the network, allowed by `allow-relay-divergence`.
    pub divergence: Option<RelayDivergence>,
    /// The local config became looser than a network policy published while
    /// running, without the opt-in: the network policy is applied instead, and
    /// the next start refuses until the config is fixed or the opt-in is set.
    pub local_config_conflict: bool,
    /// The endpoint was built for another relay kind (the n0 preset also adds
    /// n0 DNS address lookup): restart to apply the policy fully.
    pub restart_required: bool,
}

/// Network policy from the last persisted relay config of each network.
pub fn persisted_network_relay_policy(
    paths: &StatePaths,
    networks: &[DirectState],
) -> Option<EffectiveRelayPolicy> {
    let records: Vec<SignedRelayConfig> = networks
        .iter()
        .filter_map(|d| {
            let vk = super::grants::verifying_key_from_hex(
                d.coordinator_verifying_key.as_deref().unwrap_or_default(),
            )
            .ok()?;
            load_persisted_relay_config(paths, d.network_id, &vk)
        })
        .collect();
    combine_network_relay_policies(records.iter().map(|r| &r.policy))
}

/// Startup resolution. A local policy looser than the network refuses to start
/// unless the opt-in is set.
pub fn resolve_startup_relay(
    input: &DirectRelayInput,
    network: Option<&EffectiveRelayPolicy>,
) -> Result<DirectRelayResolution, RelayResolveError> {
    let resolution = input.resolve(network)?;
    if let Some(divergence) = &resolution.divergence {
        tracing::warn!(
            %divergence,
            "running with a relay policy that diverges from the network (allow-relay-divergence)"
        );
    }
    Ok(resolution)
}

pub struct DirectRelayRuntime {
    input: DirectRelayInput,
    endpoint: Endpoint,
    /// Relay kind the endpoint was built with (fixes the builder preset).
    built_with_n0: bool,
    status: Mutex<DirectRelayStatus>,
}

impl DirectRelayRuntime {
    pub fn new(
        input: DirectRelayInput,
        endpoint: Endpoint,
        network: Option<EffectiveRelayPolicy>,
        resolution: DirectRelayResolution,
    ) -> Arc<Self> {
        Arc::new(Self {
            input,
            endpoint,
            built_with_n0: resolution.policy.uses_n0_infrastructure(),
            status: Mutex::new(DirectRelayStatus {
                policy: resolution.policy,
                network,
                divergence: resolution.divergence,
                local_config_conflict: false,
                restart_required: false,
            }),
        })
    }

    pub fn status(&self) -> DirectRelayStatus {
        self.status.lock().clone()
    }

    /// Re-resolve against a (possibly changed) network policy and update the
    /// endpoint's relay map in place.
    pub async fn reapply(&self, network: Option<EffectiveRelayPolicy>) {
        if self.status.lock().network == network {
            return;
        }
        let next = next_status(&self.input, network, self.built_with_n0);
        let Some(next) = next else {
            return;
        };
        let previous = self.status.lock().policy.clone();
        if next.policy != previous {
            sync_relay_map(&self.endpoint, &previous, &next.policy).await;
            tracing::info!(
                from = %describe_relay_policy(&previous),
                to = %describe_relay_policy(&next.policy),
                "applied network relay policy"
            );
        }
        if next.restart_required {
            tracing::warn!(
                relay = %describe_relay_policy(&next.policy),
                "relay policy kind changed; restart the agent to apply it fully"
            );
        }
        *self.status.lock() = next;
    }
}

fn next_status(
    input: &DirectRelayInput,
    network: Option<EffectiveRelayPolicy>,
    built_with_n0: bool,
) -> Option<DirectRelayStatus> {
    let local_choice = match input.local_choice() {
        Ok(choice) => choice,
        Err(error) => {
            tracing::error!(%error, "local relay config invalid; keeping current relay policy");
            return None;
        }
    };
    let (policy, divergence, local_config_conflict) = match apply_network_relay_policy(
        &local_choice,
        network.as_ref(),
        input.allow_network_divergence,
    ) {
        Ok(resolution) => {
            if let Some(divergence) = &resolution.divergence {
                tracing::warn!(%divergence, "relay policy diverges from the network");
            }
            (resolution.policy, resolution.divergence, false)
        }
        Err(error @ RelayResolveError::LooserThanNetwork { .. }) => {
            tracing::error!(%error, "applying the network relay policy until the next start");
            let network = network.clone()?;
            (network, None, true)
        }
        Err(error) => {
            tracing::error!(%error, "network relay policy rejected; keeping current relay policy");
            return None;
        }
    };
    Some(DirectRelayStatus {
        restart_required: built_with_n0 != policy.uses_n0_infrastructure(),
        policy,
        network,
        divergence,
        local_config_conflict,
    })
}

fn target_relay_map(policy: &EffectiveRelayPolicy) -> RelayMap {
    match policy {
        EffectiveRelayPolicy::N0 => iroh::defaults::prod::default_relay_map(),
        EffectiveRelayPolicy::Custom(relays) => {
            relay_map_from_configs(relays).expect("relay policy URLs are validated")
        }
        EffectiveRelayPolicy::Disabled => RelayMap::empty(),
    }
}

/// Relays to drop, and the map to insert (insert replaces changed tokens).
/// The endpoint's map always equals the map of the policy last applied.
fn relay_map_changes(
    previous: &EffectiveRelayPolicy,
    next: &EffectiveRelayPolicy,
) -> (Vec<RelayUrl>, RelayMap) {
    let target = target_relay_map(next);
    let removed = target_relay_map(previous)
        .urls::<Vec<_>>()
        .into_iter()
        .filter(|url| !target.contains(url))
        .collect();
    (removed, target)
}

async fn sync_relay_map(
    endpoint: &Endpoint,
    previous: &EffectiveRelayPolicy,
    next: &EffectiveRelayPolicy,
) {
    let (removed, target) = relay_map_changes(previous, next);
    for url in removed {
        endpoint.remove_relay(&url).await;
    }
    for url in target.urls::<Vec<_>>() {
        if let Some(config) = target.get(&url) {
            endpoint.insert_relay(url, config).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::relay_policy::DirectRelayMode;
    use tunnet_common::ConnectivityRelayConfig;

    fn custom(url: &str) -> EffectiveRelayPolicy {
        EffectiveRelayPolicy::Custom(vec![ConnectivityRelayConfig {
            url: url.into(),
            region: None,
            auth_token: None,
            metering: false,
        }])
    }

    #[test]
    fn follow_network_tracks_changes() {
        let input = DirectRelayInput::default();
        let s = next_status(&input, Some(custom("https://a.example.com")), true).unwrap();
        assert_eq!(s.policy, custom("https://a.example.com"));
        assert!(s.restart_required, "built with n0, now custom");
        assert!(!s.local_config_conflict);
        let s = next_status(&input, None, true).unwrap();
        assert_eq!(s.policy, EffectiveRelayPolicy::N0);
        assert!(!s.restart_required);
    }

    #[test]
    fn looser_local_at_runtime_applies_network_policy() {
        let input = DirectRelayInput {
            mode: DirectRelayMode::N0,
            ..Default::default()
        };
        let s = next_status(&input, Some(EffectiveRelayPolicy::Disabled), true).unwrap();
        assert_eq!(s.policy, EffectiveRelayPolicy::Disabled);
        assert!(s.local_config_conflict);
        assert!(s.divergence.is_none());
    }

    #[test]
    fn looser_local_with_opt_in_keeps_local_and_reports() {
        let input = DirectRelayInput {
            mode: DirectRelayMode::N0,
            allow_network_divergence: true,
            ..Default::default()
        };
        let s = next_status(&input, Some(EffectiveRelayPolicy::Disabled), true).unwrap();
        assert_eq!(s.policy, EffectiveRelayPolicy::N0);
        assert!(s.divergence.is_some());
        assert!(!s.local_config_conflict);
        assert!(!s.restart_required);
    }

    #[test]
    fn relay_map_changes_drop_stale_and_insert_target() {
        let (removed, target) = relay_map_changes(
            &custom("https://a.example.com"),
            &custom("https://b.example.com"),
        );
        assert_eq!(
            removed.iter().map(|u| u.to_string()).collect::<Vec<_>>(),
            vec!["https://a.example.com/".to_string()]
        );
        assert_eq!(target.len(), 1);
        let (removed, target) =
            relay_map_changes(&EffectiveRelayPolicy::N0, &EffectiveRelayPolicy::Disabled);
        assert!(!removed.is_empty());
        assert!(target.is_empty());
    }

    #[tokio::test]
    async fn reapply_updates_status() {
        let opts = crate::direct::ConnectivityOptions {
            relay: custom("https://a.example.com"),
            enable_dht: false,
            enable_mdns: false,
            enable_lan_discovery: false,
        };
        let endpoint = crate::direct::endpoint_builder(&opts)
            .clear_address_lookup()
            .bind()
            .await
            .unwrap();
        let rt = DirectRelayRuntime::new(
            DirectRelayInput::default(),
            endpoint.clone(),
            Some(opts.relay.clone()),
            DirectRelayResolution {
                policy: opts.relay.clone(),
                divergence: None,
            },
        );
        rt.reapply(Some(custom("https://b.example.com"))).await;
        assert_eq!(rt.status().policy, custom("https://b.example.com"));
        assert!(!rt.status().restart_required);
        rt.reapply(Some(EffectiveRelayPolicy::Disabled)).await;
        assert_eq!(rt.status().policy, EffectiveRelayPolicy::Disabled);
        endpoint.close().await;
    }
}
