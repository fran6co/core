//! Live Direct relay policy: resolved at startup against the persisted network
//! relay config, then re-applied to the endpoint whenever a membership sync
//! changes `config/relays`.

use std::collections::BTreeMap;
use std::sync::Arc;

use iroh::{Endpoint, RelayMap, RelayUrl};
use parking_lot::{Mutex, RwLock};
use tunnet_common::EffectiveRelayPolicy;
use uuid::Uuid;

use super::connectivity::{RelayPolicyFilter, relay_map_from_configs};
use super::relay_docs::{KnownRelayConfig, RelayConfigCell, load_persisted_relay_config};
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
    /// n0 DNS address lookup, and `Disabled` omits the relay transport and
    /// custom-relay lookup): restart to apply the policy fully.
    pub restart_required: bool,
}

/// One relay config cell per joined network, seeded from the persisted
/// record, ordered by network id so the combined policy is deterministic.
pub fn load_relay_config_cells(
    paths: &StatePaths,
    networks: &[DirectState],
) -> BTreeMap<Uuid, RelayConfigCell> {
    networks
        .iter()
        .map(|d| {
            let known = match super::grants::verifying_key_from_hex(
                d.coordinator_verifying_key.as_deref().unwrap_or_default(),
            ) {
                Ok(vk) => load_persisted_relay_config(paths, d.network_id, &vk),
                Err(error) => {
                    tracing::error!(network = %d.network_name, %error, "coordinator key invalid; relay config fails closed");
                    KnownRelayConfig::Unreadable
                }
            };
            (d.network_id, Arc::new(RwLock::new(known)))
        })
        .collect()
}

/// Policy a node in all these networks must satisfy (their intersection).
pub fn combined_network_policy<'a>(
    cells: impl IntoIterator<Item = &'a RelayConfigCell>,
) -> Option<EffectiveRelayPolicy> {
    let policies: Vec<_> = cells
        .into_iter()
        .filter_map(|cell| cell.read().network_policy())
        .collect();
    combine_network_relay_policies(policies.iter())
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

/// Relay mode the endpoint was built with.
///
/// iroh creates no relay transport when built with `RelayMode::Disabled`, and
/// the `N0` preset attaches n0 DNS address lookup; neither can be added or
/// removed at runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BuiltRelayKind {
    N0,
    Custom,
    Disabled,
}

impl BuiltRelayKind {
    fn from_policy(policy: &EffectiveRelayPolicy) -> Self {
        match policy {
            EffectiveRelayPolicy::N0 => Self::N0,
            EffectiveRelayPolicy::Custom(_) => Self::Custom,
            EffectiveRelayPolicy::Disabled => Self::Disabled,
        }
    }

    fn requires_restart_for(self, next: &EffectiveRelayPolicy) -> bool {
        !matches!(
            (self, Self::from_policy(next)),
            (Self::N0, Self::N0)
                | (Self::Custom, Self::Custom)
                | (Self::Custom, Self::Disabled)
                | (Self::Disabled, Self::Disabled)
        )
    }
}

pub struct DirectRelayRuntime {
    input: DirectRelayInput,
    endpoint: Endpoint,
    /// Shared live filter applied to address lookups so peer relay URLs
    /// outside the effective policy are dropped.
    relay_filter: RelayPolicyFilter,
    /// Relay kind the endpoint was built with (fixes transports and lookups).
    built_kind: BuiltRelayKind,
    /// Every joined network, including ones whose runtime did not start.
    sources: Vec<RelayConfigCell>,
    status: Mutex<DirectRelayStatus>,
    /// Serialises re-applies: each computes the policy and rewrites the relay
    /// map as one step, so interleaved syncs cannot leave stale relays.
    apply: tokio::sync::Mutex<()>,
}

impl DirectRelayRuntime {
    pub fn new(
        input: DirectRelayInput,
        endpoint: Endpoint,
        relay_filter: RelayPolicyFilter,
        sources: BTreeMap<Uuid, RelayConfigCell>,
        resolution: DirectRelayResolution,
    ) -> Arc<Self> {
        let sources: Vec<_> = sources.into_values().collect();
        let network = combined_network_policy(&sources);
        relay_filter.update(resolution.policy.clone());
        Arc::new(Self {
            input,
            endpoint,
            relay_filter,
            built_kind: BuiltRelayKind::from_policy(&resolution.policy),
            sources,
            status: Mutex::new(DirectRelayStatus {
                policy: resolution.policy,
                network,
                divergence: resolution.divergence,
                local_config_conflict: false,
                restart_required: false,
            }),
            apply: tokio::sync::Mutex::new(()),
        })
    }

    pub fn status(&self) -> DirectRelayStatus {
        self.status.lock().clone()
    }

    pub fn relay_filter(&self) -> &RelayPolicyFilter {
        &self.relay_filter
    }

    /// Whether the endpoint can use relays at all, which is settled when it is
    /// built.
    pub fn has_relay_transport(&self) -> bool {
        self.built_kind != BuiltRelayKind::Disabled
    }

    /// Runs `connect` while the endpoint knows the tokens in `policy`, which
    /// need not be that of its networks.
    ///
    /// The endpoint reaches any relay it is given an address on, but takes the
    /// token from its own relays, and only as it connects to the relay. So they
    /// are among its relays no longer than that takes.
    pub async fn with_tokens_of<T>(
        self: &Arc<Self>,
        policy: &EffectiveRelayPolicy,
        connect: impl Future<Output = T>,
    ) -> T {
        let own = self.status().policy;
        let lent: Vec<_> = policy
            .custom_relays()
            .iter()
            .filter(|relay| relay.auth_token.is_some() && !own.custom_relays().contains(relay))
            .cloned()
            .collect();
        let relays = target_relay_map(&EffectiveRelayPolicy::Custom(lent));
        let lent = LentRelays {
            runtime: self.clone(),
            urls: relays.urls(),
        };
        for url in relays.urls::<Vec<_>>() {
            if let Some(config) = relays.get(&url) {
                self.endpoint.insert_relay(url, config).await;
            }
        }
        let connected = connect.await;
        lent.take_back().await;
        connected
    }

    /// Makes `urls` be again what the current policy says they are.
    async fn restore_relays(&self, urls: &[RelayUrl]) {
        // The policy may change until the lock is held.
        let _apply = self.apply.lock().await;
        let own = target_relay_map(&self.status().policy);
        for url in urls {
            match own.get(url) {
                Some(config) => self.endpoint.insert_relay(url.clone(), config).await,
                None => self.endpoint.remove_relay(url).await,
            };
        }
    }

    /// Re-resolve against the current network relay configs and update the
    /// endpoint's relay map in place.
    pub async fn reapply(&self) {
        let _apply = self.apply.lock().await;
        let network = combined_network_policy(&self.sources);
        if self.status.lock().network == network {
            return;
        }
        let Some(next) = next_status(&self.input, network, self.built_kind) else {
            return;
        };
        let previous = self.status.lock().policy.clone();
        if next.policy != previous {
            self.relay_filter.update(next.policy.clone());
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

/// Relays that the endpoint has for a while. Taken back as well if whoever
/// lent them goes away.
struct LentRelays {
    runtime: Arc<DirectRelayRuntime>,
    urls: Vec<RelayUrl>,
}

impl LentRelays {
    async fn take_back(mut self) {
        self.runtime.restore_relays(&self.urls).await;
        self.urls.clear();
    }
}

impl Drop for LentRelays {
    fn drop(&mut self) {
        let urls = std::mem::take(&mut self.urls);
        if !urls.is_empty()
            && let Ok(tokio) = tokio::runtime::Handle::try_current()
        {
            let runtime = self.runtime.clone();
            tokio.spawn(async move { runtime.restore_relays(&urls).await });
        }
    }
}

fn next_status(
    input: &DirectRelayInput,
    network: Option<EffectiveRelayPolicy>,
    built_kind: BuiltRelayKind,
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
        restart_required: built_kind.requires_restart_for(&policy),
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
        let s = next_status(
            &input,
            Some(custom("https://a.example.com")),
            BuiltRelayKind::N0,
        )
        .unwrap();
        assert_eq!(s.policy, custom("https://a.example.com"));
        assert!(s.restart_required, "built with n0, now custom");
        assert!(!s.local_config_conflict);
        let s = next_status(&input, None, BuiltRelayKind::N0).unwrap();
        assert_eq!(s.policy, EffectiveRelayPolicy::N0);
        assert!(!s.restart_required);
    }

    #[test]
    fn disabled_to_non_disabled_requires_restart() {
        let input = DirectRelayInput::default();
        let s = next_status(
            &input,
            Some(custom("https://a.example.com")),
            BuiltRelayKind::Disabled,
        )
        .unwrap();
        assert_eq!(s.policy, custom("https://a.example.com"));
        assert!(s.restart_required, "built with disabled, now custom");

        let s = next_status(
            &input,
            Some(EffectiveRelayPolicy::N0),
            BuiltRelayKind::Disabled,
        )
        .unwrap();
        assert_eq!(s.policy, EffectiveRelayPolicy::N0);
        assert!(s.restart_required, "built with disabled, now n0");

        let s = next_status(
            &input,
            Some(EffectiveRelayPolicy::Disabled),
            BuiltRelayKind::Disabled,
        )
        .unwrap();
        assert_eq!(s.policy, EffectiveRelayPolicy::Disabled);
        assert!(!s.restart_required, "stayed disabled");
    }

    #[test]
    fn custom_to_custom_or_disabled_applies_live_without_restart() {
        let input = DirectRelayInput::default();
        let s = next_status(
            &input,
            Some(custom("https://b.example.com")),
            BuiltRelayKind::Custom,
        )
        .unwrap();
        assert!(!s.restart_required);

        let s = next_status(
            &input,
            Some(EffectiveRelayPolicy::Disabled),
            BuiltRelayKind::Custom,
        )
        .unwrap();
        assert!(!s.restart_required);

        let s = next_status(
            &input,
            Some(EffectiveRelayPolicy::N0),
            BuiltRelayKind::Custom,
        )
        .unwrap();
        assert!(s.restart_required, "built with custom, now n0");
    }

    #[test]
    fn looser_local_at_runtime_applies_network_policy() {
        let input = DirectRelayInput {
            mode: DirectRelayMode::N0,
            ..Default::default()
        };
        let s = next_status(
            &input,
            Some(EffectiveRelayPolicy::Disabled),
            BuiltRelayKind::N0,
        )
        .unwrap();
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
        let s = next_status(
            &input,
            Some(EffectiveRelayPolicy::Disabled),
            BuiltRelayKind::N0,
        )
        .unwrap();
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

    async fn runtime_with(
        initial: EffectiveRelayPolicy,
    ) -> (Arc<DirectRelayRuntime>, RelayConfigCell, Endpoint) {
        let opts = crate::direct::ConnectivityOptions::new(
            initial.clone(),
            crate::direct::DiscoveryOptions::managed_default(),
        );
        let endpoint = crate::direct::endpoint_builder(&opts)
            .clear_address_lookup()
            .bind()
            .await
            .unwrap();
        let cell: RelayConfigCell = Arc::new(RwLock::new(KnownRelayConfig::Unpublished));
        let rt = DirectRelayRuntime::new(
            DirectRelayInput::default(),
            endpoint.clone(),
            RelayPolicyFilter::new(initial.clone()),
            BTreeMap::from([(Uuid::nil(), cell.clone())]),
            DirectRelayResolution {
                policy: initial,
                divergence: None,
            },
        );
        (rt, cell, endpoint)
    }

    fn signed(policy: EffectiveRelayPolicy, sequence: u64) -> KnownRelayConfig {
        let (sk, _) = crate::direct::grants::generate_coordinator_keypair();
        KnownRelayConfig::Signed(
            crate::direct::relay_docs::sign_relay_config(&sk, Uuid::nil(), sequence, policy)
                .unwrap(),
        )
    }

    fn with_token(url: &str, token: &str) -> ConnectivityRelayConfig {
        ConnectivityRelayConfig {
            url: url.into(),
            region: None,
            auth_token: Some(token.into()),
            metering: false,
        }
    }

    #[tokio::test]
    async fn the_endpoint_knows_other_tokens_only_while_it_connects() {
        const A: &str = "https://a.example.com";
        const B: &str = "https://b.example.com";
        let own = EffectiveRelayPolicy::Custom(vec![with_token(A, "old")]);
        let (rt, _cell, endpoint) = runtime_with(own.clone()).await;
        let other = EffectiveRelayPolicy::Custom(vec![with_token(A, "new"), with_token(B, "b")]);
        let take = async |url: &str| {
            let config = endpoint.remove_relay(&url.parse().unwrap()).await;
            config.and_then(|config| config.auth_token.clone())
        };

        let during = rt
            .with_tokens_of(&other, async { (take(A).await, take(B).await) })
            .await;

        assert_eq!(during, (Some("new".into()), Some("b".into())));
        assert_eq!(rt.status().policy, own);
        assert_eq!((take(A).await, take(B).await), (Some("old".into()), None));
        endpoint.close().await;
    }

    #[tokio::test]
    async fn an_abandoned_connection_does_not_leave_its_relays_behind() {
        let (rt, _cell, endpoint) = runtime_with(custom("https://a.example.com")).await;
        let lent = with_token("https://b.example.com", "b");
        let url: RelayUrl = lent.url.parse().unwrap();
        let (connecting, started) = tokio::sync::oneshot::channel();
        let connect = async {
            connecting.send(()).unwrap();
            std::future::pending::<()>().await;
        };

        let policy = EffectiveRelayPolicy::Custom(vec![lent]);
        tokio::select! {
            () = rt.with_tokens_of(&policy, connect) => {}
            started = started => started.unwrap(),
        }

        // Looking takes it away, so it is put back.
        while let Some(config) = endpoint.remove_relay(&url).await {
            endpoint.insert_relay(url.clone(), config).await;
            tokio::task::yield_now().await;
        }
        endpoint.close().await;
    }

    #[tokio::test]
    async fn reapply_follows_the_cells() {
        let (rt, cell, endpoint) = runtime_with(custom("https://a.example.com")).await;
        *cell.write() = signed(custom("https://b.example.com"), 1);
        rt.reapply().await;
        assert_eq!(rt.status().policy, custom("https://b.example.com"));
        assert!(!rt.status().restart_required);
        *cell.write() = KnownRelayConfig::Unreadable;
        rt.reapply().await;
        assert_eq!(rt.status().policy, EffectiveRelayPolicy::Disabled);
        endpoint.close().await;
    }

    /// URLs among `candidates` the endpoint's relay map holds. iroh has no
    /// relay map getter; `remove_relay` reports whether a URL was present.
    async fn probe_relay_map(endpoint: &Endpoint, candidates: &[String]) -> Vec<String> {
        let mut present = Vec::new();
        for url in candidates {
            let relay: RelayUrl = url.parse().unwrap();
            if endpoint.remove_relay(&relay).await.is_some() {
                present.push(relay.to_string());
            }
        }
        present
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_reapplies_leave_exactly_the_applied_relays() {
        let urls: Vec<String> = (0..16)
            .map(|i| format!("https://r{i}.example.com"))
            .collect();
        for _round in 0..10 {
            let (rt, cell, endpoint) = runtime_with(EffectiveRelayPolicy::Disabled).await;
            let mut tasks = Vec::new();
            for (i, url) in urls.iter().enumerate() {
                let rt = rt.clone();
                let cell = cell.clone();
                let url = url.clone();
                tasks.push(tokio::spawn(async move {
                    *cell.write() = signed(custom(&url), i as u64 + 1);
                    rt.reapply().await;
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
            // No extra reapply: the last one to run must have seen the
            // latest config, and the endpoint must hold exactly its relays.
            let status = rt.status();
            assert_eq!(status.network, cell.read().network_policy());
            let expected: Vec<String> = status
                .policy
                .custom_relays()
                .iter()
                .map(|r| r.url.parse::<RelayUrl>().unwrap().to_string())
                .collect();
            assert_eq!(probe_relay_map(&endpoint, &urls).await, expected);
            endpoint.close().await;
        }
    }
}
