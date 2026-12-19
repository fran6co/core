//! Direct and Managed relay policy resolution.
//!
//! User-facing Direct input (`DirectRelayMode`) and the control-plane snapshot
//! both resolve here into [`EffectiveRelayPolicy`]. In Direct mode the node's
//! input is then applied to the network relay policy published by the
//! coordinator ([`apply_network_relay_policy`]). Endpoint construction only
//! consumes the resolved policy.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
pub use tunnet_common::EffectiveRelayPolicy;
use tunnet_common::{ConnectivityRelayConfig, ConnectivityRelayFallback, RelayPolicyMode};

/// Direct-mode relay selection from local config / CLI / env.
///
/// `Auto` is an input only. It never appears in [`EffectiveRelayPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DirectRelayMode {
    /// Use configured custom relays if any exist; otherwise N0.
    #[default]
    Auto,
    /// Public N0 relays.
    N0,
    /// Only configured custom relays. Empty list is an error.
    Custom,
    /// `RelayMode::Disabled`. Direct paths and discovery may still run.
    Disabled,
}

impl DirectRelayMode {
    pub fn parse_str(s: &str) -> Result<Self, RelayResolveError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "n0" => Ok(Self::N0),
            "custom" => Ok(Self::Custom),
            "disabled" => Ok(Self::Disabled),
            "managed" => Err(RelayResolveError::ManagedNotSelectable),
            other => Err(RelayResolveError::UnknownMode(other.to_string())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::N0 => "n0",
            Self::Custom => "custom",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for DirectRelayMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RelayResolveError {
    #[error(
        "relay-mode \"managed\" is not user-selectable; Managed connectivity comes from the control plane"
    )]
    ManagedNotSelectable,
    #[error("unknown relay-mode {0:?}; want auto, n0, custom, or disabled")]
    UnknownMode(String),
    #[error("relay-mode = custom requires at least one valid relay-urls entry")]
    CustomRequiresRelays,
    #[error("invalid relay URL {url:?}: {detail}")]
    InvalidUrl { url: String, detail: String },
    #[error("TUNNET_RELAY_AUTH_JSON is not a JSON object of url -> token")]
    InvalidAuthJson,
    #[error("relay URLs only apply to the custom relay mode")]
    UrlsRequireCustom,
    #[error("the network relay policy is not custom; relay tokens only apply to custom relays")]
    NotCustom,
    #[error("{0} is not one of the network relays")]
    UnknownRelay(String),
    #[error("relay token is empty; use --remove to remove a token")]
    EmptyToken,
    #[error(
        "local relay policy ({local}) is looser than the network relay policy ({network}); \
         make the local config stricter, or set `network.allow-relay-divergence = true` in \
         tunnet.toml (or pass --allow-relay-divergence) to run diverging from the network"
    )]
    LooserThanNetwork { local: String, network: String },
}

/// Direct-mode resolution inputs (local config + encrypted credentials).
#[derive(Clone, Debug, Default)]
pub struct DirectRelayInput {
    pub mode: DirectRelayMode,
    pub relay_urls: Vec<String>,
    /// Auth tokens keyed by relay URL. Never log or serialize to public config.
    pub credentials: BTreeMap<String, String>,
    /// Allow a local policy looser than the network policy (reported, not refused).
    pub allow_network_divergence: bool,
}

impl DirectRelayInput {
    /// OR in the one-off CLI opt-in on top of the config key.
    pub fn allow_network_divergence(mut self, allow: bool) -> Self {
        self.allow_network_divergence |= allow;
        self
    }

    /// What the node asks for on its own, before any network policy applies.
    pub fn local_choice(&self) -> Result<LocalRelayChoice, RelayResolveError> {
        if self.mode == DirectRelayMode::Auto && self.relay_urls.iter().all(|u| u.trim().is_empty())
        {
            return Ok(LocalRelayChoice::FollowNetwork);
        }
        resolve_direct_relay_policy(self).map(LocalRelayChoice::Explicit)
    }

    /// Resolve against the network policy (see [`apply_network_relay_policy`]).
    pub fn resolve(
        &self,
        network: Option<&EffectiveRelayPolicy>,
    ) -> Result<DirectRelayResolution, RelayResolveError> {
        apply_network_relay_policy(
            &self.local_choice()?,
            network,
            self.allow_network_divergence,
        )
    }

    pub fn overlay_mode_and_urls(
        mut self,
        mode: Option<&str>,
        urls: Option<&str>,
    ) -> Result<Self, RelayResolveError> {
        if let Some(mode) = mode.map(str::trim).filter(|s| !s.is_empty()) {
            self.mode = DirectRelayMode::parse_str(mode)?;
        }
        if let Some(urls) = urls {
            self.relay_urls = urls
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        Ok(self)
    }

    pub fn overlay_process_env(self) -> Result<Self, RelayResolveError> {
        let mode = std::env::var("TUNNET_RELAY_MODE").ok();
        let urls = std::env::var("TUNNET_RELAY_URLS").ok();
        let mut input = self.overlay_mode_and_urls(mode.as_deref(), urls.as_deref())?;
        if let Ok(json) = std::env::var("TUNNET_RELAY_AUTH_JSON") {
            let trimmed = json.trim();
            if !trimmed.is_empty() {
                let extra: BTreeMap<String, String> = serde_json::from_str(trimmed)
                    .map_err(|_| RelayResolveError::InvalidAuthJson)?;
                input.credentials.extend(extra);
            }
        }
        Ok(input)
    }
}

pub fn resolve_direct_relay_policy(
    input: &DirectRelayInput,
) -> Result<EffectiveRelayPolicy, RelayResolveError> {
    match input.mode {
        DirectRelayMode::Disabled => Ok(EffectiveRelayPolicy::Disabled),
        DirectRelayMode::N0 => Ok(EffectiveRelayPolicy::N0),
        DirectRelayMode::Custom => {
            let relays = configured_relays(input)?;
            if relays.is_empty() {
                return Err(RelayResolveError::CustomRequiresRelays);
            }
            Ok(EffectiveRelayPolicy::Custom(relays))
        }
        DirectRelayMode::Auto => {
            let relays = configured_relays(input)?;
            if relays.is_empty() {
                Ok(EffectiveRelayPolicy::N0)
            } else {
                Ok(EffectiveRelayPolicy::Custom(relays))
            }
        }
    }
}

/// A node's own relay choice, before the network policy applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalRelayChoice {
    /// `auto` without custom relays: adopt the network policy, N0 when none is known.
    FollowNetwork,
    /// Any explicit `relay-mode` or custom relay list.
    Explicit(EffectiveRelayPolicy),
}

/// Outcome of resolving a node's choice against its network policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectRelayResolution {
    pub policy: EffectiveRelayPolicy,
    /// Set when the node runs a looser policy than the network, by opt-in.
    pub divergence: Option<RelayDivergence>,
}

/// A local relay policy looser than the network policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayDivergence {
    pub local: EffectiveRelayPolicy,
    pub network: EffectiveRelayPolicy,
}

impl fmt::Display for RelayDivergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "local relay policy {} diverges from network relay policy {}",
            describe_relay_policy(&self.local),
            describe_relay_policy(&self.network)
        )
    }
}

/// Public one-line rendering (no tokens): `n0`, `disabled`, `custom [url, ...]`.
pub fn describe_relay_policy(policy: &EffectiveRelayPolicy) -> String {
    match policy {
        EffectiveRelayPolicy::Custom(relays) => format!(
            "custom [{}]",
            relays
                .iter()
                .map(|r| r.url.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => other.kind().to_string(),
    }
}

/// Apply the network relay policy to a node's own choice.
///
/// The network policy is the default. A local policy may be stricter: it may
/// only contact relay infrastructure the network also allows (see
/// [`relay_policy_within`]). A looser local policy is an error unless
/// `allow_divergence` is set, in which case it is used and reported. A
/// network token for the same URL replaces the local one, so a rotation by
/// the coordinator reaches nodes that also hold an older local token.
pub fn apply_network_relay_policy(
    local: &LocalRelayChoice,
    network: Option<&EffectiveRelayPolicy>,
    allow_divergence: bool,
) -> Result<DirectRelayResolution, RelayResolveError> {
    let (local, network) = match (local, network) {
        (LocalRelayChoice::FollowNetwork, None) => {
            return Ok(DirectRelayResolution {
                policy: EffectiveRelayPolicy::N0,
                divergence: None,
            });
        }
        (LocalRelayChoice::FollowNetwork, Some(network)) => {
            return Ok(DirectRelayResolution {
                policy: network.clone(),
                divergence: None,
            });
        }
        (LocalRelayChoice::Explicit(local), None) => {
            return Ok(DirectRelayResolution {
                policy: local.clone(),
                divergence: None,
            });
        }
        (LocalRelayChoice::Explicit(local), Some(network)) => (local, network),
    };
    let policy = merge_tokens(local, network, TokenPrecedence::Theirs);
    if relay_policy_within(local, network) {
        return Ok(DirectRelayResolution {
            policy,
            divergence: None,
        });
    }
    if !allow_divergence {
        return Err(RelayResolveError::LooserThanNetwork {
            local: describe_relay_policy(local),
            network: describe_relay_policy(network),
        });
    }
    Ok(DirectRelayResolution {
        policy,
        divergence: Some(RelayDivergence {
            local: local.clone(),
            network: network.clone(),
        }),
    })
}

/// Whether `local` contacts only relay infrastructure `network` allows.
///
/// `disabled` is within everything. `n0` is within `n0` only. `custom` is
/// within `custom` when every local URL is a network URL; it is not within
/// `n0`, since it contacts relays the network did not choose.
pub fn relay_policy_within(local: &EffectiveRelayPolicy, network: &EffectiveRelayPolicy) -> bool {
    match (local, network) {
        (EffectiveRelayPolicy::Disabled, _) => true,
        (EffectiveRelayPolicy::N0, EffectiveRelayPolicy::N0) => true,
        (EffectiveRelayPolicy::Custom(local), EffectiveRelayPolicy::Custom(network)) => local
            .iter()
            .all(|l| network.iter().any(|n| same_relay_url(&l.url, &n.url))),
        _ => false,
    }
}

/// Policy a node in several networks must satisfy: the relays all of them
/// allow. Conflicting networks (e.g. `n0` and `custom`) intersect to
/// `disabled`. `None` when no network publishes a policy.
pub fn combine_network_relay_policies<'a>(
    policies: impl IntoIterator<Item = &'a EffectiveRelayPolicy>,
) -> Option<EffectiveRelayPolicy> {
    policies.into_iter().fold(None, |acc, next| {
        let Some(acc) = acc else {
            return Some(next.clone());
        };
        Some(match (&acc, next) {
            (EffectiveRelayPolicy::N0, EffectiveRelayPolicy::N0) => EffectiveRelayPolicy::N0,
            (EffectiveRelayPolicy::Custom(a), EffectiveRelayPolicy::Custom(b)) => {
                let common: Vec<_> = a
                    .iter()
                    .filter(|x| b.iter().any(|y| same_relay_url(&x.url, &y.url)))
                    .cloned()
                    .collect();
                if common.is_empty() {
                    EffectiveRelayPolicy::Disabled
                } else {
                    merge_tokens(
                        &EffectiveRelayPolicy::Custom(common),
                        next,
                        TokenPrecedence::Ours,
                    )
                }
            }
            _ => EffectiveRelayPolicy::Disabled,
        })
    })
}

/// Which side's token wins when both carry one for the same URL.
#[derive(Clone, Copy)]
enum TokenPrecedence {
    /// The other policy's token replaces ours (network over local).
    Theirs,
    /// Ours is kept; theirs only fills URLs without one.
    Ours,
}

fn merge_tokens(
    policy: &EffectiveRelayPolicy,
    other: &EffectiveRelayPolicy,
    precedence: TokenPrecedence,
) -> EffectiveRelayPolicy {
    let EffectiveRelayPolicy::Custom(relays) = policy else {
        return policy.clone();
    };
    let merged = relays
        .iter()
        .map(|relay| {
            let mut relay = relay.clone();
            let theirs = other
                .custom_relays()
                .iter()
                .find(|o| same_relay_url(&relay.url, &o.url))
                .and_then(|o| o.auth_token.clone())
                .filter(|t| !t.is_empty());
            let ours_set = relay.auth_token.as_deref().is_some_and(|t| !t.is_empty());
            match precedence {
                TokenPrecedence::Theirs if theirs.is_some() => relay.auth_token = theirs,
                TokenPrecedence::Ours if !ours_set => relay.auth_token = theirs,
                _ => {}
            }
            relay
        })
        .collect();
    EffectiveRelayPolicy::Custom(merged)
}

fn same_relay_url(a: &str, b: &str) -> bool {
    match (a.parse::<iroh::RelayUrl>(), b.parse::<iroh::RelayUrl>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a.trim_end_matches('/') == b.trim_end_matches('/'),
    }
}

/// Reject relay URLs that do not parse; used on policies read off the wire.
pub fn validate_relay_policy(policy: &EffectiveRelayPolicy) -> Result<(), RelayResolveError> {
    for relay in policy.custom_relays() {
        validate_relay_url(&relay.url)?;
    }
    if matches!(policy, EffectiveRelayPolicy::Custom(r) if r.is_empty()) {
        return Err(RelayResolveError::CustomRequiresRelays);
    }
    Ok(())
}

/// Policy a coordinator publishes with `relays set`. A URL keeps the token it
/// has in the current network config; no other token enters it. Tokens are
/// only added with [`network_policy_with_token`] (`relays rotate-token`), so
/// republishing never brings back a token rotated away or removed.
pub fn network_policy_for_set(
    mode: RelayPolicyMode,
    urls: &[String],
    current: Option<&EffectiveRelayPolicy>,
) -> Result<EffectiveRelayPolicy, RelayResolveError> {
    if mode != RelayPolicyMode::Custom && !urls.is_empty() {
        return Err(RelayResolveError::UrlsRequireCustom);
    }
    let policy = resolve_direct_relay_policy(&DirectRelayInput {
        mode: match mode {
            RelayPolicyMode::N0 => DirectRelayMode::N0,
            RelayPolicyMode::Custom => DirectRelayMode::Custom,
            RelayPolicyMode::Disabled => DirectRelayMode::Disabled,
        },
        relay_urls: urls.to_vec(),
        ..Default::default()
    })?;
    Ok(match current {
        Some(current) => merge_tokens(&policy, current, TokenPrecedence::Theirs),
        None => policy,
    })
}

/// Network policy with one relay's token replaced (`Some`) or removed (`None`).
pub fn network_policy_with_token(
    current: &EffectiveRelayPolicy,
    url: &str,
    token: Option<&str>,
) -> Result<EffectiveRelayPolicy, RelayResolveError> {
    let EffectiveRelayPolicy::Custom(relays) = current else {
        return Err(RelayResolveError::NotCustom);
    };
    let token = match token.map(str::trim) {
        Some("") => return Err(RelayResolveError::EmptyToken),
        other => other.map(str::to_string),
    };
    let mut relays = relays.clone();
    let relay = relays
        .iter_mut()
        .find(|r| same_relay_url(&r.url, url))
        .ok_or_else(|| RelayResolveError::UnknownRelay(url.to_string()))?;
    relay.auth_token = token;
    Ok(EffectiveRelayPolicy::Custom(relays))
}

/// Control-plane snapshot is authoritative. Empty list + `None` stays disabled.
pub fn resolve_managed_relay_policy(
    relays: &[ConnectivityRelayConfig],
    fallback: ConnectivityRelayFallback,
) -> Result<EffectiveRelayPolicy, RelayResolveError> {
    if relays.is_empty() {
        return Ok(match fallback {
            ConnectivityRelayFallback::N0 => EffectiveRelayPolicy::N0,
            ConnectivityRelayFallback::None => EffectiveRelayPolicy::Disabled,
        });
    }
    let mut out = Vec::with_capacity(relays.len());
    for relay in relays {
        validate_relay_url(&relay.url)?;
        out.push(relay.clone());
    }
    Ok(EffectiveRelayPolicy::Custom(out))
}

fn configured_relays(
    input: &DirectRelayInput,
) -> Result<Vec<ConnectivityRelayConfig>, RelayResolveError> {
    let mut out = Vec::new();
    for url in &input.relay_urls {
        let url = url.trim();
        if url.is_empty() {
            continue;
        }
        validate_relay_url(url)?;
        let auth_token = input
            .credentials
            .get(url)
            .or_else(|| input.credentials.get(url.trim_end_matches('/')))
            .cloned()
            .filter(|t| !t.is_empty());
        out.push(ConnectivityRelayConfig {
            url: url.to_string(),
            region: None,
            auth_token,
            metering: false,
        });
    }
    Ok(out)
}

fn validate_relay_url(url: &str) -> Result<(), RelayResolveError> {
    url.parse::<iroh::RelayUrl>()
        .map(|_| ())
        .map_err(|e| RelayResolveError::InvalidUrl {
            url: url.to_string(),
            detail: e.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn default_auto_without_urls_is_n0() {
        let policy = resolve_direct_relay_policy(&DirectRelayInput::default()).unwrap();
        assert_eq!(policy, EffectiveRelayPolicy::N0);
        assert!(policy.uses_n0_infrastructure());
    }

    #[test]
    fn auto_with_custom_relays_uses_custom() {
        let policy = resolve_direct_relay_policy(&DirectRelayInput {
            mode: DirectRelayMode::Auto,
            relay_urls: vec!["https://relay.example.com".into()],
            credentials: BTreeMap::new(),
            ..Default::default()
        })
        .unwrap();
        match policy {
            EffectiveRelayPolicy::Custom(ref relays) => {
                assert_eq!(relays.len(), 1);
                assert_eq!(relays[0].url, "https://relay.example.com");
            }
            other => panic!("expected custom, got {other:?}"),
        }
        assert!(!policy.uses_n0_infrastructure());
    }

    #[test]
    fn custom_with_no_relays_is_error() {
        let err = resolve_direct_relay_policy(&DirectRelayInput {
            mode: DirectRelayMode::Custom,
            relay_urls: vec![],
            credentials: BTreeMap::new(),
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(err, RelayResolveError::CustomRequiresRelays);
    }

    #[test]
    fn custom_never_falls_back_to_n0() {
        let err = resolve_direct_relay_policy(&DirectRelayInput {
            mode: DirectRelayMode::Custom,
            relay_urls: vec![],
            credentials: creds(&[("https://relay.example.com", "tok")]),
            ..Default::default()
        })
        .unwrap_err();
        assert_ne!(
            resolve_direct_relay_policy(&DirectRelayInput {
                mode: DirectRelayMode::Custom,
                ..Default::default()
            })
            .ok(),
            Some(EffectiveRelayPolicy::N0)
        );
        assert_eq!(err, RelayResolveError::CustomRequiresRelays);
    }

    #[test]
    fn n0_mode_is_n0_even_with_urls() {
        let policy = resolve_direct_relay_policy(&DirectRelayInput {
            mode: DirectRelayMode::N0,
            relay_urls: vec!["https://relay.example.com".into()],
            credentials: BTreeMap::new(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(policy, EffectiveRelayPolicy::N0);
    }

    #[test]
    fn disabled_is_disabled() {
        let policy = resolve_direct_relay_policy(&DirectRelayInput {
            mode: DirectRelayMode::Disabled,
            relay_urls: vec!["https://relay.example.com".into()],
            credentials: BTreeMap::new(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(policy, EffectiveRelayPolicy::Disabled);
        assert!(!policy.uses_n0_infrastructure());
    }

    #[test]
    fn custom_attaches_encrypted_credentials() {
        let url = "https://relay.example.com";
        let policy = resolve_direct_relay_policy(&DirectRelayInput {
            mode: DirectRelayMode::Custom,
            relay_urls: vec![url.into()],
            credentials: creds(&[(url, "super-secret-token")]),
            ..Default::default()
        })
        .unwrap();
        let EffectiveRelayPolicy::Custom(relays) = policy else {
            panic!("custom");
        };
        assert_eq!(relays[0].auth_token.as_deref(), Some("super-secret-token"));
        let debug = format!("{:?}", EffectiveRelayPolicy::Custom(relays.clone()));
        assert!(!debug.contains("super-secret-token"), "{debug}");
    }

    #[test]
    fn managed_empty_none_stays_disabled() {
        let policy = resolve_managed_relay_policy(&[], ConnectivityRelayFallback::None).unwrap();
        assert_eq!(policy, EffectiveRelayPolicy::Disabled);
    }

    #[test]
    fn managed_empty_n0_is_n0() {
        let policy = resolve_managed_relay_policy(&[], ConnectivityRelayFallback::N0).unwrap();
        assert_eq!(policy, EffectiveRelayPolicy::N0);
    }

    #[test]
    fn managed_custom_relays_are_custom() {
        let relays = vec![ConnectivityRelayConfig {
            url: "https://relay.example.com".into(),
            region: Some("eu".into()),
            auth_token: Some("tok".into()),
            metering: true,
        }];
        let policy = resolve_managed_relay_policy(&relays, ConnectivityRelayFallback::N0).unwrap();
        match policy {
            EffectiveRelayPolicy::Custom(got) => {
                assert_eq!(got, relays);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn managed_invalid_url_is_error_not_n0() {
        let relays = vec![ConnectivityRelayConfig {
            url: "not a url".into(),
            region: None,
            auth_token: None,
            metering: false,
        }];
        let err = resolve_managed_relay_policy(&relays, ConnectivityRelayFallback::N0).unwrap_err();
        assert!(matches!(err, RelayResolveError::InvalidUrl { .. }));
    }

    #[test]
    fn parse_rejects_managed() {
        assert_eq!(
            DirectRelayMode::parse_str("managed"),
            Err(RelayResolveError::ManagedNotSelectable)
        );
    }

    fn relay(url: &str, token: Option<&str>) -> ConnectivityRelayConfig {
        ConnectivityRelayConfig {
            url: url.into(),
            region: None,
            auth_token: token.map(str::to_string),
            metering: false,
        }
    }

    fn custom(urls: &[&str]) -> EffectiveRelayPolicy {
        EffectiveRelayPolicy::Custom(urls.iter().map(|u| relay(u, None)).collect())
    }

    const A: &str = "https://a.example.com";
    const B: &str = "https://b.example.com";

    #[test]
    fn wire_format_is_mode_tagged() {
        let json = serde_json::to_value(EffectiveRelayPolicy::Disabled).unwrap();
        assert_eq!(json, serde_json::json!({"mode": "disabled"}));
        let json = serde_json::to_value(custom(&[A])).unwrap();
        assert_eq!(json["mode"], "custom");
        assert_eq!(json["relays"][0]["url"], A);
        let back: EffectiveRelayPolicy = serde_json::from_value(json).unwrap();
        assert_eq!(back, custom(&[A]));
        let n0: EffectiveRelayPolicy =
            serde_json::from_value(serde_json::json!({"mode": "n0"})).unwrap();
        assert_eq!(n0, EffectiveRelayPolicy::N0);
    }

    #[test]
    fn default_config_follows_network() {
        let input = DirectRelayInput::default();
        assert_eq!(
            input.local_choice().unwrap(),
            LocalRelayChoice::FollowNetwork
        );
        let r = input
            .resolve(Some(&EffectiveRelayPolicy::Disabled))
            .unwrap();
        assert_eq!(r.policy, EffectiveRelayPolicy::Disabled);
        assert!(r.divergence.is_none());
        let r = input.resolve(None).unwrap();
        assert_eq!(r.policy, EffectiveRelayPolicy::N0);
    }

    #[test]
    fn stricter_local_needs_no_opt_in() {
        let input = DirectRelayInput {
            mode: DirectRelayMode::Disabled,
            ..Default::default()
        };
        for network in [EffectiveRelayPolicy::N0, custom(&[A])] {
            let r = input.resolve(Some(&network)).unwrap();
            assert_eq!(r.policy, EffectiveRelayPolicy::Disabled);
            assert!(r.divergence.is_none());
        }
    }

    #[test]
    fn custom_subset_is_stricter_and_takes_network_token() {
        let input = DirectRelayInput {
            mode: DirectRelayMode::Custom,
            relay_urls: vec![A.into()],
            ..Default::default()
        };
        let network = EffectiveRelayPolicy::Custom(vec![
            relay(&format!("{A}/"), Some("net-token")),
            relay(B, None),
        ]);
        let r = input.resolve(Some(&network)).unwrap();
        assert!(r.divergence.is_none());
        assert_eq!(
            r.policy.custom_relays()[0].auth_token.as_deref(),
            Some("net-token")
        );
    }

    #[test]
    fn network_token_wins_over_local_token() {
        let input = DirectRelayInput {
            mode: DirectRelayMode::Custom,
            relay_urls: vec![A.into()],
            credentials: creds(&[(A, "local")]),
            ..Default::default()
        };
        let network = EffectiveRelayPolicy::Custom(vec![relay(A, Some("net"))]);
        let r = input.resolve(Some(&network)).unwrap();
        assert_eq!(
            r.policy.custom_relays()[0].auth_token.as_deref(),
            Some("net")
        );
        let untokened = EffectiveRelayPolicy::Custom(vec![relay(A, None)]);
        let r = input.resolve(Some(&untokened)).unwrap();
        assert_eq!(
            r.policy.custom_relays()[0].auth_token.as_deref(),
            Some("local")
        );
    }

    #[test]
    fn looser_local_refuses_without_opt_in() {
        let n0 = DirectRelayInput {
            mode: DirectRelayMode::N0,
            ..Default::default()
        };
        let err = n0.resolve(Some(&custom(&[A]))).unwrap_err();
        assert!(matches!(err, RelayResolveError::LooserThanNetwork { .. }));
        assert!(err.to_string().contains("allow-relay-divergence"), "{err}");
        assert!(n0.resolve(Some(&EffectiveRelayPolicy::Disabled)).is_err());

        let extra = DirectRelayInput {
            mode: DirectRelayMode::Custom,
            relay_urls: vec![A.into(), B.into()],
            ..Default::default()
        };
        assert!(extra.resolve(Some(&custom(&[A]))).is_err());
        assert!(extra.resolve(Some(&EffectiveRelayPolicy::N0)).is_err());
    }

    #[test]
    fn looser_local_with_opt_in_reports_divergence() {
        let input = DirectRelayInput {
            mode: DirectRelayMode::N0,
            ..Default::default()
        }
        .allow_network_divergence(true);
        let r = input
            .resolve(Some(&EffectiveRelayPolicy::Disabled))
            .unwrap();
        assert_eq!(r.policy, EffectiveRelayPolicy::N0);
        let d = r.divergence.expect("divergence");
        assert_eq!(d.network, EffectiveRelayPolicy::Disabled);
        assert!(d.to_string().contains("n0"), "{d}");
    }

    #[test]
    fn combine_networks_intersects() {
        assert_eq!(combine_network_relay_policies([]), None);
        assert_eq!(
            combine_network_relay_policies([&EffectiveRelayPolicy::N0, &EffectiveRelayPolicy::N0]),
            Some(EffectiveRelayPolicy::N0)
        );
        assert_eq!(
            combine_network_relay_policies([&EffectiveRelayPolicy::N0, &custom(&[A])]),
            Some(EffectiveRelayPolicy::Disabled)
        );
        let tokened = EffectiveRelayPolicy::Custom(vec![relay(A, Some("t"))]);
        let combined = combine_network_relay_policies([&custom(&[A, B]), &tokened]).unwrap();
        assert_eq!(combined.custom_relays().len(), 1);
        assert_eq!(combined.custom_relays()[0].auth_token.as_deref(), Some("t"));
        assert_eq!(
            combine_network_relay_policies([&custom(&[A]), &custom(&[B])]),
            Some(EffectiveRelayPolicy::Disabled)
        );
    }

    #[test]
    fn validate_rejects_bad_wire_policies() {
        assert!(validate_relay_policy(&custom(&["not a url"])).is_err());
        assert!(validate_relay_policy(&EffectiveRelayPolicy::Custom(vec![])).is_err());
        assert!(validate_relay_policy(&custom(&[A])).is_ok());
    }

    #[test]
    fn set_only_carries_over_network_tokens() {
        let set1 = network_policy_for_set(RelayPolicyMode::Custom, &[A.into()], None).unwrap();
        assert_eq!(set1.custom_relays()[0].auth_token, None);

        let rotated = network_policy_with_token(&set1, A, Some("t2")).unwrap();
        // Adding a relay keeps A's network token, B gets none.
        let set2 = network_policy_for_set(
            RelayPolicyMode::Custom,
            &[A.into(), B.into()],
            Some(&rotated),
        )
        .unwrap();
        assert_eq!(set2.custom_relays()[0].auth_token.as_deref(), Some("t2"));
        assert_eq!(set2.custom_relays()[1].auth_token, None);

        // A removed token stays removed.
        let removed = network_policy_with_token(&set2, A, None).unwrap();
        let set3 = network_policy_for_set(
            RelayPolicyMode::Custom,
            &[A.into(), B.into()],
            Some(&removed),
        )
        .unwrap();
        assert_eq!(set3.custom_relays()[0].auth_token, None);

        // A dropped and re-added relay comes back without a token.
        let only_b =
            network_policy_for_set(RelayPolicyMode::Custom, &[B.into()], Some(&set2)).unwrap();
        let readded = network_policy_for_set(
            RelayPolicyMode::Custom,
            &[A.into(), B.into()],
            Some(&only_b),
        )
        .unwrap();
        assert_eq!(readded.custom_relays()[0].auth_token, None);
    }

    #[test]
    fn set_rejects_urls_outside_custom() {
        let err = network_policy_for_set(RelayPolicyMode::Disabled, &[A.into()], None).unwrap_err();
        assert_eq!(err, RelayResolveError::UrlsRequireCustom);
        assert_eq!(
            network_policy_for_set(RelayPolicyMode::N0, &[], None).unwrap(),
            EffectiveRelayPolicy::N0
        );
    }

    #[test]
    fn rotate_token_rules() {
        let policy = EffectiveRelayPolicy::Custom(vec![relay(A, Some("t"))]);
        assert_eq!(
            network_policy_with_token(&policy, A, Some("  ")),
            Err(RelayResolveError::EmptyToken)
        );
        let removed = network_policy_with_token(&policy, &format!("{A}/"), None).unwrap();
        assert_eq!(removed.custom_relays()[0].auth_token, None);
        assert!(matches!(
            network_policy_with_token(&policy, B, Some("x")),
            Err(RelayResolveError::UnknownRelay(_))
        ));
        assert_eq!(
            network_policy_with_token(&EffectiveRelayPolicy::N0, A, Some("x")),
            Err(RelayResolveError::NotCustom)
        );
    }
}
