//! Endpoint connectivity: resolved relay policy plus independent discovery flags.
//!
//! Relay selection is [`EffectiveRelayPolicy`] only. DHT, mDNS, and LAN discovery
//! are separate and never implied by a connectivity "profile".

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;

use ipnet::Ipv4Net;
use iroh::Endpoint;
use iroh::RelayMode;
use iroh::dns::{BoxIter, DNS_TIMEOUT, DnsError, DnsResolver, Resolver, TxtRecordData};
use iroh::endpoint::presets;
use iroh::endpoint::{Builder, DirectAddrFilter};
use iroh::{EndpointAddr, RelayConfig, RelayMap, TransportAddr};
#[cfg(feature = "direct")]
use iroh_mainline_address_lookup::DhtAddressLookup;
use tunnet_common::VirtualResolverEndpoint;
use tunnet_common::{ConnectivityRelayConfig, ConnectivityRelayFallback};

#[cfg(feature = "direct")]
use super::mdns::apply_mdns;
pub use super::relay_policy::{
    DirectRelayInput, DirectRelayMode, EffectiveRelayPolicy, RelayResolveError,
    resolve_direct_relay_policy, resolve_managed_relay_policy,
};

/// Address lookup and LAN flags. Independent of relay policy, which each
/// mode resolves on its own (Direct: local input plus network relay config;
/// Managed: the control-plane snapshot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryOptions {
    pub enable_dht: bool,
    pub enable_mdns: bool,
    pub enable_lan_discovery: bool,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            enable_dht: true,
            enable_mdns: true,
            enable_lan_discovery: true,
        }
    }
}

impl DiscoveryOptions {
    /// Direct flags from local config.
    pub fn direct_from_config(cfg: &crate::TunnetConfig) -> Self {
        Self {
            enable_dht: cfg.effective_dht_default(),
            enable_mdns: cfg.effective_mdns_default(),
            enable_lan_discovery: cfg.effective_lan_discovery_default(),
        }
    }

    /// Fail-closed until the control-plane snapshot is applied.
    pub fn managed_default() -> Self {
        Self {
            enable_dht: false,
            enable_mdns: false,
            enable_lan_discovery: false,
        }
    }
}

/// Endpoint settings after relay policy has been resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectivityOptions {
    pub relay: EffectiveRelayPolicy,
    pub discovery: DiscoveryOptions,
}

impl ConnectivityOptions {
    pub fn new(relay: EffectiveRelayPolicy, discovery: DiscoveryOptions) -> Self {
        Self { relay, discovery }
    }

    /// Relay policy from the control-plane snapshot. Local Direct
    /// `relay-mode` is ignored.
    pub fn managed(
        discovery: DiscoveryOptions,
        relays: &[ConnectivityRelayConfig],
        fallback: ConnectivityRelayFallback,
    ) -> Result<Self, RelayResolveError> {
        Ok(Self::new(
            resolve_managed_relay_policy(relays, fallback)?,
            discovery,
        ))
    }
}

/// Build an iroh [`RelayMap`] from resolved custom relay configs.
pub fn relay_map_from_configs(
    relays: &[ConnectivityRelayConfig],
) -> Result<RelayMap, iroh::RelayUrlParseError> {
    let map = RelayMap::empty();
    for relay in relays {
        let url: iroh::RelayUrl = relay.url.parse()?;
        let mut config = RelayConfig::from(url.clone());
        if let Some(token) = relay.auth_token.as_deref().filter(|t| !t.is_empty()) {
            config = config.with_auth_token(token.to_string());
        }
        map.insert(url, Arc::new(config));
    }
    Ok(map)
}

/// DNS that omits AAAA when A exists.
///
/// iroh picks the relay TCP family from `udp_v6` in net report (IPv6 first when
/// IPv6 STUN works). n0's IPv4 and IPv6 frontends do not share QUIC-over-relay
/// sessions, so a dual-stack coordinator never sees an IPv4-only joiner. Direct
/// UDP IPv6 is unchanged: magicsock still binds `[::]` and holepunches.
fn ipv4_preferred_dns() -> DnsResolver {
    DnsResolver::custom(Ipv4PreferredDns {
        inner: DnsResolver::new(),
    })
}

#[derive(Debug, Clone)]
struct Ipv4PreferredDns {
    inner: DnsResolver,
}

impl Ipv4PreferredDns {
    fn lookup_v4(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<Ipv4Addr>, DnsError>> + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let addrs = inner.lookup_ipv4(host, DNS_TIMEOUT).await?;
            let v4: Vec<Ipv4Addr> = addrs
                .filter_map(|ip| match ip {
                    IpAddr::V4(v) => Some(v),
                    IpAddr::V6(_) => None,
                })
                .collect();
            Ok(Box::new(v4.into_iter()) as BoxIter<Ipv4Addr>)
        })
    }
}

impl Resolver for Ipv4PreferredDns {
    fn lookup_ipv4(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<Ipv4Addr>, DnsError>> + Send>> {
        self.lookup_v4(host)
    }

    fn lookup_ipv6(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<Ipv6Addr>, DnsError>> + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            if let Ok(mut v4) = inner.lookup_ipv4(host.clone(), DNS_TIMEOUT).await
                && v4.any(|ip| ip.is_ipv4())
            {
                return Ok(Box::new(std::iter::empty()) as BoxIter<Ipv6Addr>);
            }
            let addrs = inner.lookup_ipv6(host, DNS_TIMEOUT).await?;
            let v6: Vec<Ipv6Addr> = addrs
                .filter_map(|ip| match ip {
                    IpAddr::V6(v) => Some(v),
                    IpAddr::V4(_) => None,
                })
                .collect();
            Ok(Box::new(v6.into_iter()) as BoxIter<Ipv6Addr>)
        })
    }

    fn lookup_txt(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<TxtRecordData>, DnsError>> + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let recs: Vec<TxtRecordData> = inner.lookup_txt(host, DNS_TIMEOUT).await?.collect();
            Ok(Box::new(recs.into_iter()) as BoxIter<TxtRecordData>)
        })
    }

    fn clear_cache(&self) {
        self.inner.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        self.inner.reset();
        Box::new(Self {
            inner: self.inner.clone(),
        })
    }
}

/// Start an endpoint builder from the resolved relay policy.
///
/// N0 uses the n0 preset (relays + n0 DNS lookup). Custom and Disabled use
/// [`presets::Minimal`] so n0 DNS discovery is not pulled in as a side effect.
/// Custom also installs [`CustomRelayLookup`]; this builder is shared, so it
/// applies to Direct nodes with custom relays as well as managed agents.
pub fn endpoint_builder(opts: &ConnectivityOptions) -> Builder {
    let builder = match &opts.relay {
        EffectiveRelayPolicy::N0 => Endpoint::builder(presets::N0),
        EffectiveRelayPolicy::Custom(relays) => {
            let map =
                relay_map_from_configs(relays).expect("resolver already validated relay URLs");
            Endpoint::builder(presets::Minimal)
                .address_lookup(CustomRelayLookup(map.clone()))
                .relay_mode(RelayMode::Custom(map))
        }
        EffectiveRelayPolicy::Disabled => {
            Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
        }
    };
    builder.dns_resolver(ipv4_preferred_dns())
}

/// Address lookup for custom relays.
///
/// Peers are dialed by endpoint id only, and without n0 DNS nothing maps an id
/// to its home relay. Offer every configured relay; the one the peer is
/// connected to carries the handshake, and hole punching takes over from there.
///
/// Holds a clone of the endpoint's [`RelayMap`], which shares its storage, so
/// live relay changes (Direct's relay runtime) apply here too. iroh does not
/// restrict relay addresses to the map, so a removed relay must not be offered.
#[derive(Debug, Clone)]
struct CustomRelayLookup(RelayMap);

impl iroh::address_lookup::AddressLookup for CustomRelayLookup {
    fn resolve(
        &self,
        endpoint_id: iroh::EndpointId,
    ) -> Option<
        futures_util::stream::BoxStream<
            'static,
            Result<iroh::address_lookup::Item, iroh::address_lookup::Error>,
        >,
    > {
        let urls: Vec<iroh::RelayUrl> = self.0.urls();
        if urls.is_empty() {
            return None;
        }
        let data = iroh::address_lookup::EndpointData::new(
            urls.into_iter().map(TransportAddr::Relay).collect(),
        );
        let info = iroh::address_lookup::EndpointInfo::from_parts(endpoint_id, data);
        let item = iroh::address_lookup::Item::new(info, "custom-relays", None);
        Some(Box::pin(futures_util::stream::iter([Ok(item)])))
    }
}

/// True when an IPv4 address belongs to a Tunnet overlay or the in-TUN resolver.
pub fn is_overlay_underlay_ip(ip: std::net::Ipv4Addr, overlay_nets: &[Ipv4Net]) -> bool {
    ip == VirtualResolverEndpoint::IP || overlay_nets.iter().any(|net| net.contains(&ip))
}

/// Drop overlay/TUN IPv4 candidates. Relays, IPv6, and non-overlay IPv4 stay.
pub fn strip_overlay_addrs(mut addr: EndpointAddr, overlay_nets: &[Ipv4Net]) -> EndpointAddr {
    addr.addrs.retain(|a| match a {
        TransportAddr::Ip(sa) => match sa.ip() {
            IpAddr::V4(v4) => !is_overlay_underlay_ip(v4, overlay_nets),
            IpAddr::V6(_) => true,
        },
        _ => true,
    });
    addr
}

/// Rejects overlay addresses as iroh direct-address candidates.
#[derive(Debug)]
struct OverlayCandidateFilter(Vec<Ipv4Net>);

impl DirectAddrFilter for OverlayCandidateFilter {
    fn use_nat_candidate(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => !is_overlay_underlay_ip(v4, &self.0),
            IpAddr::V6(_) => true,
        }
    }
}

/// Keep overlay interface addresses out of iroh's direct addresses.
///
/// The TUN's address is a local interface address like any other, so iroh would
/// publish it and offer it as a QUIC NAT traversal candidate. A path to or from
/// it routes underlay traffic back into the tunnel: either a path through the
/// tunnel itself, which pins `max_datagram_size` to the QUIC floor, or a path
/// sourced from the overlay address over the underlay, whose replies the peer
/// routes into its own TUN, so iroh selects a path that cannot deliver. The
/// filter applies where iroh gathers its direct addresses, which feeds both
/// publishing and NAT traversal.
pub fn apply_overlay_addr_filter(builder: Builder, overlay_nets: &[Ipv4Net]) -> Builder {
    if overlay_nets.is_empty() {
        return builder;
    }
    builder.direct_addr_filter(OverlayCandidateFilter(overlay_nets.to_vec()))
}

/// Drop relay URLs that `policy` does not allow, keeping non-relay addresses.
pub fn restrict_dial_relays(mut addr: EndpointAddr, policy: &EffectiveRelayPolicy) -> EndpointAddr {
    match policy {
        EffectiveRelayPolicy::N0 => {}
        EffectiveRelayPolicy::Disabled => addr.addrs.retain(|a| !a.is_relay()),
        EffectiveRelayPolicy::Custom(relays) => addr.addrs.retain(|a| match a {
            TransportAddr::Relay(url) => relays
                .iter()
                .any(|r| r.url.parse::<iroh::RelayUrl>().is_ok_and(|r| &r == url)),
            _ => true,
        }),
    }
    addr
}

/// Live relay policy used to filter peer addresses returned by address lookup.
#[derive(Debug, Clone)]
pub struct RelayPolicyFilter(Arc<parking_lot::RwLock<EffectiveRelayPolicy>>);

impl RelayPolicyFilter {
    pub fn new(policy: EffectiveRelayPolicy) -> Self {
        Self(Arc::new(parking_lot::RwLock::new(policy)))
    }

    pub fn update(&self, policy: EffectiveRelayPolicy) {
        *self.0.write() = policy;
    }

    pub fn current(&self) -> EffectiveRelayPolicy {
        self.0.read().clone()
    }

    pub fn filter_endpoint_addr(&self, addr: EndpointAddr) -> EndpointAddr {
        let policy = self.0.read();
        restrict_dial_relays(addr, &policy)
    }

    /// Filter relay addresses out of an address-lookup item according to the
    /// current policy. Returns `None` if no transport addresses remain.
    pub fn filter_lookup_item(
        &self,
        item: iroh::address_lookup::Item,
    ) -> Option<iroh::address_lookup::Item> {
        let policy = self.0.read().clone();
        if matches!(policy, EffectiveRelayPolicy::N0) {
            return Some(item);
        }
        let filtered_addrs: Vec<TransportAddr> = item
            .addrs()
            .filter(|addr| match addr {
                TransportAddr::Relay(url) => match &policy {
                    EffectiveRelayPolicy::N0 => true,
                    EffectiveRelayPolicy::Disabled => false,
                    EffectiveRelayPolicy::Custom(relays) => relays
                        .iter()
                        .any(|r| r.url.parse::<iroh::RelayUrl>().is_ok_and(|r| &r == url)),
                },
                _ => true,
            })
            .cloned()
            .collect();
        if filtered_addrs.is_empty() {
            return None;
        }
        let mut data = iroh::address_lookup::EndpointData::new(filtered_addrs);
        if let Some(user_data) = item.user_data() {
            data = data.with_user_data(user_data.clone());
        }
        let info = iroh::address_lookup::EndpointInfo::from_parts(item.endpoint_id(), data);
        Some(iroh::address_lookup::Item::new(
            info,
            item.provenance(),
            item.last_updated(),
        ))
    }
}

/// Wraps an [`iroh::address_lookup::AddressLookupBuilder`] so resolved peer
/// relay URLs outside [`RelayPolicyFilter`] are stripped before iroh dials them.
#[derive(Debug, Clone)]
pub struct RelayFilteredLookupBuilder<B> {
    inner: B,
    filter: RelayPolicyFilter,
}

impl<B> RelayFilteredLookupBuilder<B> {
    pub fn new(inner: B, filter: RelayPolicyFilter) -> Self {
        Self { inner, filter }
    }
}

impl<B: iroh::address_lookup::AddressLookupBuilder> iroh::address_lookup::AddressLookupBuilder
    for RelayFilteredLookupBuilder<B>
{
    fn into_address_lookup(
        self,
        endpoint: &Endpoint,
    ) -> Result<
        impl iroh::address_lookup::AddressLookup,
        iroh::address_lookup::AddressLookupBuilderError,
    > {
        let inner = self.inner.into_address_lookup(endpoint)?;
        Ok(RelayFilteredLookup {
            inner,
            filter: self.filter,
        })
    }
}

/// [`iroh::address_lookup::AddressLookup`] wrapper that filters resolved relay
/// URLs against a live [`RelayPolicyFilter`].
#[derive(Debug, Clone)]
pub struct RelayFilteredLookup<L> {
    inner: L,
    filter: RelayPolicyFilter,
}

impl<L> RelayFilteredLookup<L> {
    pub fn new(inner: L, filter: RelayPolicyFilter) -> Self {
        Self { inner, filter }
    }
}

impl<L: iroh::address_lookup::AddressLookup> iroh::address_lookup::AddressLookup
    for RelayFilteredLookup<L>
{
    fn publish(&self, data: &iroh::address_lookup::EndpointData) {
        self.inner.publish(data);
    }

    fn resolve(
        &self,
        endpoint_id: iroh::EndpointId,
    ) -> Option<
        futures_util::stream::BoxStream<
            'static,
            Result<iroh::address_lookup::Item, iroh::address_lookup::Error>,
        >,
    > {
        use futures_util::StreamExt;
        let stream = self.inner.resolve(endpoint_id)?;
        let filter = self.filter.clone();
        Some(Box::pin(stream.filter_map(move |res| {
            let out = match res {
                Ok(item) => filter.filter_lookup_item(item).map(Ok),
                Err(err) => Some(Err(err)),
            };
            std::future::ready(out)
        })))
    }
}

/// Attach address-lookup services independently of relay policy.
pub fn apply_connectivity(builder: Builder, opts: &ConnectivityOptions) -> Builder {
    let filter = RelayPolicyFilter::new(opts.relay.clone());
    apply_connectivity_with_filter(builder, opts, &filter)
}

/// Attach address-lookup services with a shared live [`RelayPolicyFilter`].
pub fn apply_connectivity_with_filter(
    builder: Builder,
    opts: &ConnectivityOptions,
    filter: &RelayPolicyFilter,
) -> Builder {
    #[cfg(feature = "direct")]
    {
        let mut builder = builder;
        if opts.discovery.enable_dht {
            tracing::info!("Mainline DHT address lookup enabled");
            builder = builder.address_lookup(RelayFilteredLookupBuilder::new(
                DhtAddressLookup::builder(),
                filter.clone(),
            ));
        }
        apply_mdns(builder, opts.discovery.enable_mdns, filter.clone())
    }
    #[cfg(not(feature = "direct"))]
    {
        let _ = (opts, filter);
        builder
    }
}

/// Whether this policy would contact n0 relay/DNS infrastructure via the preset.
pub fn relay_uses_n0_preset(policy: &EffectiveRelayPolicy) -> bool {
    policy.uses_n0_infrastructure()
}

/// Relay auth denial observed via `home_relay_status`
///
/// Returns `(relay_url, reason)` for the first home relay reporting
/// [`iroh::endpoint::RelayStatus::auth_denied_reason`]. Unlike transient
/// failures this won't resolve by retrying with the same credentials, so
/// callers should surface it rather than wait for `Endpoint::online`.
pub fn relay_auth_denied_detail(endpoint: &Endpoint) -> Option<(String, String)> {
    use iroh::Watcher;
    let mut watcher = endpoint.home_relay_status();
    watcher.get().iter().find_map(|s| {
        s.auth_denied_reason()
            .map(|reason| (s.url().to_string(), reason.to_string()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom_relay(url: &str, token: Option<&str>, metering: bool) -> ConnectivityRelayConfig {
        ConnectivityRelayConfig {
            url: url.into(),
            region: None,
            auth_token: token.map(str::to_string),
            metering,
        }
    }

    #[test]
    fn managed_discovery_is_off_until_snapshot() {
        let d = DiscoveryOptions::managed_default();
        assert!(!d.enable_mdns);
        assert!(!d.enable_lan_discovery);
        assert!(!d.enable_dht);
    }

    #[cfg(feature = "direct")]
    #[test]
    fn disabled_plus_lan_discovery_is_valid() {
        let opts = ConnectivityOptions::new(
            EffectiveRelayPolicy::Disabled,
            DiscoveryOptions {
                enable_dht: false,
                ..Default::default()
            },
        );
        assert!(opts.discovery.enable_lan_discovery);
        assert!(!relay_uses_n0_preset(&opts.relay));
        let _builder = apply_connectivity(endpoint_builder(&opts), &opts);
    }

    #[cfg(feature = "direct")]
    #[test]
    fn lan_discovery_independent_of_relay_mode() {
        for relay in [
            EffectiveRelayPolicy::N0,
            EffectiveRelayPolicy::Disabled,
            EffectiveRelayPolicy::Custom(vec![custom_relay(
                "https://relay.example.com",
                None,
                false,
            )]),
        ] {
            let opts = ConnectivityOptions::new(
                relay,
                DiscoveryOptions {
                    enable_mdns: false,
                    ..Default::default()
                },
            );
            assert!(opts.discovery.enable_lan_discovery);
            let _builder = endpoint_builder(&opts);
        }
    }

    #[cfg(any(feature = "direct", feature = "managed"))]
    #[test]
    fn custom_relays_builder_uses_custom_map() {
        let relays = vec![custom_relay(
            "https://relay.example.com",
            Some("tok"),
            false,
        )];
        let opts = ConnectivityOptions::managed(
            DiscoveryOptions::managed_default(),
            &relays,
            ConnectivityRelayFallback::None,
        )
        .expect("snapshot");
        assert!(!opts.relay.uses_n0_infrastructure());
        let _builder = endpoint_builder(&opts);
        let map = relay_map_from_configs(opts.relay.custom_relays()).expect("parse");
        assert_eq!(map.len(), 1);
    }

    #[tokio::test]
    async fn custom_relay_lookup_offers_every_relay() {
        use futures_util::StreamExt;
        use iroh::address_lookup::AddressLookup;
        let lookup = CustomRelayLookup(
            RelayMap::try_from_iter(["https://a.example.com", "https://b.example.com"]).unwrap(),
        );
        let peer = iroh::SecretKey::generate().public();
        let item = lookup
            .resolve(peer)
            .expect("resolves any peer")
            .next()
            .await
            .expect("one item")
            .expect("ok");
        assert_eq!(item.endpoint_id(), peer);
        assert_eq!(item.endpoint_info().relay_urls().count(), 2);
        assert!(CustomRelayLookup(RelayMap::empty()).resolve(peer).is_none());
    }

    #[test]
    fn custom_relay_lookup_follows_live_relay_map() {
        use iroh::address_lookup::AddressLookup;
        let map = RelayMap::try_from_iter(["https://a.example.com"]).unwrap();
        let lookup = CustomRelayLookup(map.clone());
        let peer = iroh::SecretKey::generate().public();
        assert!(lookup.resolve(peer).is_some());
        map.remove(&"https://a.example.com".parse().unwrap());
        assert!(lookup.resolve(peer).is_none());
    }

    #[cfg(any(feature = "direct", feature = "managed"))]
    #[test]
    fn managed_snapshot_decides_the_relays() {
        let none = ConnectivityOptions::managed(
            DiscoveryOptions::default(),
            &[],
            ConnectivityRelayFallback::None,
        )
        .unwrap();
        assert_eq!(none.relay, EffectiveRelayPolicy::Disabled);
        let _builder = endpoint_builder(&none);

        let custom = ConnectivityOptions::managed(
            DiscoveryOptions::default(),
            &[custom_relay(
                "https://org-relay.example.com",
                Some("managed-tok"),
                true,
            )],
            ConnectivityRelayFallback::N0,
        )
        .unwrap();
        assert_eq!(
            custom.relay.custom_relays()[0].url,
            "https://org-relay.example.com"
        );
        assert!(!relay_uses_n0_preset(&custom.relay));
    }

    #[test]
    fn auth_token_debug_is_redacted() {
        let relay = ConnectivityRelayConfig {
            url: "https://relay.example.com".into(),
            region: None,
            auth_token: Some("never-log-me".into()),
            metering: false,
        };
        let rendered = format!("{relay:?}");
        assert!(!rendered.contains("never-log-me"), "{rendered}");
        let policy = EffectiveRelayPolicy::Custom(vec![relay]);
        let rendered = format!("{policy:?}");
        assert!(!rendered.contains("never-log-me"), "{rendered}");
    }

    #[test]
    fn direct_discovery_follows_config_not_relay_mode() {
        let mut cfg = crate::TunnetConfig::default();
        cfg.network.relay_mode = crate::direct::DirectRelayMode::Disabled;
        cfg.network.lan_discovery = Some(true);
        cfg.network.mdns = Some(true);
        cfg.network.dht = Some(false);
        let d = DiscoveryOptions::direct_from_config(&cfg);
        assert!(d.enable_lan_discovery);
        assert!(d.enable_mdns);
        assert!(!d.enable_dht);
    }

    #[test]
    fn strip_overlay_keeps_relay_lan_and_v6() {
        let overlay: Ipv4Net = "10.38.0.0/16".parse().unwrap();
        let id = iroh::SecretKey::generate().public();
        let relay: iroh::RelayUrl = "https://euc1-1.relay.n0.iroh.link.".parse().unwrap();
        let addr = strip_overlay_addrs(
            EndpointAddr::new(id)
                .with_relay_url(relay.clone())
                .with_ip_addr("10.38.150.60:11204".parse().unwrap())
                .with_ip_addr("192.168.1.20:11204".parse().unwrap())
                .with_ip_addr("[2001:db8::1]:11204".parse().unwrap())
                .with_ip_addr((tunnet_common::VirtualResolverEndpoint::IP, 53).into()),
            &[overlay],
        );
        assert!(addr.relay_urls().any(|u| u == &relay));
        let ips: Vec<_> = addr.ip_addrs().copied().collect();
        assert!(ips.iter().any(|a| a.ip().to_string() == "192.168.1.20"));
        assert!(ips.iter().any(|a| a.is_ipv6()));
        assert!(!ips.iter().any(|a| a.ip().to_string() == "10.38.150.60"));
        assert!(!ips
            .iter()
            .any(|a| a.ip() == std::net::IpAddr::V4(tunnet_common::VirtualResolverEndpoint::IP)));
    }

    #[tokio::test]
    async fn relay_filtered_lookup_enforces_policy_and_follows_updates() {
        use futures_util::StreamExt;
        use iroh::address_lookup::AddressLookup;
        use iroh::address_lookup::memory::MemoryLookup;

        let peer = iroh::SecretKey::generate().public();
        let allowed_a: iroh::RelayUrl = "https://a.example.com".parse().unwrap();
        let allowed_b: iroh::RelayUrl = "https://b.example.com".parse().unwrap();
        let disallowed: iroh::RelayUrl = "https://n0.example.com".parse().unwrap();
        let lan: std::net::SocketAddr = "192.168.1.10:11204".parse().unwrap();

        let mem = MemoryLookup::with_provenance("mdns");
        mem.add_endpoint_info(
            EndpointAddr::new(peer)
                .with_relay_url(allowed_a.clone())
                .with_relay_url(disallowed.clone())
                .with_ip_addr(lan),
        );

        // Custom(A): keeps A and LAN IP, strips disallowed.
        let filter = RelayPolicyFilter::new(EffectiveRelayPolicy::Custom(vec![custom_relay(
            "https://a.example.com",
            None,
            false,
        )]));
        let lookup = RelayFilteredLookup::new(mem.clone(), filter.clone());

        let item = lookup
            .resolve(peer)
            .unwrap()
            .next()
            .await
            .expect("item")
            .unwrap();
        assert_eq!(item.provenance(), "mdns");
        assert_eq!(
            item.relay_urls().cloned().collect::<Vec<_>>(),
            vec![allowed_a.clone()]
        );
        assert_eq!(item.ip_addrs().copied().collect::<Vec<_>>(), vec![lan]);

        // Live update to Custom(B): neither A nor disallowed is allowed; LAN IP stays.
        filter.update(EffectiveRelayPolicy::Custom(vec![custom_relay(
            "https://b.example.com",
            None,
            false,
        )]));
        let item = lookup
            .resolve(peer)
            .unwrap()
            .next()
            .await
            .expect("item")
            .unwrap();
        assert_eq!(item.relay_urls().count(), 0);
        assert_eq!(item.ip_addrs().copied().collect::<Vec<_>>(), vec![lan]);

        // Live update to Disabled: drops all relay URLs, keeps LAN IP.
        filter.update(EffectiveRelayPolicy::Disabled);
        let item = lookup
            .resolve(peer)
            .unwrap()
            .next()
            .await
            .expect("item")
            .unwrap();
        assert_eq!(item.relay_urls().count(), 0);
        assert_eq!(item.ip_addrs().copied().collect::<Vec<_>>(), vec![lan]);

        // Relay-only peer with only disallowed relays yields no item at all.
        let relay_only_peer = iroh::SecretKey::generate().public();
        mem.add_endpoint_info(
            EndpointAddr::new(relay_only_peer)
                .with_relay_url(allowed_b)
                .with_relay_url(disallowed),
        );
        assert!(
            lookup
                .resolve(relay_only_peer)
                .unwrap()
                .next()
                .await
                .is_none()
        );

        // Live update to N0: passes everything through unchanged.
        filter.update(EffectiveRelayPolicy::N0);
        let item = lookup
            .resolve(relay_only_peer)
            .unwrap()
            .next()
            .await
            .expect("item")
            .unwrap();
        assert_eq!(item.relay_urls().count(), 2);
    }
}
