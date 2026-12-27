//! Shared Hickory resolver for names Tunnet does not own.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{Name, Record, RecordType};
use hickory_resolver::config::{
    ResolveHosts, ResolverConfig, ResolverOpts, ServerOrderingStrategy,
};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::{Resolver, TokioResolver};
use tunnet_common::DnsConfig;

use super::nameserver::{UpstreamSource, parse_upstream};

pub enum ExternalAnswer {
    Records(Vec<Record>),
    NxDomain,
    NoData,
    ServFail,
}

pub type ExtLookupFut<'a> = Pin<Box<dyn Future<Output = ExternalAnswer> + Send + 'a>>;

pub trait ExternalLookup: Send + Sync {
    fn lookup(&self, name: Name, qtype: RecordType) -> ExtLookupFut<'_>;
}

pub struct HickoryLookup {
    /// None while the system has no DNS servers.
    forwarder: ArcSwapOption<Forwarder>,
    dns: DnsConfig,
}

struct Forwarder {
    upstream: Vec<String>,
    resolver: TokioResolver,
}

impl Forwarder {
    fn new(dns: &DnsConfig) -> anyhow::Result<Self> {
        Ok(Self {
            upstream: dns.upstream.clone(),
            resolver: build_resolver(dns)?,
        })
    }
}

impl HickoryLookup {
    pub fn from_dns_config(dns: &DnsConfig) -> anyhow::Result<Self> {
        if wants_system(dns) {
            let lookup = Self {
                forwarder: ArcSwapOption::empty(),
                dns: dns.clone(),
            };
            lookup.use_system_nameservers(system_nameservers_excluding(std::iter::empty()))?;
            return Ok(lookup);
        }
        Ok(Self {
            forwarder: ArcSwapOption::from_pointee(Forwarder::new(dns)?),
            dns: dns.clone(),
        })
    }

    /// Forward to these from now on, if the configuration says `"system"`.
    ///
    /// PeerDNS itself is left out. With nothing else in the list the previous
    /// servers stay: a DHCP client empties it before it writes the new ones.
    pub fn use_system_nameservers(
        &self,
        servers: impl IntoIterator<Item = IpAddr>,
    ) -> anyhow::Result<()> {
        if !wants_system(&self.dns) {
            return Ok(());
        }
        let upstream: Vec<String> =
            filter_self_nameservers(servers, tunnet_common::resolver_self_ips())
                .into_iter()
                .map(|ip| format!("udp+tcp://{}", SocketAddr::new(ip, 53)))
                .collect();
        let same = self
            .forwarder
            .load()
            .as_ref()
            .is_some_and(|forwarder| forwarder.upstream == upstream);
        if upstream.is_empty() || same {
            return Ok(());
        }
        tracing::info!(?upstream, "PeerDNS forwards to the system's DNS servers");
        let forwarder = Forwarder::new(&DnsConfig {
            upstream,
            ..self.dns.clone()
        })?;
        self.forwarder.store(Some(Arc::new(forwarder)));
        Ok(())
    }
}

#[cfg(test)]
impl HickoryLookup {
    pub(super) fn upstream(&self) -> Vec<String> {
        self.forwarder
            .load()
            .as_ref()
            .map(|forwarder| forwarder.upstream.clone())
            .unwrap_or_default()
    }
}

fn wants_system(dns: &DnsConfig) -> bool {
    matches!(parse_upstream(&dns.upstream), Ok(UpstreamSource::System))
}

impl ExternalLookup for HickoryLookup {
    fn lookup(&self, name: Name, qtype: RecordType) -> ExtLookupFut<'_> {
        Box::pin(async move {
            let Some(forwarder) = self.forwarder.load_full() else {
                return ExternalAnswer::ServFail;
            };
            match forwarder.resolver.lookup(name, qtype).await {
                Ok(lookup) => {
                    let msg = lookup.message();
                    let mut records = Vec::new();
                    records.extend(msg.answers.iter().cloned());
                    records.extend(msg.authorities.iter().cloned());
                    records.extend(msg.additionals.iter().cloned());
                    if records.is_empty() {
                        ExternalAnswer::NoData
                    } else {
                        ExternalAnswer::Records(records)
                    }
                }
                Err(err) => map_resolve_error(&err),
            }
        })
    }
}

fn ensure_rustls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Read the OS resolver list, dropping any entry that points at PeerDNS
/// itself (loopback listener or in-TUN virtual address).
///
/// Whatever the system configuration says when a resolver is built, Hickory
/// never selects PeerDNS as its own upstream.
pub fn system_nameservers_excluding(excluded: impl IntoIterator<Item = Ipv4Addr>) -> Vec<IpAddr> {
    let Ok((conf, _)) = hickory_resolver::system_conf::read_system_conf() else {
        return Vec::new();
    };
    filter_self_nameservers(conf.name_servers.iter().map(|ns| ns.ip), excluded)
}

/// Pure filter used by [`system_nameservers_excluding`] and unit-tested
/// directly: drop PeerDNS's own addresses so a post-overlay system state can
/// never become our upstream.
pub fn filter_self_nameservers(
    candidates: impl IntoIterator<Item = IpAddr>,
    excluded: impl IntoIterator<Item = Ipv4Addr>,
) -> Vec<IpAddr> {
    let excluded: Vec<IpAddr> = excluded.into_iter().map(IpAddr::V4).collect();
    let mut out = Vec::new();
    for ip in candidates {
        if excluded.contains(&ip) || out.contains(&ip) {
            continue;
        }
        out.push(ip);
    }
    out
}

pub fn build_resolver(dns: &DnsConfig) -> anyhow::Result<TokioResolver> {
    ensure_rustls();
    match parse_upstream(&dns.upstream)? {
        UpstreamSource::System => {
            // Never resolve through ourselves: the OS state may already point
            // at PeerDNS if this runs after the overlay was applied
            // (or after roaming re-pointed the stub at us).
            let (conf, _) = hickory_resolver::system_conf::read_system_conf()
                .map_err(|e| anyhow::anyhow!("system DNS configuration: {e}"))?;
            let filtered = filter_self_nameservers(
                conf.name_servers.iter().map(|ns| ns.ip),
                tunnet_common::resolver_self_ips(),
            );
            if filtered.is_empty() {
                anyhow::bail!(
                    "system DNS points only at PeerDNS; refusing to create \
                     a recursive upstream loop. Configure an explicit upstream \
                     or capture the underlay resolver before installing the OS overlay"
                );
            }
            let explicit = ResolverConfig::from_parts(
                conf.domain().cloned(),
                conf.search().to_vec(),
                filtered
                    .into_iter()
                    .map(|ip| {
                        use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
                        NameServerConfig::new(
                            ip,
                            true,
                            vec![ConnectionConfig::udp(), ConnectionConfig::tcp()],
                        )
                    })
                    .collect(),
            );
            let mut builder =
                Resolver::builder_with_config(explicit, TokioRuntimeProvider::default());
            apply_tunnet_opts(builder.options_mut(), dns.dnssec);
            builder
                .build()
                .map_err(|e| anyhow::anyhow!("build system resolver: {e}"))
        }
        UpstreamSource::Config(config) => {
            let mut builder =
                Resolver::builder_with_config(config, TokioRuntimeProvider::default());
            apply_tunnet_opts(builder.options_mut(), dns.dnssec);
            builder
                .build()
                .map_err(|e| anyhow::anyhow!("build resolver: {e}"))
        }
    }
}

/// Options Hickory should use for the local stub proxy.
///
/// DNSSEC `validate` follows `DnsConfig.dnssec`. Hickory itself defaults to
/// off; we keep that unless the operator opts in, because a validating stub
/// in front of a non-validating forwarder (or a broken middlebox) SERVFAILs
/// signed zones that would otherwise resolve.
pub fn tunnet_resolver_opts(dnssec: bool) -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    apply_tunnet_opts(&mut opts, dnssec);
    opts
}

fn apply_tunnet_opts(opts: &mut ResolverOpts, dnssec: bool) {
    opts.edns0 = true;
    opts.try_tcp_on_error = true;
    opts.preserve_intermediates = true;
    opts.recursion_desired = true;
    opts.num_concurrent_reqs = 2;
    opts.max_active_requests = 32;
    opts.cache_size = 32;
    opts.attempts = 2;
    opts.timeout = Duration::from_secs(5);
    opts.use_hosts_file = ResolveHosts::Auto;
    opts.server_ordering_strategy = ServerOrderingStrategy::QueryStatistics;
    opts.validate = dnssec;
}

fn map_resolve_error(err: &NetError) -> ExternalAnswer {
    if err.is_nx_domain() {
        return ExternalAnswer::NxDomain;
    }
    if err.is_no_records_found() {
        return ExternalAnswer::NoData;
    }
    tracing::debug!(error = %err, "hickory lookup failed");
    ExternalAnswer::ServFail
}

pub fn map_external(answer: ExternalAnswer) -> (ResponseCode, Vec<Record>) {
    match answer {
        ExternalAnswer::Records(records) => (ResponseCode::NoError, records),
        ExternalAnswer::NxDomain => (ResponseCode::NXDomain, Vec::new()),
        ExternalAnswer::NoData => (ResponseCode::NoError, Vec::new()),
        ExternalAnswer::ServFail => (ResponseCode::ServFail, Vec::new()),
    }
}
