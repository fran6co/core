//! Whether whoever is at the other end of a connection may be logged in: asked
//! when they log in, before they start something, and again whenever the answer
//! can have changed.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::watch;
use tunnet_core::direct::AuthCache;
use tunnet_core::{AclEngine, RoutingTable};

use super::account;
use super::authorize::{
    AuthorizedSession, AuthzFailure, BindingPolicy, CheckState, MeshSource, Permission,
    RequestedAccount, identify_source, permit_direct, permit_managed,
};
use super::listener::SshBinding;
use super::server::SshServeDeps;

enum Login {
    NotYet,
    In(Arc<AuthorizedSession>),
    Withdrawn(AuthzFailure),
}

/// The login of one connection.
#[derive(Clone)]
pub struct Access {
    routes: RoutingTable,
    acl: AclEngine,
    direct_auth: Option<AuthCache>,
    binding: SshBinding,
    peer_addr: SocketAddr,
    login: Arc<watch::Sender<Login>>,
}

impl Access {
    pub fn new(deps: &SshServeDeps, binding: SshBinding, peer_addr: SocketAddr) -> Self {
        Self {
            routes: deps.routes.clone(),
            acl: deps.acl.clone(),
            direct_auth: deps.direct_auth.clone(),
            binding,
            peer_addr,
            login: Arc::new(watch::Sender::new(Login::NotYet)),
        }
    }

    /// What a login as `user` would give. Logs nobody in.
    pub fn ask(&self, user: &str) -> Result<AuthorizedSession, AuthzFailure> {
        let is_managed = matches!(self.binding.policy, BindingPolicy::Managed);
        let requested = RequestedAccount {
            name: user.to_string(),
            is_interactive: is_managed
                && account::interactive_usernames()
                    .iter()
                    .any(|account| account.eq_ignore_ascii_case(user)),
        };
        let (source, permission) = self.decide(&requested, None)?;
        let account = account::resolve(user).map_err(|_| AuthzFailure::AccountMissing {
            requested: user.to_string(),
        })?;
        Ok(AuthorizedSession {
            source,
            requested,
            account,
            permission,
        })
    }

    /// Logs them in until [`Self::enforce`] ends it.
    pub fn log_in(&self, session: AuthorizedSession) {
        self.login.send_replace(Login::In(Arc::new(session)));
    }

    /// Who is logged in, and what they may do now, unless that is nothing.
    pub fn current(&self) -> Option<(Arc<AuthorizedSession>, Permission)> {
        let session = match &*self.login.borrow() {
            Login::In(session) => session.clone(),
            Login::NotYet | Login::Withdrawn(_) => return None,
        };
        let permission = self.ask_again(&session).ok()?;
        Some((session, permission))
    }

    /// Returns once a login may not go on, and has ended it.
    pub async fn enforce(&self) {
        // From before the login, so that no change is missed.
        let mut routes = self.routes.subscribe_changes();
        let mut settings = match &self.binding.policy {
            BindingPolicy::Direct { settings } => Some(settings.clone()),
            BindingPolicy::Managed => None,
        };
        let mut auth = self.direct_auth.as_ref().map(AuthCache::subscribe_changes);
        let mut login = self.login.subscribe();
        let session = loop {
            if let Login::In(session) = &*login.borrow_and_update() {
                break session.clone();
            }
            // Never fails, because `self` can still change it.
            let _ = login.changed().await;
        };
        loop {
            if let Err(reason) = self.ask_again(&session) {
                tracing::info!(
                    peer = %session.source.endpoint,
                    user = %session.requested.name,
                    network = %self.binding.network_id,
                    reason = %reason.log_message(),
                    "ending an SSH login"
                );
                self.login.send_replace(Login::Withdrawn(reason));
                return;
            }
            tokio::select! {
                _ = routes.changed() => {}
                () = next_change(auth.as_mut()) => {}
                () = next_change(settings.as_mut()) => {}
            }
        }
    }

    /// Returns once [`Self::enforce`] has ended the login.
    pub async fn withdrawn(&self) {
        let mut login = self.login.subscribe();
        // Never fails, because `self` can still change it.
        let _ = login
            .wait_for(|login| matches!(login, Login::Withdrawn(_)))
            .await;
    }

    /// Why [`Self::enforce`] has ended the login, if it has.
    pub fn withdrawal(&self) -> Option<AuthzFailure> {
        match &*self.login.borrow() {
            Login::Withdrawn(reason) => Some(reason.clone()),
            Login::NotYet | Login::In(_) => None,
        }
    }

    fn ask_again(&self, session: &AuthorizedSession) -> Result<Permission, AuthzFailure> {
        let (_, now) = self.decide(&session.requested, Some(&session.source))?;
        let was_checked = !matches!(session.permission.check, CheckState::None);
        if !was_checked && matches!(now.check, CheckState::Required { .. }) {
            return Err(AuthzFailure::CheckRequired);
        }
        Ok(now)
    }

    /// `known` is who has logged in here, if someone has.
    fn decide(
        &self,
        requested: &RequestedAccount,
        known: Option<&MeshSource>,
    ) -> Result<(MeshSource, Permission), AuthzFailure> {
        self.acl.read_together(|| {
            let source = self.source(known)?;
            let permission = match &self.binding.policy {
                BindingPolicy::Direct { settings } => {
                    permit_direct(&settings.borrow(), &requested.name)
                }
                BindingPolicy::Managed => permit_managed(
                    &source,
                    &self.acl.self_id.load(),
                    &self.binding.network_name,
                    requested,
                    &self.acl.bundle.load().ssh_rules,
                ),
            }?;
            Ok((source, permission))
        })
    }

    fn source(&self, known: Option<&MeshSource>) -> Result<MeshSource, AuthzFailure> {
        let network = self.binding.network_id;
        let is_member = |endpoint: &str| match &self.direct_auth {
            Some(auth) => auth.contains_network(endpoint, network),
            None => self.routes.lookup_endpoint_in(network, endpoint).is_some(),
        };
        let found = identify_source(self.peer_addr, network, &self.routes);
        let Some(known) = known else {
            let source = found?;
            return if is_member(&source.endpoint) {
                Ok(source)
            } else {
                Err(AuthzFailure::NotCurrentMember)
            };
        };
        if !is_member(&known.endpoint) {
            return Err(AuthzFailure::NoLongerMember);
        }
        if let Ok(source) = found
            && source.endpoint == known.endpoint
        {
            Ok(source)
        } else if self.awaits_record(&known.endpoint) {
            Ok(known.clone())
        } else {
            Err(AuthzFailure::AddressLost)
        }
    }

    /// Whether a member has no address only because its new record has not
    /// arrived. A Direct network signs new ones for all who stay after a
    /// removal. Until then the routes lack the member, and only a removal takes
    /// it out of the [`AuthCache`].
    fn awaits_record(&self, endpoint: &str) -> bool {
        let (Some(auth), IpAddr::V4(address)) = (&self.direct_auth, self.peer_addr.ip()) else {
            return false;
        };
        let holder = self.routes.lookup_ip(&address);
        holder.is_none_or(|holder| holder.endpoint_hex == endpoint)
            && auth.networks_for(endpoint).into_iter().any(|network| {
                let route = self.routes.lookup_endpoint_in(network, endpoint);
                route.is_none()
            })
    }
}

/// Never returns if there is nothing that could change it.
async fn next_change<T>(value: Option<&mut watch::Receiver<T>>) {
    if let Some(value) = value
        && value.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tunnet_common::policy::{PolicyBundle, Selector, SshAction, SshPolicyRule};
    use tunnet_common::{DnsConfig, PeerEntry};
    use tunnet_core::SelfIdentity;
    use tunnet_core::agent_config::DirectSshSection;
    use uuid::Uuid;

    use super::*;

    const HOME: Uuid = Uuid::from_u128(1);
    const OFFICE: Uuid = Uuid::from_u128(2);
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
    const OTHER_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 3);
    const OFFICE_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);

    fn new_id() -> String {
        iroh::SecretKey::generate().public().to_string()
    }

    fn entry(id: &str, ip: Ipv4Addr, tag: &str) -> PeerEntry {
        PeerEntry {
            ip,
            endpoint_id: id.into(),
            hostname: "peer".into(),
            tags: vec![tag.into()],
            ssh_host_key: None,
        }
    }

    fn only(user: &str) -> DirectSshSection {
        DirectSshSection {
            enabled: true,
            users: vec![user.into()],
        }
    }

    /// Accepts those with `tag`.
    fn policy(tag: &str) -> PolicyBundle {
        let rule = SshPolicyRule {
            src: Selector::Tag(tag.into()),
            dst: Selector::Any,
            action: SshAction::Accept,
            users: vec!["alice".into()],
            record: false,
            recorder: None,
            enforce_recorder: false,
            check_period_secs: None,
            priority: 1,
        };
        PolicyBundle {
            ssh_rules: vec![rule],
            ..Default::default()
        }
    }

    /// Asks for `alice` on the server of `home`, from [`ADDRESS`].
    struct Fixture {
        access: Access,
        settings: watch::Sender<DirectSshSection>,
        id: String,
    }

    impl Fixture {
        fn new(is_direct: bool, from: Ipv4Addr) -> Self {
            let routes = RoutingTable::new();
            let own = SelfIdentity {
                endpoint_hex: new_id(),
                ip: Ipv4Addr::new(10, 7, 0, 1),
                tags: vec![],
                network: "home".into(),
            };
            let settings = watch::Sender::new(only("alice"));
            let policy = if is_direct {
                BindingPolicy::Direct {
                    settings: settings.subscribe(),
                }
            } else {
                BindingPolicy::Managed
            };
            let access = Access {
                acl: AclEngine::new(own, routes.clone(), PolicyBundle::default()),
                routes,
                direct_auth: is_direct.then(AuthCache::new),
                binding: SshBinding {
                    address: "10.7.0.1:22".parse().unwrap(),
                    network_id: HOME,
                    network_name: "home".into(),
                    policy,
                },
                peer_addr: (from, 50_000).into(),
                login: Arc::new(watch::Sender::new(Login::NotYet)),
            };
            Self {
                access,
                settings,
                id: new_id(),
            }
        }

        fn direct() -> Self {
            Self::new(true, ADDRESS)
        }

        fn route(&self, network: Uuid, members: &[PeerEntry]) {
            let own_id = &self.access.acl.self_id.load().endpoint_hex;
            let (name, dns) = (network.to_string(), DnsConfig::default());
            self.access
                .routes
                .replace_network(network, members, &dns, &name, own_id, 1);
        }

        /// As a member with a record that has arrived.
        fn admit(&self, network: Uuid, address: Ipv4Addr) {
            let auth = self.access.direct_auth.as_ref().unwrap();
            auth.insert(self.id.clone(), network);
            self.route(network, &[entry(&self.id, address, "ops")]);
        }

        fn remove(&self, network: Uuid) {
            let auth = self.access.direct_auth.as_ref().unwrap();
            auth.remove_network(&self.id, network);
            self.route(network, &[]);
        }

        fn requested() -> RequestedAccount {
            RequestedAccount {
                name: "alice".into(),
                is_interactive: false,
            }
        }

        fn log_in(&self) -> MeshSource {
            let (source, _) = self.access.decide(&Self::requested(), None).unwrap();
            assert_eq!(source.endpoint, self.id);
            source
        }

        fn ask_again(&self, source: &MeshSource) -> Result<(), AuthzFailure> {
            let decision = self.access.decide(&Self::requested(), Some(source));
            decision.map(|_| ())
        }
    }

    #[test]
    fn a_login_needs_an_account_on_this_machine() {
        let missing = "missing-user-xyz";
        let expected = AuthzFailure::AccountMissing {
            requested: missing.into(),
        };

        let direct = Fixture::direct();
        direct.admit(HOME, ADDRESS);
        direct.settings.send_replace(only(missing));
        assert_eq!(direct.access.ask(missing).unwrap_err(), expected);

        let managed = Fixture::new(false, ADDRESS);
        managed.route(HOME, &[entry(&managed.id, ADDRESS, "ops")]);
        let mut rules = policy("ops");
        rules.ssh_rules[0].users = vec![missing.into()];
        managed.access.acl.replace_bundle(rules);
        assert_eq!(managed.access.ask(missing).unwrap_err(), expected);
    }

    #[test]
    fn a_member_whose_new_record_has_not_arrived_stays_logged_in() {
        let fixture = Fixture::direct();
        fixture.admit(HOME, ADDRESS);
        let source = fixture.log_in();

        fixture.route(HOME, &[]);

        assert_eq!(fixture.ask_again(&source), Ok(()));
        fixture.settings.send_replace(only("bob"));
        let refused = fixture.ask_again(&source).unwrap_err();
        assert!(matches!(refused, AuthzFailure::UserNotAllowed { .. }));
        fixture.settings.send_replace(only("alice"));
        fixture.remove(HOME);
        let removed = fixture.ask_again(&source);
        assert_eq!(removed, Err(AuthzFailure::NoLongerMember));
    }

    #[test]
    fn a_login_ends_when_the_member_loses_the_address() {
        let fixture = Fixture::direct();
        fixture.admit(HOME, ADDRESS);
        let source = fixture.log_in();
        let lost = Err(AuthzFailure::AddressLost);

        // Left out by a clash.
        fixture.route(HOME, &[entry(&new_id(), ADDRESS, "ops")]);
        assert_eq!(fixture.ask_again(&source), lost);

        fixture.admit(HOME, OTHER_ADDRESS);
        assert_eq!(fixture.ask_again(&source), lost);
    }

    #[test]
    fn only_the_network_of_the_server_counts() {
        let fixture = Fixture::direct();
        fixture.admit(HOME, ADDRESS);
        fixture.admit(OFFICE, OFFICE_ADDRESS);
        let source = fixture.log_in();

        fixture.remove(OFFICE);
        assert_eq!(fixture.ask_again(&source), Ok(()));

        fixture.admit(OFFICE, OFFICE_ADDRESS);
        fixture.remove(HOME);
        let removed = fixture.ask_again(&source);
        assert_eq!(removed, Err(AuthzFailure::NoLongerMember));
    }

    /// They came from an address of the one and are members of the other.
    #[test]
    fn a_missing_record_in_either_network_ends_nothing() {
        let fixture = Fixture::new(true, OFFICE_ADDRESS);
        fixture.admit(HOME, ADDRESS);
        fixture.admit(OFFICE, OFFICE_ADDRESS);
        let source = fixture.log_in();

        fixture.route(OFFICE, &[]);
        assert_eq!(fixture.ask_again(&source), Ok(()));

        fixture.admit(OFFICE, OFFICE_ADDRESS);
        fixture.route(HOME, &[]);
        assert_eq!(fixture.ask_again(&source), Ok(()));

        fixture.admit(HOME, ADDRESS);
        fixture.remove(OFFICE);
        let removed = fixture.ask_again(&source);
        assert_eq!(removed, Err(AuthzFailure::AddressLost));
    }

    /// It may have been put back by a change that began before the removal.
    #[test]
    fn a_route_alone_lets_nobody_in() {
        let fixture = Fixture::direct();
        fixture.admit(HOME, ADDRESS);
        let source = fixture.log_in();

        fixture.remove(HOME);
        fixture.route(HOME, &[entry(&fixture.id, ADDRESS, "ops")]);

        let again = fixture.ask_again(&source);
        assert_eq!(again, Err(AuthzFailure::NoLongerMember));
        let login = fixture.access.decide(&Fixture::requested(), None);
        assert_eq!(login.unwrap_err(), AuthzFailure::NotCurrentMember);
    }

    #[test]
    fn nobody_is_logged_out_while_the_control_plane_is_away() {
        let fixture = Fixture::new(false, ADDRESS);
        fixture.route(HOME, &[entry(&fixture.id, ADDRESS, "ops")]);
        fixture.access.acl.replace_bundle(policy("ops"));
        let source = fixture.log_in();

        fixture.access.acl.mark_stale();

        assert_eq!(fixture.ask_again(&source), Ok(()));
    }
}
