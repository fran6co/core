//! Whether whoever is at the other end of a connection may be logged in: asked
//! when they log in, before they start something, and again whenever the answer
//! can have changed.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::watch;
use tunnet_core::agent_config::DirectSshSection;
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

    /// Who is logged in, if they still may be.
    pub fn current(&self) -> Option<Arc<AuthorizedSession>> {
        let session = match &*self.login.borrow() {
            Login::In(session) => session.clone(),
            Login::NotYet | Login::Withdrawn(_) => return None,
        };
        self.still_allows(&session).is_ok().then_some(session)
    }

    /// Returns once a login may not go on, and has ended it.
    pub async fn enforce(&self) {
        // From before the login, so that no change is missed.
        let mut routes = self.routes.subscribe_changes();
        let mut settings = match &self.binding.policy {
            BindingPolicy::Direct { settings } => Some(settings.clone()),
            BindingPolicy::Managed => None,
        };
        let mut login = self.login.subscribe();
        let session = loop {
            if let Login::In(session) = &*login.borrow_and_update() {
                break session.clone();
            }
            // Never fails, because `self` can still change it.
            let _ = login.changed().await;
        };
        loop {
            if let Err(reason) = self.still_allows(&session) {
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
                () = next_change(settings.as_mut()) => {}
            }
        }
    }

    /// Returns why once [`Self::enforce`] has ended the login.
    pub async fn withdrawn(&self) -> AuthzFailure {
        let mut login = self.login.subscribe();
        loop {
            if let Login::Withdrawn(reason) = &*login.borrow_and_update() {
                return reason.clone();
            }
            // Never fails, because `self` can still change it.
            let _ = login.changed().await;
        }
    }

    fn still_allows(&self, session: &AuthorizedSession) -> Result<(), AuthzFailure> {
        let (_, now) = self.decide(&session.requested, Some(&session.source))?;
        let was_checked = !matches!(session.permission.check, CheckState::None);
        if !was_checked && matches!(now.check, CheckState::Required { .. }) {
            return Err(AuthzFailure::CheckRequired);
        }
        Ok(())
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
        let found = identify_source(self.peer_addr, network, &self.routes);
        let Some(known) = known else {
            return found;
        };
        if let Ok(source) = found
            && source.endpoint == known.endpoint
        {
            return Ok(source);
        }
        let is_member = match &self.direct_auth {
            Some(auth) => auth.contains_network(&known.endpoint, network),
            None => self
                .routes
                .lookup_endpoint_in(network, &known.endpoint)
                .is_some(),
        };
        if !is_member {
            Err(AuthzFailure::NoLongerMember)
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

/// Never returns if there is nothing that could change them.
async fn next_change(settings: Option<&mut watch::Receiver<DirectSshSection>>) {
    if let Some(settings) = settings
        && settings.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}
