//! Joining a network again while the mesh is running on what it has.

use tunnet_core::rejoin::RestoreError;
use uuid::Uuid;

use super::handle::{
    AgentError, AgentErrorKind, AgentHandle, AgentLifecycle, JoinOutcome, Phase, activate_locked,
    install_mesh, start_on_saved_state,
};
use super::mesh::MeshSession;
use crate::cmds_direct::{AnotherNetwork, JoinArgs, JoinedAgain, RunningEndpoint};

impl AgentHandle {
    /// The mesh runs on while the coordinator, and perhaps a person, decides.
    /// It is switched to the new state only once this node is let in.
    ///
    /// Dropping this before then gives up on the join.
    pub(super) async fn join_again(
        &self,
        args: JoinArgs,
        running: RunningEndpoint,
    ) -> Result<JoinOutcome, AgentError> {
        let Ok(joining) = self.inner.joining_again.clone().try_lock_owned() else {
            return Err(AgentError::new(
                AgentErrorKind::Busy,
                "another join is still waiting for an answer",
            ));
        };
        let joined = crate::cmds_direct::join_again(args, self.inner.paths.clone(), running)
            .await
            .map_err(|error| {
                if self.inner.shutdown.is_cancelled() {
                    stopped()
                } else if error.is::<AnotherNetwork>() {
                    AgentError::new(AgentErrorKind::AlreadyJoined, error.to_string())
                } else {
                    join_failed(&error)
                }
            })?;
        // A task of its own, so that whoever asked can go away without leaving
        // the node between two states.
        let handle = self.clone();
        let switched = tokio::spawn(async move {
            let _joining = joining;
            handle.switch_to(joined).await
        });
        switched
            .await
            .map_err(|error| AgentError::new(AgentErrorKind::Internal, error.to_string()))?
    }

    /// Restarts the mesh on what is saved now, with this one network replaced.
    /// If that fails, on what is saved without the change.
    async fn switch_to(&self, joined: JoinedAgain) -> Result<JoinOutcome, AgentError> {
        let mut phase = self.inner.phase.write().await;
        match &*phase {
            _ if self.inner.shutdown.is_cancelled() => return Err(stopped()),
            Phase::Mesh(_) => {}
            _ => {
                return Err(AgentError::new(
                    AgentErrorKind::JoinFailed,
                    "the mesh stopped while the join was waiting",
                ));
            }
        }
        // Before anything stops.
        joined.check().map_err(|error| join_failed(&error))?;

        self.publish(self.transition_snapshot(AgentLifecycle::Activating));
        #[cfg(feature = "local-api")]
        self.inner.api_watch.send_replace(None);
        if let Phase::Mesh(mesh) = std::mem::replace(&mut *phase, Phase::Activating) {
            let send = mesh.node.send.clone();
            mesh.drain().await;
            *self.inner.send.lock() = send.config();
        }
        let NotSwitched {
            network_id,
            error,
            not_restored,
        } = match self.start_on(joined).await {
            Ok((mesh, outcome)) => {
                install_mesh(self, &mut phase, mesh);
                return Ok(outcome);
            }
            Err(not_switched) => not_switched,
        };
        tracing::error!(%error, "joined a network again, but cannot run on it");
        let (on_disk, these) = match not_restored {
            None => (String::new(), "what it had before"),
            Some(not_restored) => (format!("; {not_restored}"), "these"),
        };
        if let Err(cause) = activate_locked(self, &mut phase).await {
            let error = AgentError::new(
                AgentErrorKind::ActivateFailed,
                format!("{error}{on_disk}; the mesh does not start on {these} either: {cause}"),
            );
            self.fail_locked(&mut phase, error.clone());
            return Err(error);
        }
        let runs_on_it = match &*phase {
            Phase::Mesh(mesh) => mesh.node.direct.contains_key(&network_id),
            _ => false,
        };
        let without = if runs_on_it {
            ""
        } else {
            ", but without this network, which does not start"
        };
        Err(AgentError::new(
            AgentErrorKind::JoinFailed,
            format!("{error}{on_disk}; the mesh is running on {these}{without}"),
        ))
    }

    async fn start_on(
        &self,
        joined: JoinedAgain,
    ) -> Result<(MeshSession, JoinOutcome), NotSwitched> {
        let network_id = joined.network_id();
        let replaced = joined.save().map_err(|error| NotSwitched {
            network_id,
            error: join_failed(&error.error),
            not_restored: error.not_restored,
        })?;
        let network = replaced.current();
        let error = match start_on_saved_state(self).await {
            // A mesh with other networks starts without one that fails.
            Ok(mesh) if !mesh.node.direct.contains_key(&network_id) => {
                mesh.drain().await;
                AgentError::new(
                    AgentErrorKind::ActivateFailed,
                    format!("'{}' does not start", network.network_name),
                )
            }
            Ok(mesh) => {
                let outcome = JoinOutcome {
                    network_id: network_id.to_string(),
                    network_name: network.network_name.clone(),
                    ipv4: network.self_record.ipv4.to_string(),
                    endpoint_id: network.self_record.endpoint_id.clone(),
                };
                return Ok((mesh, outcome));
            }
            Err(error) => error,
        };
        Err(NotSwitched {
            network_id,
            error,
            not_restored: replaced.restore().err(),
        })
    }
}

/// The mesh is down, and what was saved before is on disk unless
/// `not_restored` says otherwise.
struct NotSwitched {
    network_id: Uuid,
    error: AgentError,
    not_restored: Option<RestoreError>,
}

fn join_failed(error: &anyhow::Error) -> AgentError {
    AgentError::new(AgentErrorKind::JoinFailed, format!("{error:#}"))
}

fn stopped() -> AgentError {
    AgentError::new(AgentErrorKind::Stopped, "runtime is stopped")
}
