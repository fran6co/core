//! Joining a network again while the mesh is running on what it has.

use super::handle::{
    AgentError, AgentErrorKind, AgentHandle, AgentLifecycle, JoinOutcome, Phase, activate_locked,
};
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
            mesh.drain().await;
        }
        let failure = match self.start_on(joined, &mut phase).await {
            Ok(outcome) => return Ok(outcome),
            Err(error) => error,
        };
        self.fail_locked(&mut phase, failure.clone());
        Err(failure)
    }

    async fn start_on(
        &self,
        joined: JoinedAgain,
        phase: &mut Phase,
    ) -> Result<JoinOutcome, AgentError> {
        let replaced = joined.save().map_err(|error| join_failed(&error))?;
        activate_locked(self, phase).await?;
        let network = replaced.current();
        Ok(JoinOutcome {
            network_id: network.network_id.to_string(),
            network_name: network.network_name.clone(),
            ipv4: network.self_record.ipv4.to_string(),
            endpoint_id: network.self_record.endpoint_id.clone(),
        })
    }
}

fn join_failed(error: &anyhow::Error) -> AgentError {
    AgentError::new(AgentErrorKind::JoinFailed, format!("{error:#}"))
}

fn stopped() -> AgentError {
    AgentError::new(AgentErrorKind::Stopped, "runtime is stopped")
}
