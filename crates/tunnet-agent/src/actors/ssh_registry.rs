//! `SshRegistryActor`: owns active SSH session lifecycle.
//!
//! Byte I/O (russh handlers, PTY pumps, SFTP, recording) and the shells
//! themselves stay with a task for each session. This actor owns low-volume
//! registry state: session IDs, metadata, and control-plane kill commands. It
//! waits for no session.

use std::collections::HashMap;

use kameo::actor::{Actor, ActorRef};
use kameo::error::Infallible;
use kameo::message::{Context, Message};
use tokio_util::sync::DropGuard;
use uuid::Uuid;

#[derive(Debug, Clone, kameo::Reply)]
#[allow(dead_code)]
pub struct SessionMeta {
    pub id: Uuid,
    pub peer_hex: String,
    pub target_user: String,
}

struct Session {
    meta: SessionMeta,
    /// Ends the session when dropped, and so at the latest with this actor.
    _kill: DropGuard,
}

#[derive(Default)]
pub struct SshRegistryActor {
    sessions: HashMap<Uuid, Session>,
}

impl Actor for SshRegistryActor {
    type Args = ();
    type Error = Infallible;

    async fn on_start(_args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self::default())
    }
}

pub struct RegisterSession {
    pub meta: SessionMeta,
    pub kill: DropGuard,
}

pub struct KillSession {
    pub session_id: String,
}

pub struct ListSessions;
pub struct ShutdownSshRegistry;

/// Forgets a session that has ended.
pub struct SessionEnded {
    pub id: Uuid,
}

impl Message<RegisterSession> for SshRegistryActor {
    type Reply = ();
    async fn handle(&mut self, msg: RegisterSession, _ctx: &mut Context<Self, Self::Reply>) {
        let session = Session {
            meta: msg.meta,
            _kill: msg.kill,
        };
        self.sessions.insert(session.meta.id, session);
    }
}

impl Message<KillSession> for SshRegistryActor {
    type Reply = bool;
    async fn handle(
        &mut self,
        msg: KillSession,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Ok(id) = Uuid::parse_str(&msg.session_id) else {
            tracing::warn!(session_id = %msg.session_id, "KillSshSession: invalid session id");
            return false;
        };
        if self.sessions.remove(&id).is_some() {
            tracing::info!(%id, "killed SSH session");
            true
        } else {
            tracing::debug!(%id, "KillSshSession: session not found locally");
            false
        }
    }
}

impl Message<ListSessions> for SshRegistryActor {
    type Reply = Vec<SessionMeta>;
    async fn handle(
        &mut self,
        _msg: ListSessions,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.sessions.values().map(|s| s.meta.clone()).collect()
    }
}

impl Message<SessionEnded> for SshRegistryActor {
    type Reply = ();
    async fn handle(&mut self, msg: SessionEnded, _ctx: &mut Context<Self, Self::Reply>) {
        self.sessions.remove(&msg.id);
    }
}

impl Message<ShutdownSshRegistry> for SshRegistryActor {
    type Reply = ();
    async fn handle(&mut self, _msg: ShutdownSshRegistry, ctx: &mut Context<Self, Self::Reply>) {
        ctx.stop();
    }
}
