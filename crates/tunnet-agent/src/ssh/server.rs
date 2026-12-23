//! russh Handler: mesh identity, authorization, then platform session execution.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::Mutex;
use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use tokio_util::sync::{CancellationToken, DropGuard};
use tunnet_common::ws::ClientMsg;
use tunnet_core::{AclEngine, ConnPool, RoutingTable, TaskGroup};
use uuid::Uuid;

use super::authorize::{
    AuthorizedSession, AuthzFailure, BindingPolicy, CheckState, identify_source,
};
use super::exec::{self, LaunchRequest};
use super::listener::SshBinding;
use super::tee::{
    RecorderTarget, RecordingTee, make_meta, recorder_unavailable, resolve_recorder_target,
};
use crate::actors::ssh_registry::{KillSession, RegisterSession, SessionEnded, SshRegistryActor};
use crate::recorder::RecordingStore;

type PtyInTx = std::sync::mpsc::Sender<Vec<u8>>;
type PtyResizeTx = std::sync::mpsc::Sender<(u16, u16)>;
type PtyInMap = HashMap<ChannelId, PtyInTx>;
type PtyResizeMap = HashMap<ChannelId, PtyResizeTx>;

#[derive(Clone)]
pub struct SshServeDeps {
    pub routes: RoutingTable,
    pub acl: AclEngine,
    pub sessions: kameo::actor::ActorRef<SshRegistryActor>,
    pub cp_tx: Option<tokio::sync::mpsc::Sender<ClientMsg>>,
    pub pool: ConnPool,
    pub store: Option<Arc<RecordingStore>>,
    pub signed: Option<crate::managed::ControlClient>,
    pub hostname: String,
    #[allow(dead_code)]
    pub network_name: String,
}

pub struct SshHandler {
    deps: SshServeDeps,
    binding: SshBinding,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    authorized: Option<AuthorizedSession>,
    pending_reauth_url: Option<String>,
    check_period_secs: u64,
    channels: HashMap<ChannelId, Channel<Msg>>,
    pty_in: Arc<Mutex<PtyInMap>>,
    pty_resize: Arc<Mutex<PtyResizeMap>>,
    term: String,
    width: u16,
    height: u16,
    env_vars: Vec<(String, String)>,
    tasks: TaskGroup,
    /// Cancelled as this handler is dropped, which is when its connection ends.
    ended: CancellationToken,
    _end: DropGuard,
}

impl SshHandler {
    pub fn new(
        deps: SshServeDeps,
        binding: SshBinding,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        tasks: TaskGroup,
    ) -> Self {
        let ended = CancellationToken::new();
        Self {
            deps,
            binding,
            peer_addr,
            local_addr,
            authorized: None,
            pending_reauth_url: None,
            check_period_secs: 3600,
            channels: HashMap::new(),
            pty_in: Arc::new(Mutex::new(HashMap::new())),
            pty_resize: Arc::new(Mutex::new(HashMap::new())),
            term: "xterm-256color".into(),
            width: 80,
            height: 24,
            env_vars: Vec::new(),
            tasks,
            _end: ended.clone().drop_guard(),
            ended,
        }
    }

    fn emit_cp(&self, msg: ClientMsg) {
        let Some(tx) = &self.deps.cp_tx else {
            return;
        };
        let _ = tx.try_send(msg);
    }

    fn authorize(&self, user: &str) -> Result<AuthorizedSession, AuthzFailure> {
        let source = identify_source(self.peer_addr, self.binding.network_id, &self.deps.routes)?;
        match &self.binding.policy {
            BindingPolicy::Direct { allowed_users } => super::authorize::authorize_direct(
                &source,
                self.binding.network_id,
                user,
                allowed_users,
            ),
            BindingPolicy::Managed => {
                let self_id = self.deps.acl.self_id.load();
                super::authorize::authorize_managed(
                    &source,
                    self.binding.network_id,
                    &self.binding.network_name,
                    &self_id.endpoint_hex,
                    &self_id.tags,
                    user,
                    &self.deps.acl.bundle.load().ssh_rules,
                )
            }
        }
    }

    fn reject_direct() -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::empty()),
            partial_success: false,
        }
    }

    async fn verify_check(&self, source: &str, period: u64) -> bool {
        let Some(client) = self.deps.signed.as_ref() else {
            return false;
        };
        match client.verify_ssh_auth(source, period, None).await {
            Ok(v) => v.get("status").and_then(|s| s.as_str()) == Some("ok"),
            Err(_) => false,
        }
    }

    async fn mint_reauth_url(&self, source: &str, period: u64) -> Option<String> {
        let client = self.deps.signed.as_ref()?;
        let eval = client.evaluate_ssh_auth(source, period).await.ok()?;
        if eval.get("status").and_then(|s| s.as_str()) == Some("ok") {
            return None;
        }
        eval.get("reauthUrl")
            .and_then(|u| u.as_str())
            .map(|s| s.to_string())
    }

    async fn start_shell(
        &mut self,
        channel: ChannelId,
        command: Option<String>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let Some(authorized) = self.authorized.clone() else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        if command.is_some() && !authorized.capabilities.exec {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        if command.is_none() && !authorized.capabilities.shell {
            let _ = session.channel_failure(channel);
            return Ok(());
        }

        let recorded = authorized.recording.record;
        let enforce_recorder = authorized.recording.enforce_recorder;
        let recorder_selector = authorized.recording.recorder.clone();
        let session_id = Uuid::new_v4();
        let mut tee: Option<RecordingTee> = None;
        if recorded {
            let target = resolve_recorder_target(
                &self.deps.routes,
                &self.deps.acl,
                recorder_selector.as_ref(),
            );
            match target {
                None => {
                    if recorder_unavailable(enforce_recorder) {
                        let _ = session.channel_failure(channel);
                        return Ok(());
                    }
                }
                Some(RecorderTarget::Local) => {
                    if let Some(store) = self.deps.store.as_ref() {
                        let meta = make_meta(
                            &session_id.to_string(),
                            &authorized.source_endpoint,
                            authorized.source_hostname.clone(),
                            &authorized.dest_user,
                            &self.deps.hostname,
                            &self.binding.network_name,
                            self.width,
                            self.height,
                            &self.term,
                        );
                        match RecordingTee::local(store, &meta) {
                            Ok(t) => tee = Some(t),
                            Err(e) => {
                                tracing::warn!(?e, "failed to open local recording");
                                if recorder_unavailable(enforce_recorder) {
                                    let _ = session.channel_failure(channel);
                                    return Ok(());
                                }
                            }
                        }
                    } else if recorder_unavailable(enforce_recorder) {
                        let _ = session.channel_failure(channel);
                        return Ok(());
                    }
                }
                Some(RecorderTarget::Remote(peer)) => {
                    let meta = make_meta(
                        &session_id.to_string(),
                        &authorized.source_endpoint,
                        authorized.source_hostname.clone(),
                        &authorized.dest_user,
                        &self.deps.hostname,
                        &self.binding.network_name,
                        self.width,
                        self.height,
                        &self.term,
                    );
                    match RecordingTee::remote(&self.deps.pool, peer, meta).await {
                        Ok(t) => tee = Some(t),
                        Err(e) => {
                            tracing::warn!(?e, "failed to dial recorder");
                            if recorder_unavailable(enforce_recorder) {
                                let _ = session.channel_failure(channel);
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        let launched = match exec::spawn_shell(&LaunchRequest {
            account: authorized.account.clone(),
            term: self.term.clone(),
            width: self.width,
            height: self.height,
            env_vars: self.env_vars.clone(),
            command,
        }) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    peer = %authorized.source_endpoint,
                    source_network = %authorized.source_network,
                    dest_network = %authorized.dest_network,
                    mode = ?authorized.mode,
                    error = %e,
                    "SSH session execution failed"
                );
                let _ = session.channel_failure(channel);
                return Ok(());
            }
        };

        let _ = session.channel_success(channel);
        self.emit_cp(ClientMsg::SshSessionStarted {
            session_id: session_id.to_string(),
            src_endpoint_id: authorized.source_endpoint.clone(),
            target_user: authorized.dest_user.clone(),
            src_hostname: authorized.source_hostname.clone(),
            recorded: tee.is_some(),
        });

        let _ = self
            .deps
            .sessions
            .tell(RegisterSession {
                id: session_id,
                peer_hex: authorized.source_endpoint.clone(),
                target_user: authorized.dest_user.clone(),
                killer: launched.killer,
            })
            .send()
            .await;

        let (pty_out_tx, mut pty_out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let (pty_in_tx, pty_in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        self.pty_in.lock().insert(channel, pty_in_tx);
        if let Some(resize) = launched.resize {
            self.pty_resize.lock().insert(channel, resize);
        }

        let mut reader = launched.reader;
        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if pty_out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut writer = launched.writer;
        std::thread::spawn(move || {
            while let Ok(chunk) = pty_in_rx.recv() {
                if writer.write_all(&chunk).is_err() {
                    break;
                }
                let _ = writer.flush();
            }
        });

        let handle = session.handle();
        let sessions = self.deps.sessions.clone();
        let cp_tx = self.deps.cp_tx.clone();
        let store = self.deps.store.clone();
        let signed = self.deps.signed.clone();
        let acl = self.deps.acl.clone();
        let peer_hex = authorized.source_endpoint.clone();
        let pty_in = self.pty_in.clone();
        let pty_resize = self.pty_resize.clone();
        let started = std::time::Instant::now();
        let ended = self.ended.clone();

        self.tasks.spawn_finishing(async move {
            let mut tee = tee;
            loop {
                let chunk = tokio::select! {
                    chunk = pty_out_rx.recv() => chunk,
                    () = ended.cancelled() => {
                        let session_id = session_id.to_string();
                        sessions.ask(KillSession { session_id }).await.ok();
                        None
                    }
                };
                let Some(chunk) = chunk else { break };
                if let Some(t) = tee.as_mut()
                    && let Err(e) = t.write_output(&chunk)
                {
                    tracing::warn!(?e, "recording write failed");
                    if enforce_recorder {
                        break;
                    }
                    tee = None;
                }
                if handle
                    .data(channel, bytes::Bytes::from(chunk))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
            pty_in.lock().remove(&channel);
            pty_resize.lock().remove(&channel);
            let killed = sessions
                .ask(SessionEnded { id: session_id })
                .await
                .unwrap_or(false);
            let duration_ms = started.elapsed().as_millis() as u64;
            if let Some(t) = tee {
                match t.finish(store.as_deref(), duration_ms) {
                    Ok(Some((meta, finalized))) => {
                        if let Some(tx) = &cp_tx {
                            let _ = tx.try_send(ClientMsg::SshRecordingSaved {
                                session_id: meta.session_id.clone(),
                                recorder_endpoint_id: acl.self_id.load().endpoint_hex.clone(),
                                duration_ms: Some(duration_ms),
                                byte_size: finalized.byte_size,
                                content_sha256: finalized.sha256_hex.clone(),
                            });
                        }
                        if let Some(client) = &signed
                            && let Ok(cast_text) = std::fs::read_to_string(&finalized.path)
                        {
                            let _ = client
                                .upload_ssh_recording(
                                    &meta.session_id,
                                    &cast_text,
                                    &finalized.sha256_hex,
                                )
                                .await;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!(?e, "failed to finalize recording"),
                }
            }
            if let Some(tx) = &cp_tx {
                let _ = tx.try_send(ClientMsg::SshSessionEnded {
                    session_id: session_id.to_string(),
                    status: if killed {
                        "killed".into()
                    } else {
                        "ended".into()
                    },
                    duration_ms: Some(duration_ms),
                });
            }
            tracing::debug!(%peer_hex, %session_id, "ssh session finished");
        });
        Ok(())
    }
}

const FORWARDED_ENV: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
];

const MAX_FORWARDED_ENV_VALUE: usize = 256;

/// Stores an allowlisted client variable, replacing any earlier value, so the
/// list never exceeds `FORWARDED_ENV.len()` entries of bounded size.
fn record_forwarded_env(vars: &mut Vec<(String, String)>, name: &str, value: &str) -> bool {
    if !FORWARDED_ENV.contains(&name) || value.len() > MAX_FORWARDED_ENV_VALUE {
        return false;
    }
    match vars.iter_mut().find(|(k, _)| k == name) {
        Some((_, v)) => *v = value.to_string(),
        None => vars.push((name.to_string(), value.to_string())),
    }
    true
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        match self.authorize(user) {
            Err(failure) => {
                tracing::info!(
                    addr = %self.peer_addr,
                    local = %self.local_addr,
                    network = %self.binding.network_id,
                    user,
                    reason = %failure.log_message(),
                    "SSH authorization failed"
                );
                Ok(Self::reject_direct())
            }
            Ok(session) => match session.check {
                CheckState::None => {
                    self.authorized = Some(session);
                    Ok(Auth::Accept)
                }
                CheckState::Required { period_secs } => {
                    self.check_period_secs = period_secs;
                    if self
                        .verify_check(&session.source_endpoint, period_secs)
                        .await
                    {
                        self.authorized = Some(session);
                        return Ok(Auth::Accept);
                    }
                    if let Some(url) = self
                        .mint_reauth_url(&session.source_endpoint, period_secs)
                        .await
                    {
                        self.pending_reauth_url = Some(url);
                        self.authorized = Some(session);
                        let mut methods = MethodSet::empty();
                        methods.push(MethodKind::KeyboardInteractive);
                        Ok(Auth::Reject {
                            proceed_with_methods: Some(methods),
                            partial_success: false,
                        })
                    } else {
                        Ok(Auth::reject())
                    }
                }
            },
        }
    }

    async fn auth_keyboard_interactive(
        &mut self,
        _user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'_>>,
    ) -> Result<Auth, Self::Error> {
        if !matches!(self.binding.policy, BindingPolicy::Managed) {
            return Ok(Self::reject_direct());
        }
        let Some(url) = self.pending_reauth_url.clone() else {
            return Ok(Auth::reject());
        };
        let Some(session) = self.authorized.as_ref() else {
            return Ok(Auth::reject());
        };
        if response.is_none() {
            return Ok(Auth::Partial {
                name: Cow::Borrowed("Tunnet"),
                instructions: Cow::Owned(format!(
                    "Re-authentication required.\nOpen: {url}\nThen press Enter."
                )),
                prompts: Cow::Borrowed(&[(Cow::Borrowed("Press Enter when done: "), true)]),
            });
        }
        if self
            .verify_check(&session.source_endpoint, self.check_period_secs)
            .await
        {
            self.pending_reauth_url = None;
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Partial {
                name: Cow::Borrowed("Tunnet"),
                instructions: Cow::Owned(format!(
                    "Still waiting for authentication.\nOpen: {url}\nThen press Enter."
                )),
                prompts: Cow::Borrowed(&[(Cow::Borrowed("Press Enter when done: "), true)]),
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.term = term.to_string();
        self.width = col_width.max(1) as u16;
        self.height = row_height.max(1) as u16;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self
            .authorized
            .as_ref()
            .is_some_and(|s| s.capabilities.env_forward)
        {
            session.channel_success(channel)?;
            return Ok(());
        }
        record_forwarded_env(&mut self.env_vars, variable_name, variable_value);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(authorized) = self.authorized.as_ref() else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        if name != "sftp" || !authorized.capabilities.sftp {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        let Some(ch) = self.channels.remove(&channel) else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        match exec::spawn_sftp(&authorized.account) {
            Ok(mut child) => {
                let _ = session.channel_success(channel);
                let stream = ch.into_stream();
                let ended = self.ended.clone();
                self.tasks.spawn_finishing(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut stdin = match child.stdin.take() {
                        Some(s) => s,
                        None => return,
                    };
                    let mut stdout = match child.stdout.take() {
                        Some(s) => s,
                        None => return,
                    };
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let upload = async {
                        let mut buf = [0u8; 8192];
                        loop {
                            let n = reader.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            stdin.write_all(&buf[..n]).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    };
                    let download = async {
                        let mut buf = [0u8; 8192];
                        loop {
                            let n = stdout.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            writer.write_all(&buf[..n]).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    };
                    let transfer = async { tokio::try_join!(upload, download) };
                    ended.run_until_cancelled(transfer).await;
                    let _ = child.kill().await;
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "SFTP spawn failed");
                let _ = session.channel_failure(channel);
            }
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.start_shell(channel, None, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.start_shell(channel, Some(command), session).await
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.width = col_width.max(1) as u16;
        self.height = row_height.max(1) as u16;
        if let Some(tx) = self.pty_resize.lock().get(&channel) {
            let _ = tx.send((self.width, self.height));
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(tx) = self.pty_in.lock().get(&channel) {
            let _ = tx.send(data.to_vec());
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_in.lock().remove(&channel);
        self.pty_resize.lock().remove(&channel);
        session.close(channel)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{FORWARDED_ENV, MAX_FORWARDED_ENV_VALUE, record_forwarded_env};

    #[test]
    fn forwarded_env_rejects_non_allowlisted_names() {
        let mut vars = Vec::new();
        for name in ["PATH", "LD_PRELOAD", "TUNNET_SSH_UID", "HOME", "lang"] {
            assert!(!record_forwarded_env(&mut vars, name, "x"));
        }
        assert!(vars.is_empty());
    }

    #[test]
    fn forwarded_env_replaces_repeated_keys() {
        let mut vars = Vec::new();
        for i in 0..10_000 {
            assert!(record_forwarded_env(&mut vars, "LANG", &format!("v{i}")));
        }
        assert_eq!(vars, vec![("LANG".to_string(), "v9999".to_string())]);
    }

    #[test]
    fn forwarded_env_is_bounded_by_allowlist() {
        let mut vars = Vec::new();
        for _ in 0..3 {
            for name in FORWARDED_ENV {
                record_forwarded_env(&mut vars, name, "x");
            }
        }
        assert_eq!(vars.len(), FORWARDED_ENV.len());
    }

    #[test]
    fn forwarded_env_rejects_oversized_values() {
        let mut vars = Vec::new();
        let max = "a".repeat(MAX_FORWARDED_ENV_VALUE);
        assert!(record_forwarded_env(&mut vars, "LANG", &max));
        let over = "a".repeat(MAX_FORWARDED_ENV_VALUE + 1);
        assert!(!record_forwarded_env(&mut vars, "LANG", &over));
        assert_eq!(vars, vec![("LANG".to_string(), max)]);
    }
}
