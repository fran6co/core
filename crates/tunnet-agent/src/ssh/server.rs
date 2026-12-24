//! russh Handler: mesh identity, authorization, then platform session execution.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::{CancellationToken, DropGuard};
use tunnet_common::ws::ClientMsg;
use tunnet_core::direct::AuthCache;
use tunnet_core::{AclEngine, ConnPool, RoutingTable, TaskGroup};
use uuid::Uuid;

use super::access::Access;
use super::authorize::{AuthorizedSession, BindingPolicy, CheckState};
use super::exec::{self, LaunchRequest, SessionProcess};
use super::listener::SshBinding;
use super::tee::{
    RecorderTarget, RecordingTee, make_meta, recorder_unavailable, resolve_recorder_target,
};
use crate::actors::ssh_registry::{RegisterSession, SessionEnded, SessionMeta, SshRegistryActor};
use crate::recorder::RecordingStore;

/// What a client does to the terminal of its shell.
enum TerminalInput {
    Data(Vec<u8>),
    Size { cols: u16, rows: u16 },
    End,
}

/// How many bytes may wait for one shell. Far more than a paste, or a file that
/// someone pipes into a command, which can arrive faster than a terminal takes
/// it. russh has no way to make the client of a single channel wait.
const WAITING_INPUT: usize = 16 << 20;
/// What a message counts for beside its data.
const COST_OF_INPUT: usize = 128;

struct OpenShell {
    /// Each message holds its share of `room` until the terminal has taken it.
    input: mpsc::UnboundedSender<(TerminalInput, OwnedSemaphorePermit)>,
    room: Arc<Semaphore>,
    /// Ends the session when dropped.
    _end: DropGuard,
}

#[derive(Clone)]
pub struct SshServeDeps {
    pub routes: RoutingTable,
    pub acl: AclEngine,
    /// Who is authenticated, in Direct mode.
    pub direct_auth: Option<AuthCache>,
    pub sessions: kameo::actor::ActorRef<SshRegistryActor>,
    pub cp_tx: Option<mpsc::Sender<ClientMsg>>,
    pub pool: ConnPool,
    pub store: Option<Arc<RecordingStore>>,
    pub signed: Option<crate::managed::ControlClient>,
    pub hostname: String,
    /// How long a client may do nothing before its connection ends.
    pub idle_limit: Duration,
    #[allow(dead_code)]
    pub network_name: String,
}

/// Someone who may log in once the control plane has checked them.
struct PendingReauth {
    session: AuthorizedSession,
    period_secs: u64,
    url: String,
}

pub struct SshHandler {
    deps: SshServeDeps,
    binding: SshBinding,
    access: Access,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    pending_reauth: Option<PendingReauth>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// They end with this handler, which is dropped when its connection ends.
    shells: HashMap<ChannelId, OpenShell>,
    /// The same for the SFTP sessions.
    transfers: HashMap<ChannelId, DropGuard>,
    term: String,
    width: u16,
    height: u16,
    env_vars: Vec<(String, String)>,
    tasks: TaskGroup,
}

impl SshHandler {
    pub fn new(
        deps: SshServeDeps,
        binding: SshBinding,
        access: Access,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        tasks: TaskGroup,
    ) -> Self {
        Self {
            deps,
            binding,
            access,
            peer_addr,
            local_addr,
            pending_reauth: None,
            channels: HashMap::new(),
            shells: HashMap::new(),
            transfers: HashMap::new(),
            term: "xterm-256color".into(),
            width: 80,
            height: 24,
            env_vars: Vec::new(),
            tasks,
        }
    }

    fn emit_cp(&self, msg: ClientMsg) {
        let Some(tx) = &self.deps.cp_tx else {
            return;
        };
        let _ = tx.try_send(msg);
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

    /// Never waits, because russh would then notice nothing else of the
    /// connection. Ends the session once too much is waiting for its shell.
    fn type_in(
        &mut self,
        channel: ChannelId,
        input: TerminalInput,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let Some(shell) = self.shells.get(&channel) else {
            return Ok(());
        };
        let data = match &input {
            TerminalInput::Data(data) => data.len(),
            TerminalInput::Size { .. } | TerminalInput::End => 0,
        };
        let cost = u32::try_from(data + COST_OF_INPUT).unwrap_or(u32::MAX);
        if let Ok(room) = shell.room.clone().try_acquire_many_owned(cost) {
            // Fails if the session has just ended.
            let _ = shell.input.send((input, room));
            return Ok(());
        }
        self.shells.remove(&channel);
        tracing::warn!(peer = %self.peer_addr, "ended an SSH session that takes no input");
        let limit = WAITING_INPUT >> 20;
        let reason = format!(
            "tunnet: session ended: the command does not take its input, and over {limit} MiB \
             are waiting\r\n"
        );
        const STDERR: u32 = 1;
        session.extended_data(channel, STDERR, reason.into_bytes())
    }

    async fn start_shell(
        &mut self,
        channel: ChannelId,
        command: Option<String>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let Some((authorized, permission)) = self.access.current() else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        // A channel is taken out once it has a session.
        if !self.channels.contains_key(&channel) {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        if command.is_some() && !permission.capabilities.exec {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        if command.is_none() && !permission.capabilities.shell {
            let _ = session.channel_failure(channel);
            return Ok(());
        }

        let recorded = permission.recording.record;
        let enforce_recorder = permission.recording.enforce_recorder;
        let recorder_selector = permission.recording.recorder.clone();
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
                            &authorized.source.endpoint,
                            authorized.source.hostname.clone(),
                            &authorized.account.username,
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
                        &authorized.source.endpoint,
                        authorized.source.hostname.clone(),
                        &authorized.account.username,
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

        // The recorder may have kept them waiting.
        if self.access.current().is_none() {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        let process = match exec::spawn_shell(&LaunchRequest {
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
                    peer = %authorized.source.endpoint,
                    network = %self.binding.network_id,
                    mode = ?permission.mode,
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
            src_endpoint_id: authorized.source.endpoint.clone(),
            target_user: authorized.account.username.clone(),
            src_hostname: authorized.source.hostname.clone(),
            recorded: tee.is_some(),
        });

        let killed = CancellationToken::new();
        let meta = SessionMeta {
            id: session_id,
            peer_hex: authorized.source.endpoint.clone(),
            target_user: authorized.account.username.clone(),
        };
        let kill = killed.clone().drop_guard();
        let _ = self
            .deps
            .sessions
            .tell(RegisterSession { meta, kill })
            .send()
            .await;

        // Nobody reads it, and russh waits for that.
        self.channels.remove(&channel);
        let closed = CancellationToken::new();
        let (input, mut inputs) = mpsc::unbounded_channel();
        let open = OpenShell {
            input,
            room: Arc::new(Semaphore::new(WAITING_INPUT)),
            _end: closed.clone().drop_guard(),
        };
        self.shells.insert(channel, open);

        let handle = session.handle();
        let sessions = self.deps.sessions.clone();
        let cp_tx = self.deps.cp_tx.clone();
        let store = self.deps.store.clone();
        let signed = self.deps.signed.clone();
        let acl = self.deps.acl.clone();
        let access = self.access.clone();
        let peer_hex = authorized.source.endpoint.clone();
        let started = std::time::Instant::now();

        self.tasks.spawn_finishing(async move {
            let mut tee = tee;
            let SessionProcess { terminal, .. } = &process;
            let print = async {
                while let Some(chunk) = terminal.read().await {
                    if let Some(t) = tee.as_mut()
                        && let Err(e) = t.write_output(&chunk)
                    {
                        tracing::warn!(?e, "recording write failed");
                        if enforce_recorder {
                            break;
                        }
                        tee = None;
                    }
                    let chunk = bytes::Bytes::from(chunk);
                    if handle.data(channel, chunk).await.is_err() {
                        break;
                    }
                }
            };
            let take_input = async {
                while let Some((input, _room)) = inputs.recv().await {
                    match input {
                        TerminalInput::Data(data) => terminal.write(data).await,
                        TerminalInput::Size { cols, rows } => terminal.resize(cols, rows),
                        TerminalInput::End => terminal.write(exec::END_OF_INPUT.into()).await,
                    }
                }
                std::future::pending().await
            };
            let mut was_killed = false;
            tokio::select! {
                () = access.withdrawn() => {}
                () = killed.cancelled() => was_killed = true,
                () = closed.cancelled() => {}
                () = print => {}
                () = take_input => {}
            }
            // First, because a client that reads nothing holds up the rest.
            drop((process, inputs));
            // The other ends can follow from it.
            let withdrawn = access.withdrawal().map(|reason| reason.log_message());
            let _ = sessions.tell(SessionEnded { id: session_id }).send().await;
            // Otherwise the whole connection is closed.
            if withdrawn.is_none() {
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            }
            let duration_ms = started.elapsed().as_millis() as u64;
            if let (Some(t), Some(reason)) = (tee.as_mut(), &withdrawn)
                && let Err(e) = t.write_marker(&format!("session ended: {reason}"))
            {
                tracing::warn!(?e, "recording write failed");
            }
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
                    status: if was_killed {
                        "killed".into()
                    } else {
                        "ended".into()
                    },
                    duration_ms: Some(duration_ms),
                    reason: withdrawn,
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
        match self.access.ask(user) {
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
            Ok(session) => match session.permission.check {
                CheckState::None => {
                    self.access.log_in(session);
                    Ok(Auth::Accept)
                }
                CheckState::Required { period_secs } => {
                    if self
                        .verify_check(&session.source.endpoint, period_secs)
                        .await
                    {
                        self.access.log_in(session);
                        return Ok(Auth::Accept);
                    }
                    if let Some(url) = self
                        .mint_reauth_url(&session.source.endpoint, period_secs)
                        .await
                    {
                        self.pending_reauth = Some(PendingReauth {
                            session,
                            period_secs,
                            url,
                        });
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
        let Some(pending) = self.pending_reauth.as_ref() else {
            return Ok(Auth::reject());
        };
        let url = &pending.url;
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
            .verify_check(&pending.session.source.endpoint, pending.period_secs)
            .await
        {
            self.access.log_in(pending.session.clone());
            self.pending_reauth = None;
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
        self.shells.retain(|_, shell| !shell.input.is_closed());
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
            .access
            .current()
            .is_some_and(|(_, permission)| permission.capabilities.env_forward)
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
        let Some((authorized, permission)) = self.access.current() else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        if name != "sftp" || !permission.capabilities.sftp {
            let _ = session.channel_failure(channel);
            return Ok(());
        }
        let Some(ch) = self.channels.remove(&channel) else {
            let _ = session.channel_failure(channel);
            return Ok(());
        };
        match exec::spawn_sftp(&authorized.account) {
            Ok(child) => {
                let closed = CancellationToken::new();
                self.transfers.insert(channel, closed.clone().drop_guard());
                let _ = session.channel_success(channel);
                let stream = ch.into_stream();
                let access = self.access.clone();
                let idle_limit = self.deps.idle_limit;
                self.tasks.spawn_finishing(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    // All of it, not only its pipes: whoever drops it kills it.
                    let mut child = child;
                    let mut stdin = match child.stdin.take() {
                        Some(s) => s,
                        None => return,
                    };
                    let mut stdout = match child.stdout.take() {
                        Some(s) => s,
                        None => return,
                    };
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    // Its input ends with that of the client, and it then ends
                    // by itself.
                    let upload = async move {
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
                    // While a client takes no answers, the library may notice
                    // nothing else, such as that the client has left.
                    let download = async {
                        let mut buf = [0u8; 8192];
                        loop {
                            let n = stdout.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            let answer = writer.write_all(&buf[..n]);
                            tokio::time::timeout(idle_limit, answer).await??;
                        }
                        Ok::<_, std::io::Error>(())
                    };
                    let upload = async {
                        let _ = upload.await;
                        std::future::pending().await
                    };
                    tokio::select! {
                        () = access.withdrawn() => {}
                        () = closed.cancelled() => {}
                        _ = download => {}
                        () = upload => {}
                    }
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
        let size = TerminalInput::Size {
            cols: self.width,
            rows: self.height,
        };
        self.type_in(channel, size, session)?;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // SFTP gets its data elsewhere.
        if !self.shells.contains_key(&channel) {
            return Ok(());
        }
        self.type_in(channel, TerminalInput::Data(data.to_vec()), session)
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // A shell or an SFTP process may still have something to do, and ends
        // the session itself.
        if self.shells.contains_key(&channel) {
            self.type_in(channel, TerminalInput::End, session)
        } else if self.transfers.contains_key(&channel) {
            Ok(())
        } else {
            session.close(channel)
        }
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        self.shells.remove(&channel);
        self.transfers.remove(&channel);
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
