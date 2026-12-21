//! C ABI surface for the iOS `NEPacketTunnelProvider` host (`TunnetKit`).
//!
//! Mirrors `jni_bridge.rs`: commands return protobuf `NativeResult` bytes,
//! snapshots are pushed as protobuf `Snapshot` bytes through a dedicated
//! delivery thread, and TUN establishment + Keychain sealing call back into
//! Swift.
//!
//! Command calls block. Swift must invoke them off the main thread.

use std::ffi::{CStr, CString, c_char, c_void};
use std::mem::ManuallyDrop;
use std::os::fd::{FromRawFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::JoinHandle;

use anyhow::{Context, Result, bail};
use tunnet_agent::host_tun::{self, TunProvider, TunRequest};
use tunnet_agent::{
    AgentError, AgentErrorKind, DataPlaneMode, JoinRequest, LatestSlot, PeerPath, PlatformSealer,
    SealError, SealErrorKind, WireNativeResult, clear_platform_sealer, sanitize_hostname,
    set_platform_sealer,
};

use crate::session::{AgentSession, CommandExecutor};

/// Heap-allocated byte buffer passed across the C ABI.
///
/// Buffers returned by Rust must be released with [`tunnet_mobile_free_buffer`].
/// Swift callbacks returning bytes to Rust allocate them with
/// [`tunnet_mobile_alloc_copy`], transferring ownership back to Rust.
#[repr(C)]
pub struct TunnetByteBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl TunnetByteBuffer {
    fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(v: Vec<u8>) -> Self {
        if v.is_empty() && v.capacity() == 0 {
            return Self::empty();
        }
        let mut md = ManuallyDrop::new(v);
        Self {
            ptr: md.as_mut_ptr(),
            len: md.len(),
            cap: md.capacity(),
        }
    }

    /// Reclaim ownership of a buffer originally allocated by Rust.
    ///
    /// # Safety
    /// `self` must have been produced by [`TunnetByteBuffer::from_vec`] or
    /// [`TunnetByteBuffer::empty`] and not already freed.
    unsafe fn into_vec(self) -> Vec<u8> {
        if self.ptr.is_null() || self.cap == 0 {
            return Vec::new();
        }
        // SAFETY: caller guarantees `self` came from `from_vec` and is unfreed.
        unsafe { Vec::from_raw_parts(self.ptr, self.len, self.cap) }
    }
}

/// TUN parameters passed from the agent to the iOS host.
#[repr(C)]
pub struct TunnetTunConfig {
    pub addrs: *const *const c_char,
    pub addrs_len: usize,
    pub routes: *const *const c_char,
    pub routes_len: usize,
    pub dns: *const *const c_char,
    pub dns_len: usize,
    pub mtu: u16,
    pub allow_ipv6_passthrough: bool,
    pub inherit_underlying_metered: bool,
}

/// Outcome of a Keychain wrap or unwrap callback.
///
/// `kind` matches `TunnetKeystore` / `TunnetKeychain` codes:
/// 0 = OK, 1 = KeyUnavailable, 2 = KeyInvalidated, 3 = CiphertextInvalid,
/// 4 = DecryptFailed, 5 = OperationFailed, 6 = Unsupported.
#[repr(C)]
pub struct TunnetSealOutput {
    pub kind: i32,
    pub data: TunnetByteBuffer,
    pub message: TunnetByteBuffer,
}

pub type TunnetEstablishTunFn =
    extern "C" fn(ctx: *mut c_void, config: *const TunnetTunConfig) -> i32;

pub type TunnetSealFn =
    extern "C" fn(ctx: *mut c_void, input_ptr: *const u8, input_len: usize) -> TunnetSealOutput;

pub type TunnetSnapshotFn = extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);

pub type TunnetReleaseCtxFn = extern "C" fn(ctx: *mut c_void);

/// Host callbacks installed by `tunnet_mobile_start`.
#[repr(C)]
pub struct TunnetHostCallbacks {
    pub tun_ctx: *mut c_void,
    pub establish_tun: TunnetEstablishTunFn,
    pub release_tun_ctx: Option<TunnetReleaseCtxFn>,
    pub sealer_ctx: *mut c_void,
    pub seal_wrap: TunnetSealFn,
    pub seal_unwrap: TunnetSealFn,
    pub release_sealer_ctx: Option<TunnetReleaseCtxFn>,
}

/// Sealer-only host callbacks installed by `tunnet_mobile_start_mesh_only`.
#[repr(C)]
pub struct TunnetSealerCallbacks {
    pub sealer_ctx: *mut c_void,
    pub seal_wrap: TunnetSealFn,
    pub seal_unwrap: TunnetSealFn,
    pub release_sealer_ctx: Option<TunnetReleaseCtxFn>,
}

/// Outcome of `tunnet_mobile_ping_peer`.
///
/// Returned as a small `#[repr(C)]` struct rather than a new protobuf message
/// so `proto/tunnet/agent.proto` (shared with Android) stays untouched for an
/// iOS-only diagnostic call. `error_kind` matches `tunnet.agent.ErrorKind` and
/// `path` matches `tunnet.agent.PeerPath` (0 = unspecified, 1 = direct, 2 = relay).
/// Release `error_message` with `tunnet_mobile_free_buffer`.
#[repr(C)]
pub struct TunnetPingResult {
    pub ok: bool,
    pub error_kind: i32,
    pub error_message: TunnetByteBuffer,
    pub latency_ms: f64,
    pub path: i32,
}

struct OwnedCtx {
    ptr: *mut c_void,
    release: Option<TunnetReleaseCtxFn>,
}

// SAFETY: Swift context pointers are thread-safe retained boxes managed by the
// host; Rust only passes them back to the registered C callbacks and releases
// them once on drop.
unsafe impl Send for OwnedCtx {}
// SAFETY: same as Send; callbacks synchronize internally in Swift.
unsafe impl Sync for OwnedCtx {}

impl Drop for OwnedCtx {
    fn drop(&mut self) {
        if let Some(release) = self.release
            && !self.ptr.is_null()
        {
            release(self.ptr);
        }
    }
}

struct IosTunProvider {
    ctx: OwnedCtx,
    establish_tun: TunnetEstablishTunFn,
}

impl TunProvider for IosTunProvider {
    fn establish(&self, request: TunRequest) -> Result<OwnedFd> {
        let addr_strings: Vec<CString> = request
            .addrs
            .iter()
            .map(|a| CString::new(a.to_string()).expect("IPv4 string has no NUL"))
            .collect();
        let route_strings: Vec<CString> = request
            .routes
            .iter()
            .map(|r| CString::new(r.to_string()).expect("CIDR string has no NUL"))
            .collect();
        let dns_strings: Vec<CString> = request
            .dns
            .iter()
            .map(|d| CString::new(d.to_string()).expect("IPv4 string has no NUL"))
            .collect();

        let addr_ptrs: Vec<*const c_char> = addr_strings.iter().map(|s| s.as_ptr()).collect();
        let route_ptrs: Vec<*const c_char> = route_strings.iter().map(|s| s.as_ptr()).collect();
        let dns_ptrs: Vec<*const c_char> = dns_strings.iter().map(|s| s.as_ptr()).collect();

        let config = TunnetTunConfig {
            addrs: addr_ptrs.as_ptr(),
            addrs_len: addr_ptrs.len(),
            routes: route_ptrs.as_ptr(),
            routes_len: route_ptrs.len(),
            dns: dns_ptrs.as_ptr(),
            dns_len: dns_ptrs.len(),
            mtu: request.mtu,
            allow_ipv6_passthrough: request.allow_ipv6_passthrough,
            inherit_underlying_metered: request.inherit_underlying_metered,
        };

        let fd = (self.establish_tun)(self.ctx.ptr, &config);
        if fd < 0 {
            bail!("NEPacketTunnelProvider could not establish a tunnel (returned {fd})");
        }

        // SAFETY: Swift returns a duplicated utun descriptor (`dup()`), so
        // ownership of this fd transfers to Rust and nothing else closes it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

struct IosPlatformSealer {
    ctx: OwnedCtx,
    seal_wrap: TunnetSealFn,
    seal_unwrap: TunnetSealFn,
}

fn seal_kind_from_code(code: i32) -> SealErrorKind {
    match code {
        1 => SealErrorKind::KeyUnavailable,
        2 => SealErrorKind::KeyInvalidated,
        3 => SealErrorKind::CiphertextInvalid,
        4 => SealErrorKind::DecryptFailed,
        5 => SealErrorKind::OperationFailed,
        6 => SealErrorKind::Unsupported,
        _ => SealErrorKind::OperationFailed,
    }
}

impl IosPlatformSealer {
    fn invoke(&self, wrap: bool, input: &[u8]) -> Result<Vec<u8>, SealError> {
        let func = if wrap {
            self.seal_wrap
        } else {
            self.seal_unwrap
        };
        let out = func(self.ctx.ptr, input.as_ptr(), input.len());
        // SAFETY: Swift allocates both buffers with `tunnet_mobile_alloc_copy`
        // (or returns empty null buffers). Reclaim both unconditionally.
        let data = unsafe { out.data.into_vec() };
        let message = unsafe { out.message.into_vec() };
        if out.kind != 0 {
            let text = String::from_utf8_lossy(&message).into_owned();
            return Err(SealError::new(seal_kind_from_code(out.kind), text));
        }
        Ok(data)
    }
}

impl PlatformSealer for IosPlatformSealer {
    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        self.invoke(true, plaintext)
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
        self.invoke(false, wrapped)
    }
}

struct PinnedListener {
    ctx: OwnedCtx,
    callback: TunnetSnapshotFn,
    epoch: u64,
}

struct Delivery {
    latest: Arc<LatestSlot>,
    thread: JoinHandle<()>,
}

static SESSION: Mutex<Option<AgentSession>> = Mutex::new(None);
static LISTENER: Mutex<Option<Arc<PinnedListener>>> = Mutex::new(None);
static LISTENER_EPOCH: AtomicU64 = AtomicU64::new(0);
static DELIVERY: Mutex<Option<Delivery>> = Mutex::new(None);

fn ok_buffer() -> TunnetByteBuffer {
    TunnetByteBuffer::from_vec(WireNativeResult::ok().to_vec())
}

fn err_anyhow(error: &anyhow::Error) -> TunnetByteBuffer {
    tracing::warn!(error = ?error, "ios native call failed");
    TunnetByteBuffer::from_vec(
        WireNativeResult::err(AgentErrorKind::Internal, format!("{error:#}")).to_vec(),
    )
}

fn err_agent(err: &AgentError) -> TunnetByteBuffer {
    TunnetByteBuffer::from_vec(WireNativeResult::err(err.kind, err.message.clone()).to_vec())
}

fn panic_buffer(payload: Box<dyn std::any::Any + Send>) -> TunnetByteBuffer {
    let msg = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "native panic".into());
    tracing::error!(panic = %msg, "ios ffi call panicked");
    TunnetByteBuffer::from_vec(WireNativeResult::err(AgentErrorKind::Internal, msg).to_vec())
}

fn read_c_str(ptr: *const c_char, name: &str) -> Result<String> {
    if ptr.is_null() {
        bail!("{name} is null");
    }
    // SAFETY: caller guarantees `ptr` points to a valid NUL-terminated C string
    // for the duration of this call.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .with_context(|| format!("{name} is not valid UTF-8"))?;
    Ok(s.to_owned())
}

fn command_runtime() -> Result<(tunnet_agent::AgentHandle, CommandExecutor)> {
    let guard = SESSION.lock().unwrap_or_else(|e| e.into_inner());
    let session = guard
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("agent session is missing; call start first"))?;
    Ok((session.handle().clone(), session.runtime_handle()))
}

fn start_delivery(latest: Arc<LatestSlot>) -> Result<()> {
    let mut delivery = DELIVERY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = delivery.as_ref()
        && !existing.latest.is_closed()
    {
        return Ok(());
    }
    if let Some(old) = delivery.take() {
        old.latest.close();
        let _ = old.thread.join();
    }
    let slot = latest.clone();
    let thread = std::thread::Builder::new()
        .name("tunnet-snap".into())
        .spawn(move || {
            let mut seen = 0u64;
            while let Some((seq, bytes)) = slot.wait_after(seen) {
                seen = seq;
                let _ = catch_unwind(AssertUnwindSafe(|| push_snapshot(&bytes)));
            }
        })
        .context("snapshot delivery thread")?;
    *delivery = Some(Delivery { latest, thread });
    Ok(())
}

fn stop_delivery() {
    let mut delivery = DELIVERY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = delivery.take() {
        old.latest.close();
        let _ = old.thread.join();
    }
}

fn push_snapshot(bytes: &[u8]) {
    let listener = {
        let g = LISTENER.lock().unwrap_or_else(|e| e.into_inner());
        g.clone()
    };
    let Some(listener) = listener else {
        return;
    };
    if LISTENER_EPOCH.load(Ordering::SeqCst) != listener.epoch {
        return;
    }
    (listener.callback)(listener.ctx.ptr, bytes.as_ptr(), bytes.len());
}

fn deliver_current() {
    let latest = {
        let g = DELIVERY.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|d| d.latest.clone())
    };
    let Some((_, bytes)) = latest.as_ref().and_then(|s| s.current()) else {
        return;
    };
    push_snapshot(&bytes);
}

fn init_logging() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;

        let filter = tracing_subscriber::EnvFilter::new(
            "info,tunnet_agent=debug,tunnet_core=debug,tunnet_mobile=debug",
        );
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_target(true);
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(layer)
            .try_init();
    });
}

fn attach_or_start(
    state_dir: &str,
    device_name: &str,
    provider: Option<IosTunProvider>,
    sealer: IosPlatformSealer,
    data_plane: DataPlaneMode,
) -> std::result::Result<(), AgentError> {
    let mut guard = SESSION.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(session) = guard.as_ref() {
        session.check_rebind_mode(data_plane)?;
        match provider {
            Some(p) => host_tun::set_provider(Box::new(p)),
            None => host_tun::clear_provider(),
        }
        set_platform_sealer(Arc::new(sealer));
        tracing::info!(
            ?data_plane,
            "tunnet_mobile_start rebound host callbacks; existing agent kept"
        );
        start_delivery(session.latest().clone()).map_err(AgentError::from)?;
        return Ok(());
    }

    match provider {
        Some(p) => host_tun::set_provider(Box::new(p)),
        None => host_tun::clear_provider(),
    }
    set_platform_sealer(Arc::new(sealer));

    match AgentSession::start_with_mode(state_dir, device_name, data_plane) {
        Ok(session) => {
            tracing::info!(?data_plane, "tunnet_mobile_start created agent runtime");
            start_delivery(session.latest().clone()).map_err(AgentError::from)?;
            *guard = Some(session);
            Ok(())
        }
        Err(e) => {
            host_tun::clear_provider();
            Err(AgentError::from(e))
        }
    }
}

fn ping_ok(latency_ms: f64, path: Option<PeerPath>) -> TunnetPingResult {
    TunnetPingResult {
        ok: true,
        error_kind: 0,
        error_message: TunnetByteBuffer::empty(),
        latency_ms,
        path: match path {
            None => 0,
            Some(PeerPath::Direct) => 1,
            Some(PeerPath::Relay) => 2,
        },
    }
}

fn ping_err(kind: AgentErrorKind, message: String) -> TunnetPingResult {
    TunnetPingResult {
        ok: false,
        error_kind: WireNativeResult::err(kind, "").kind,
        error_message: TunnetByteBuffer::from_vec(message.into_bytes()),
        latency_ms: 0.0,
        path: 0,
    }
}

fn ping_panic(payload: Box<dyn std::any::Any + Send>) -> TunnetPingResult {
    let msg = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "native panic".into());
    tracing::error!(panic = %msg, "ios ffi ping panicked");
    ping_err(AgentErrorKind::Internal, msg)
}

/// Start or attach the embedded agent.
///
/// Idempotent: a second call in the same process rebinds the TUN provider and
/// sealer without creating another runtime.
///
/// # Safety
/// `state_dir` and `device_name` must be valid NUL-terminated UTF-8 C strings.
/// `callbacks` must point to a valid [`TunnetHostCallbacks`] for the duration
/// of this call, and any non-null context pointers inside it must remain valid
/// until their respective release callbacks run.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_start(
    state_dir: *const c_char,
    device_name: *const c_char,
    callbacks: *const TunnetHostCallbacks,
) -> TunnetByteBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        init_logging();
        let outcome = (|| -> std::result::Result<(), AgentError> {
            if callbacks.is_null() {
                return Err(AgentError::new(
                    AgentErrorKind::InvalidRequest,
                    "callbacks is null",
                ));
            }
            // SAFETY: caller guarantees `callbacks` is valid for this call.
            let cb = unsafe { &*callbacks };
            // Take ownership of both context pointers immediately so any early
            // error still runs their release destructors.
            let provider = IosTunProvider {
                ctx: OwnedCtx {
                    ptr: cb.tun_ctx,
                    release: cb.release_tun_ctx,
                },
                establish_tun: cb.establish_tun,
            };
            let sealer = IosPlatformSealer {
                ctx: OwnedCtx {
                    ptr: cb.sealer_ctx,
                    release: cb.release_sealer_ctx,
                },
                seal_wrap: cb.seal_wrap,
                seal_unwrap: cb.seal_unwrap,
            };
            let state_dir = read_c_str(state_dir, "state_dir").map_err(AgentError::from)?;
            let device_name = read_c_str(device_name, "device_name").map_err(AgentError::from)?;
            attach_or_start(
                &state_dir,
                &device_name,
                Some(provider),
                sealer,
                DataPlaneMode::Enabled,
            )
        })();
        match outcome {
            Ok(()) => ok_buffer(),
            Err(e) => err_agent(&e),
        }
    }))
    .unwrap_or_else(panic_buffer)
}

/// Start or attach the embedded agent in mesh-only mode (no TUN / VPN).
///
/// Keychain sealing callbacks remain required so persisted identity state is
/// encrypted at rest.
///
/// # Safety
/// `state_dir` and `device_name` must be valid NUL-terminated UTF-8 C strings.
/// `callbacks` must point to a valid [`TunnetSealerCallbacks`] for the duration
/// of this call, and any non-null context pointer inside it must remain valid
/// until `release_sealer_ctx` runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_start_mesh_only(
    state_dir: *const c_char,
    device_name: *const c_char,
    callbacks: *const TunnetSealerCallbacks,
) -> TunnetByteBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        init_logging();
        let outcome = (|| -> std::result::Result<(), AgentError> {
            if callbacks.is_null() {
                return Err(AgentError::new(
                    AgentErrorKind::InvalidRequest,
                    "callbacks is null",
                ));
            }
            // SAFETY: caller guarantees `callbacks` is valid for this call.
            let cb = unsafe { &*callbacks };
            let sealer = IosPlatformSealer {
                ctx: OwnedCtx {
                    ptr: cb.sealer_ctx,
                    release: cb.release_sealer_ctx,
                },
                seal_wrap: cb.seal_wrap,
                seal_unwrap: cb.seal_unwrap,
            };
            let state_dir = read_c_str(state_dir, "state_dir").map_err(AgentError::from)?;
            let device_name = read_c_str(device_name, "device_name").map_err(AgentError::from)?;
            attach_or_start(
                &state_dir,
                &device_name,
                None,
                sealer,
                DataPlaneMode::Disabled,
            )
        })();
        match outcome {
            Ok(()) => ok_buffer(),
            Err(e) => err_agent(&e),
        }
    }))
    .unwrap_or_else(panic_buffer)
}

/// Send one QUIC mesh ping to a peer (endpoint ID, mesh IP, or hostname).
/// Blocks until the probe completes or times out.
///
/// # Safety
/// `peer` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_ping_peer(peer: *const c_char) -> TunnetPingResult {
    catch_unwind(AssertUnwindSafe(|| {
        let peer = match read_c_str(peer, "peer") {
            Ok(s) => s,
            Err(e) => return ping_err(AgentErrorKind::InvalidRequest, format!("{e:#}")),
        };
        match command_runtime() {
            Err(e) => ping_err(AgentErrorKind::Internal, format!("{e:#}")),
            Ok((handle, rt)) => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let spawned = rt.spawn(async move {
                    let _ = tx.send(handle.ping_peer(&peer).await);
                });
                match (spawned, rx.blocking_recv()) {
                    (Some(_), Ok(Ok(outcome))) => ping_ok(outcome.latency_ms, outcome.path),
                    (Some(_), Ok(Err(e))) => ping_err(e.kind, e.message),
                    _ => ping_err(AgentErrorKind::Stopped, "runtime is stopped".into()),
                }
            }
        }
    }))
    .unwrap_or_else(ping_panic)
}

/// Stop the agent if it is running. Harmless when already stopped.
#[unsafe(no_mangle)]
pub extern "C" fn tunnet_mobile_stop() -> TunnetByteBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        let session = {
            let mut guard = SESSION.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        host_tun::clear_provider();
        clear_platform_sealer();
        if let Some(session) = session {
            session.stop();
        }
        stop_delivery();
        ok_buffer()
    }))
    .unwrap_or_else(panic_buffer)
}

/// Drop the TUN provider for a destroyed provider instance without stopping the agent.
#[unsafe(no_mangle)]
pub extern "C" fn tunnet_mobile_release_host() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        host_tun::clear_provider();
    }));
}

/// Join a network with an invite code. Blocks until the command completes.
///
/// # Safety
/// `invite_code` and `hostname` must be valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_join(
    invite_code: *const c_char,
    hostname: *const c_char,
) -> TunnetByteBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        let invite_code = match read_c_str(invite_code, "invite_code") {
            Ok(s) => s,
            Err(e) => return err_anyhow(&e),
        };
        let hostname = match read_c_str(hostname, "hostname") {
            Ok(s) => sanitize_hostname(&s),
            Err(e) => return err_anyhow(&e),
        };
        if invite_code.trim().is_empty() {
            return err_agent(&AgentError::new(
                AgentErrorKind::InvalidRequest,
                "invite code is empty",
            ));
        }
        let request = JoinRequest {
            invite_code: invite_code.trim().to_string(),
            hostname: Some(hostname).filter(|h| !h.trim().is_empty()),
            auto_accept_firewall: true,
            no_encrypt_state: false,
        };
        run_command(|handle| async move { handle.join(request).await })
    }))
    .unwrap_or_else(panic_buffer)
}

/// Enroll into a Managed network with a control-plane token. Blocks until the
/// control plane admits the device, which may wait for an admin's approval;
/// the snapshot reports `PendingApproval` meanwhile. An empty `hostname`
/// keeps the device name given at start.
///
/// # Safety
/// `control_url`, `token` and `hostname` must be valid NUL-terminated UTF-8
/// C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_enroll(
    control_url: *const c_char,
    token: *const c_char,
    hostname: *const c_char,
) -> TunnetByteBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        let strings = [
            read_c_str(control_url, "control_url"),
            read_c_str(token, "token"),
            read_c_str(hostname, "hostname"),
        ];
        let [control_url, token, hostname] = match strings {
            [Ok(control_url), Ok(token), Ok(hostname)] => [control_url, token, hostname],
            [Err(e), ..] | [_, Err(e), _] | [.., Err(e)] => return err_anyhow(&e),
        };
        #[cfg(feature = "managed")]
        {
            run_command(
                |handle| async move { handle.enroll(&control_url, &token, &hostname).await },
            )
        }
        #[cfg(not(feature = "managed"))]
        {
            let _ = (control_url, token, hostname);
            err_agent(&AgentError::new(
                AgentErrorKind::InvalidRequest,
                "this build has no Managed mode",
            ))
        }
    }))
    .unwrap_or_else(panic_buffer)
}

/// Run a command on the agent runtime and block the calling thread for its
/// result.
fn run_command<T, F, Fut>(command: F) -> TunnetByteBuffer
where
    F: FnOnce(tunnet_agent::AgentHandle) -> Fut,
    Fut: Future<Output = Result<T, AgentError>> + Send + 'static,
    T: Send + 'static,
{
    match command_runtime() {
        Err(e) => err_anyhow(&e),
        Ok((handle, rt)) => {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let future = command(handle);
            let spawned = rt.spawn(async move {
                let _ = tx.send(future.await);
            });
            match (spawned, rx.blocking_recv()) {
                (Some(_), Ok(Ok(_))) => ok_buffer(),
                (Some(_), Ok(Err(e))) => err_agent(&e),
                _ => err_agent(&AgentError::new(
                    AgentErrorKind::Stopped,
                    "runtime is stopped",
                )),
            }
        }
    }
}

/// Notify the agent whether local network (LAN / mDNS) access is available.
#[unsafe(no_mangle)]
pub extern "C" fn tunnet_mobile_set_lan_available(available: bool) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        tunnet_agent::set_lan_available(available);
    }));
}

/// Register or clear the snapshot listener.
///
/// Passing `callback = NULL` detaches the current listener. When attaching a
/// non-null listener while the agent is running, the latest snapshot is
/// delivered immediately.
///
/// # Safety
/// If `callback` is non-null, `ctx` must remain valid until `release_ctx` runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_set_snapshot_listener(
    callback: Option<TunnetSnapshotFn>,
    ctx: *mut c_void,
    release_ctx: Option<TunnetReleaseCtxFn>,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let epoch = LISTENER_EPOCH
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        let new_listener = callback.map(|cb| {
            Arc::new(PinnedListener {
                ctx: OwnedCtx {
                    ptr: ctx,
                    release: release_ctx,
                },
                callback: cb,
                epoch,
            })
        });
        let attached = new_listener.is_some();
        {
            let mut g = LISTENER.lock().unwrap_or_else(|e| e.into_inner());
            *g = new_listener;
        }
        if attached {
            deliver_current();
        }
    }));
}

/// Copy bytes into a Rust-owned [`TunnetByteBuffer`].
///
/// Used by host sealer callbacks to return wrapped/unwrapped bytes or error
/// messages to Rust without cross-allocator frees.
///
/// # Safety
/// If `len > 0`, `data` must be valid for `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_alloc_copy(data: *const u8, len: usize) -> TunnetByteBuffer {
    if data.is_null() || len == 0 {
        return TunnetByteBuffer::empty();
    }
    // SAFETY: caller guarantees `data` is valid for `len` readable bytes.
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    TunnetByteBuffer::from_vec(slice.to_vec())
}

/// Free a [`TunnetByteBuffer`] previously returned by Rust.
///
/// # Safety
/// `buf` must have been returned by Rust and not already freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnet_mobile_free_buffer(buf: TunnetByteBuffer) {
    // SAFETY: caller passes a buffer returned by Rust at most once.
    let _ = unsafe { buf.into_vec() };
}
