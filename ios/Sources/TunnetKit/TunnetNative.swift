import Foundation
import TunnetMobileFFI

/// TUN configuration requested by the embedded agent.
public struct TunRequest: Equatable, Sendable {
    public let addrs: [String]
    public let routes: [String]
    public let dns: [String]
    public let mtu: Int
    public let allowIpv6Passthrough: Bool
    public let inheritUnderlyingMetered: Bool

    public init(
        addrs: [String],
        routes: [String],
        dns: [String],
        mtu: Int,
        allowIpv6Passthrough: Bool,
        inheritUnderlyingMetered: Bool
    ) {
        self.addrs = addrs
        self.routes = routes
        self.dns = dns
        self.mtu = mtu
        self.allowIpv6Passthrough = allowIpv6Passthrough
        self.inheritUnderlyingMetered = inheritUnderlyingMetered
    }
}

public typealias SnapshotHandler = @Sendable (Data) -> Void
public typealias EstablishTunHandler = @Sendable (TunRequest) -> Int32

/// Outcome of one QUIC mesh ping to a peer.
public struct MeshPingResult: Equatable, Sendable {
    public let latencyMs: Double
    public let path: TunnetPeerPath

    public init(latencyMs: Double, path: TunnetPeerPath) {
        self.latencyMs = latencyMs
        self.path = path
    }
}

/// Decoded outcome of `TunnetNative.pingPeer(_:)`.
public enum NativePingResult: Equatable, Sendable {
    case ok(MeshPingResult)
    case err(kind: TunnetErrorKind, message: String)
}

/// Swift binding to `libtunnet_mobile.a` (`TunnetMobileFFI`).
///
/// Mirrors `TunnetNative.kt` on Android: commands block and return decoded
/// `NativeResult`; snapshots arrive on a native worker thread as raw protobuf
/// `Snapshot` bytes.
public final class TunnetNative: @unchecked Sendable {
    public static let shared = TunnetNative()

    private init() {}

    /// Start or attach the embedded agent. Blocks; never call on the main thread.
    ///
    /// Idempotent: a second call rebinds the TUN provider and Keychain sealer
    /// without starting another runtime.
    public func start(
        stateDir: String,
        deviceName: String,
        keychain: TunnetKeychain = TunnetKeychain(),
        establishTun: @escaping EstablishTunHandler
    ) -> NativeCommandResult {
        let tunBox = TunBox(handler: establishTun)
        let sealerBox = SealerBox(keychain: keychain)

        let tunCtx = Unmanaged.passRetained(tunBox).toOpaque()
        let sealerCtx = Unmanaged.passRetained(sealerBox).toOpaque()

        var callbacks = TunnetHostCallbacks(
            tun_ctx: tunCtx,
            establish_tun: establishTunTrampoline,
            release_tun_ctx: releaseTunBox,
            sealer_ctx: sealerCtx,
            seal_wrap: sealWrapTrampoline,
            seal_unwrap: sealUnwrapTrampoline,
            release_sealer_ctx: releaseSealerBox
        )

        let buffer = stateDir.withCString { statePtr in
            deviceName.withCString { namePtr in
                tunnet_mobile_start(statePtr, namePtr, &callbacks)
            }
        }
        return consumeResult(buffer)
    }

    /// Start or attach the embedded agent in mesh-only mode (no TUN / VPN).
    /// Blocks; never call on the main thread.
    public func startMeshOnly(
        stateDir: String,
        deviceName: String,
        keychain: TunnetKeychain = TunnetKeychain()
    ) -> NativeCommandResult {
        let sealerBox = SealerBox(keychain: keychain)
        let sealerCtx = Unmanaged.passRetained(sealerBox).toOpaque()

        var callbacks = TunnetSealerCallbacks(
            sealer_ctx: sealerCtx,
            seal_wrap: sealWrapTrampoline,
            seal_unwrap: sealUnwrapTrampoline,
            release_sealer_ctx: releaseSealerBox
        )

        let buffer = stateDir.withCString { statePtr in
            deviceName.withCString { namePtr in
                tunnet_mobile_start_mesh_only(statePtr, namePtr, &callbacks)
            }
        }
        return consumeResult(buffer)
    }

    /// Send one QUIC mesh ping to a peer (endpoint ID, mesh IP, or hostname).
    /// Blocks until the probe completes or times out; never call on the main thread.
    public func pingPeer(_ peer: String) -> NativePingResult {
        let raw = peer.withCString { peerPtr in
            tunnet_mobile_ping_peer(peerPtr)
        }
        defer { tunnet_mobile_free_buffer(raw.error_message) }
        if raw.ok {
            return .ok(MeshPingResult(
                latencyMs: raw.latency_ms,
                path: TunnetPeerPath(rawValue: raw.path)
            ))
        }
        let message: String
        if let ptr = raw.error_message.ptr, raw.error_message.len > 0 {
            let data = Data(bytes: ptr, count: raw.error_message.len)
            message = String(data: data, encoding: .utf8) ?? ""
        } else {
            message = ""
        }
        return .err(kind: TunnetErrorKind(rawValue: raw.error_kind), message: message)
    }

    /// Stop the agent if running. Blocks; harmless when already stopped.
    public func stop() -> NativeCommandResult {
        consumeResult(tunnet_mobile_stop())
    }

    /// Drop the TUN provider for a torn-down extension without stopping the agent.
    public func releaseHost() {
        tunnet_mobile_release_host()
    }

    /// Join a network with an invite code. Blocks; never call on the main thread.
    public func join(inviteCode: String, hostname: String) -> NativeCommandResult {
        let buffer = inviteCode.withCString { codePtr in
            hostname.withCString { hostPtr in
                tunnet_mobile_join(codePtr, hostPtr)
            }
        }
        return consumeResult(buffer)
    }

    /// Enroll into a Managed network with a control-plane token. Blocks until
    /// the device is admitted, which may wait for an admin's approval; the
    /// snapshot reports `pendingApproval` meanwhile. Never call on the main
    /// thread. An empty `hostname` keeps the device name given at start.
    public func enroll(controlUrl: String, token: String, hostname: String) -> NativeCommandResult {
        let buffer = controlUrl.withCString { urlPtr in
            token.withCString { tokenPtr in
                hostname.withCString { hostPtr in
                    tunnet_mobile_enroll(urlPtr, tokenPtr, hostPtr)
                }
            }
        }
        return consumeResult(buffer)
    }

    /// Inform the agent whether local network (LAN / mDNS) access is available.
    public func setLanAvailable(_ available: Bool) {
        tunnet_mobile_set_lan_available(available)
    }

    /// Register a snapshot consumer receiving raw protobuf `Snapshot` bytes.
    ///
    /// Pass `nil` to detach. When attaching while the agent is running, the
    /// current snapshot is delivered immediately.
    public func setSnapshotListener(_ listener: SnapshotHandler?) {
        guard let listener else {
            tunnet_mobile_set_snapshot_listener(nil, nil, nil)
            return
        }
        let box = SnapshotBox(handler: listener)
        let ctx = Unmanaged.passRetained(box).toOpaque()
        tunnet_mobile_set_snapshot_listener(snapshotTrampoline, ctx, releaseSnapshotBox)
    }

    private func consumeResult(_ buffer: TunnetByteBuffer) -> NativeCommandResult {
        defer { tunnet_mobile_free_buffer(buffer) }
        guard let ptr = buffer.ptr, buffer.len > 0 else {
            return .err(kind: .internalError, message: "native call returned nothing")
        }
        let data = Data(bytes: ptr, count: buffer.len)
        return NativeResultWire.decode(data)
    }
}

private final class TunBox {
    let handler: EstablishTunHandler
    init(handler: @escaping EstablishTunHandler) {
        self.handler = handler
    }
}

private final class SealerBox {
    let keychain: TunnetKeychain
    init(keychain: TunnetKeychain) {
        self.keychain = keychain
    }
}

private final class SnapshotBox {
    let handler: SnapshotHandler
    init(handler: @escaping SnapshotHandler) {
        self.handler = handler
    }
}

private func readStringArray(
    _ pointer: UnsafePointer<UnsafePointer<CChar>?>?,
    count: Int
) -> [String] {
    guard let pointer, count > 0 else { return [] }
    var result: [String] = []
    result.reserveCapacity(count)
    for index in 0..<count {
        if let cString = pointer[index] {
            result.append(String(cString: cString))
        }
    }
    return result
}

private func copyToRustBuffer(_ data: Data) -> TunnetByteBuffer {
    guard !data.isEmpty else {
        return TunnetByteBuffer(ptr: nil, len: 0, cap: 0)
    }
    return data.withUnsafeBytes { raw in
        guard let base = raw.bindMemory(to: UInt8.self).baseAddress else {
            return TunnetByteBuffer(ptr: nil, len: 0, cap: 0)
        }
        return tunnet_mobile_alloc_copy(base, data.count)
    }
}

private func toSealOutput(_ op: SealOp) -> TunnetSealOutput {
    TunnetSealOutput(
        kind: op.kind,
        data: copyToRustBuffer(op.blob),
        message: copyToRustBuffer(Data(op.message.utf8))
    )
}

private let establishTunTrampoline: TunnetEstablishTunFn = { ctx, configPtr in
    guard let ctx, let configPtr else { return -1 }
    let box = Unmanaged<TunBox>.fromOpaque(ctx).takeUnretainedValue()
    let cfg = configPtr.pointee
    let request = TunRequest(
        addrs: readStringArray(cfg.addrs, count: Int(cfg.addrs_len)),
        routes: readStringArray(cfg.routes, count: Int(cfg.routes_len)),
        dns: readStringArray(cfg.dns, count: Int(cfg.dns_len)),
        mtu: Int(cfg.mtu),
        allowIpv6Passthrough: cfg.allow_ipv6_passthrough,
        inheritUnderlyingMetered: cfg.inherit_underlying_metered
    )
    return box.handler(request)
}

private let sealWrapTrampoline: TunnetSealFn = { ctx, inputPtr, inputLen in
    guard let ctx else {
        return toSealOutput(SealOp(kind: TunnetKeychain.operationFailed, message: "missing sealer context"))
    }
    let box = Unmanaged<SealerBox>.fromOpaque(ctx).takeUnretainedValue()
    let input = (inputPtr != nil && inputLen > 0) ? Data(bytes: inputPtr!, count: Int(inputLen)) : Data()
    return toSealOutput(box.keychain.wrap(input))
}

private let sealUnwrapTrampoline: TunnetSealFn = { ctx, inputPtr, inputLen in
    guard let ctx else {
        return toSealOutput(SealOp(kind: TunnetKeychain.operationFailed, message: "missing sealer context"))
    }
    let box = Unmanaged<SealerBox>.fromOpaque(ctx).takeUnretainedValue()
    let input = (inputPtr != nil && inputLen > 0) ? Data(bytes: inputPtr!, count: Int(inputLen)) : Data()
    return toSealOutput(box.keychain.unwrap(input))
}

private let snapshotTrampoline: TunnetSnapshotFn = { ctx, dataPtr, len in
    guard let ctx, let dataPtr, len > 0 else { return }
    let box = Unmanaged<SnapshotBox>.fromOpaque(ctx).takeUnretainedValue()
    let data = Data(bytes: dataPtr, count: Int(len))
    box.handler(data)
}

private let releaseTunBox: TunnetReleaseCtxFn = { ctx in
    guard let ctx else { return }
    Unmanaged<TunBox>.fromOpaque(ctx).release()
}

private let releaseSealerBox: TunnetReleaseCtxFn = { ctx in
    guard let ctx else { return }
    Unmanaged<SealerBox>.fromOpaque(ctx).release()
}

private let releaseSnapshotBox: TunnetReleaseCtxFn = { ctx in
    guard let ctx else { return }
    Unmanaged<SnapshotBox>.fromOpaque(ctx).release()
}
