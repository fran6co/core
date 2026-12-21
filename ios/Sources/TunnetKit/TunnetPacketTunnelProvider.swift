import Foundation
import NetworkExtension
import os.log

public enum TunnetProviderError: LocalizedError {
    case startFailed(kind: TunnetErrorKind, message: String)

    public var errorDescription: String? {
        switch self {
        case .startFailed(let kind, let message):
            return "Tunnet agent failed to start (\(kind)): \(message)"
        }
    }
}

/// Base `NEPacketTunnelProvider` hosting the embedded Tunnet agent.
///
/// An iOS Network Extension target subclasses this type and optionally
/// overrides `stateDirectoryURL()`, `deviceName()`, `keychainAccessGroup()`,
/// and `onSnapshot(_:)`.
open class TunnetPacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "io.tunnet.ios", category: "PacketTunnel")
    private let workQueue = DispatchQueue(label: "io.tunnet.ios.provider", qos: .userInitiated)
    private let settingsTimeout: DispatchTimeInterval = .seconds(15)

    private let stateLock = NSLock()
    private var latestSnapshot: Data?

    deinit {
        TunnetNative.shared.releaseHost()
    }

    /// Directory where the agent persists its sealed state and identity.
    /// Override to place state inside an App Group container shared with the UI.
    open func stateDirectoryURL() -> URL {
        let base = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent("tunnet", isDirectory: true)
    }

    /// Hostname presented to mesh peers.
    open func deviceName() -> String {
        ProcessInfo.processInfo.hostName
    }

    /// Optional Keychain access group for the AES-256-GCM wrapping key.
    open func keychainAccessGroup() -> String? {
        nil
    }

    /// Called on a background thread whenever the agent publishes a new
    /// protobuf `Snapshot`.
    open func onSnapshot(_ bytes: Data) {
        stateLock.lock()
        latestSnapshot = bytes
        stateLock.unlock()
    }

    /// Most recently published raw protobuf `Snapshot` bytes, if any.
    public func currentSnapshotBytes() -> Data? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return latestSnapshot
    }

    open override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let stateDir = stateDirectoryURL().path
        let name = deviceName()
        let keychain = TunnetKeychain(accessGroup: keychainAccessGroup())

        TunnetNative.shared.setSnapshotListener { [weak self] bytes in
            self?.onSnapshot(bytes)
        }

        workQueue.async { [weak self] in
            guard let self else {
                completionHandler(nil)
                return
            }
            let result = TunnetNative.shared.start(
                stateDir: stateDir,
                deviceName: name,
                keychain: keychain
            ) { [weak self] request in
                self?.establishTun(request) ?? -1
            }

            switch result {
            case .ok:
                self.logger.info("Tunnet agent attached")
                completionHandler(nil)
            case .err(let kind, let message):
                self.logger.error("Tunnet agent failed to start: \(message, privacy: .public)")
                TunnetNative.shared.setSnapshotListener(nil)
                completionHandler(TunnetProviderError.startFailed(kind: kind, message: message))
            }
        }
    }

    open override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping Tunnet tunnel (reason=\(reason.rawValue))")
        TunnetNative.shared.setSnapshotListener(nil)
        workQueue.async {
            _ = TunnetNative.shared.stop()
            completionHandler()
        }
    }

    /// Join a network with an invite code on a background queue.
    public func join(
        inviteCode: String,
        hostname: String? = nil,
        completion: @escaping @Sendable (NativeCommandResult) -> Void
    ) {
        let resolvedHost = hostname ?? deviceName()
        DispatchQueue.global(qos: .userInitiated).async {
            let result = TunnetNative.shared.join(
                inviteCode: inviteCode,
                hostname: resolvedHost
            )
            completion(result)
        }
    }

    /// Enroll into a Managed network with a control-plane token on a
    /// background queue. Completes once the device is admitted, which may
    /// wait for an admin's approval.
    public func enroll(
        controlUrl: String,
        token: String,
        hostname: String? = nil,
        completion: @escaping @Sendable (NativeCommandResult) -> Void
    ) {
        let resolvedHost = hostname ?? deviceName()
        DispatchQueue.global(qos: .userInitiated).async {
            let result = TunnetNative.shared.enroll(
                controlUrl: controlUrl,
                token: token,
                hostname: resolvedHost
            )
            completion(result)
        }
    }

    /// Notify the agent whether LAN / mDNS access is permitted.
    public func setLanAvailable(_ available: Bool) {
        TunnetNative.shared.setLanAvailable(available)
    }

    /// Validate the agent's TUN request, apply `NEPacketTunnelNetworkSettings`,
    /// and hand back a duplicated `utun` file descriptor.
    ///
    /// Called synchronously on a Rust worker thread.
    internal func establishTun(_ request: TunRequest) -> Int32 {
        let spec: VpnTunnelSpec.Ready
        switch VpnTunnelSpec.parse(
            addrs: request.addrs,
            routes: request.routes,
            dns: request.dns,
            mtu: request.mtu,
            allowIpv6Passthrough: request.allowIpv6Passthrough,
            inheritUnderlyingMetered: request.inheritUnderlyingMetered
        ) {
        case .invalid(let reason):
            logger.error("Invalid TUN spec from agent: \(reason, privacy: .public)")
            return -1
        case .ready(let ready):
            spec = ready
        }

        let settings = spec.makeNetworkSettings()
        let semaphore = DispatchSemaphore(value: 0)
        var applyError: Error?

        setTunnelNetworkSettings(settings) { error in
            applyError = error
            semaphore.signal()
        }

        if semaphore.wait(timeout: .now() + settingsTimeout) == .timedOut {
            logger.error("Timed out applying NEPacketTunnelNetworkSettings")
            return -1
        }
        if let applyError {
            logger.error("setTunnelNetworkSettings failed: \(applyError.localizedDescription, privacy: .public)")
            return -1
        }

        guard let fd = UtunFileDescriptor.findAndDuplicate() else {
            logger.error("Could not locate utun file descriptor for packetFlow")
            return -1
        }

        logger.info("Tunnel established (mtu=\(spec.mtu), routes=\(spec.routes.count))")
        return fd
    }
}
