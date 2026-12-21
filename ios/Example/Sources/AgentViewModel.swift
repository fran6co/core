import Foundation
import TunnetKit
import UIKit

enum PeerPingState: Equatable {
    case pinging
    case ok(latencyMs: Double, path: TunnetPeerPath)
    case err(String)
}

@MainActor
final class AgentViewModel: ObservableObject {
    @Published var snapshot: AgentSnapshot?
    @Published var isStarted = false
    @Published var isBusy = false
    @Published var lastError: String?
    @Published var inviteCode = ""
    @Published var hostnameInput = ""
    @Published var memoryBytes: UInt64?
    @Published var peerPings: [String: PeerPingState] = [:]

    private let lifecycleQueue = DispatchQueue(
        label: "io.github.wighawag.tunnetexample.lifecycle",
        qos: .userInitiated
    )
    private let pingQueue = DispatchQueue(
        label: "io.github.wighawag.tunnetexample.ping",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private var memoryTask: Task<Void, Never>?

    var stateDirectoryURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent("tunnet-state", isDirectory: true)
    }

    var defaultDeviceName: String {
        let name = UIDevice.current.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? "iphone" : name
    }

    init() {
        hostnameInput = defaultDeviceName
        startMemoryPolling()
        startAgent()
    }

    deinit {
        memoryTask?.cancel()
    }

    func startAgent() {
        guard !isBusy else { return }
        isBusy = true
        lastError = nil

        let dir = stateDirectoryURL.path
        let deviceName = hostnameInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? defaultDeviceName
            : hostnameInput.trimmingCharacters(in: .whitespacesAndNewlines)

        TunnetNative.shared.setSnapshotListener { [weak self] data in
            guard let self else { return }
            do {
                let decoded = try AgentSnapshotWire.decode(data)
                Task { @MainActor in
                    self.snapshot = decoded
                }
            } catch {
                Task { @MainActor in
                    self.lastError = "Snapshot decode failed: \(error)"
                }
            }
        }

        lifecycleQueue.async {
            let result = TunnetNative.shared.startMeshOnly(
                stateDir: dir,
                deviceName: deviceName
            )
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .ok:
                    self.isStarted = true
                case .err(_, let message):
                    self.isStarted = false
                    self.lastError = message
                }
            }
        }
    }

    func stopAgent() {
        guard !isBusy else { return }
        isBusy = true
        lastError = nil

        lifecycleQueue.async {
            let result = TunnetNative.shared.stop()
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isBusy = false
                self.isStarted = false
                self.peerPings.removeAll()
                if case .err(_, let message) = result {
                    self.lastError = message
                }
            }
        }
    }

    func joinNetwork() {
        let code = inviteCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty, !isBusy else { return }
        isBusy = true
        lastError = nil

        let host = hostnameInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? defaultDeviceName
            : hostnameInput.trimmingCharacters(in: .whitespacesAndNewlines)

        lifecycleQueue.async {
            let result = TunnetNative.shared.join(inviteCode: code, hostname: host)
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isBusy = false
                switch result {
                case .ok:
                    self.inviteCode = ""
                case .err(_, let message):
                    self.lastError = message
                }
            }
        }
    }

    func resetState() {
        guard !isBusy else { return }
        isBusy = true
        lastError = nil
        let url = stateDirectoryURL
        let deviceName = defaultDeviceName

        lifecycleQueue.async {
            _ = TunnetNative.shared.stop()
            try? FileManager.default.removeItem(at: url)
            let result = TunnetNative.shared.startMeshOnly(
                stateDir: url.path,
                deviceName: deviceName
            )
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isBusy = false
                self.peerPings.removeAll()
                switch result {
                case .ok:
                    self.isStarted = true
                case .err(_, let message):
                    self.isStarted = false
                    self.lastError = message
                }
            }
        }
    }

    func pingPeer(_ peer: AgentPeer) {
        let key = peer.endpointId
        peerPings[key] = .pinging

        pingQueue.async {
            let result = TunnetNative.shared.pingPeer(key)
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch result {
                case .ok(let outcome):
                    self.peerPings[key] = .ok(
                        latencyMs: outcome.latencyMs,
                        path: outcome.path
                    )
                case .err(_, let message):
                    self.peerPings[key] = .err(message)
                }
            }
        }
    }

    private func startMemoryPolling() {
        memoryBytes = MemoryMetrics.physFootprintBytes()
        memoryTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard !Task.isCancelled, let self else { break }
                self.memoryBytes = MemoryMetrics.physFootprintBytes()
            }
        }
    }
}
