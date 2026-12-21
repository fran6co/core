import SwiftUI
import TunnetKit
import UIKit

struct ContentView: View {
    @ObservedObject var viewModel: AgentViewModel
    @State private var confirmReset = false

    var body: some View {
        NavigationStack {
            List {
                statusSection
                joinSection
                peersSection
            }
            .navigationTitle("Tunnet Mesh Test")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    if viewModel.isStarted {
                        Button("Stop") {
                            viewModel.stopAgent()
                        }
                        .disabled(viewModel.isBusy)
                    } else {
                        Button("Start") {
                            viewModel.startAgent()
                        }
                        .disabled(viewModel.isBusy)
                    }
                }
            }
            .alert("Reset persisted state?", isPresented: $confirmReset) {
                Button("Reset", role: .destructive) {
                    viewModel.resetState()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This stops the agent and deletes local identity and network state.")
            }
        }
    }

    @ViewBuilder
    private var statusSection: some View {
        Section("Agent (Mesh-Only)") {
            LabeledContent("Lifecycle", value: viewModel.snapshot?.lifecycle.displayName ?? "Not started")
            LabeledContent("Mode", value: viewModel.snapshot?.mode.displayName ?? "Idle")
            LabeledContent("Data plane", value: dataPlaneLabel)
            LabeledContent("Hostname", value: viewModel.snapshot?.hostname.isEmpty == false ? viewModel.snapshot!.hostname : viewModel.defaultDeviceName)

            if let net = viewModel.snapshot?.networks.first {
                LabeledContent("Network", value: net.networkName)
                LabeledContent("Mesh IP", value: net.ip)
            } else {
                LabeledContent("Mesh IP", value: "Not joined")
            }

            if let endpointId = viewModel.snapshot?.endpointId, !endpointId.isEmpty {
                HStack {
                    Text("Endpoint ID")
                    Spacer()
                    Text(String(endpointId.prefix(16)) + "...")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Button("Copy") {
                        UIPasteboard.general.string = endpointId
                    }
                    .buttonStyle(.borderless)
                }
            }

            LabeledContent("Resident memory", value: MemoryMetrics.formatMegabytes(viewModel.memoryBytes))

            if let snapErr = viewModel.snapshot?.error {
                Text("Agent error: \(snapErr.message)")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            if let lastError = viewModel.lastError {
                Text(lastError)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            Button("Reset state", role: .destructive) {
                confirmReset = true
            }
            .disabled(viewModel.isBusy)
        }
    }

    @ViewBuilder
    private var joinSection: some View {
        Section("Join Network") {
            TextField("Hostname", text: $viewModel.hostnameInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            TextField("Paste invite code", text: $viewModel.inviteCode, axis: .vertical)
                .lineLimit(2...5)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(.system(.footnote, design: .monospaced))
            Button {
                viewModel.joinNetwork()
            } label: {
                HStack {
                    Text("Join")
                    if viewModel.isBusy {
                        Spacer()
                        ProgressView()
                    }
                }
            }
            .disabled(
                viewModel.isBusy
                    || !viewModel.isStarted
                    || viewModel.inviteCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            )
        }
    }

    @ViewBuilder
    private var peersSection: some View {
        let peers = viewModel.snapshot?.peers ?? []
        Section("Peers (\(peers.count))") {
            if peers.isEmpty {
                Text("No peers yet")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(peers) { peer in
                    PeerRow(
                        peer: peer,
                        pingState: viewModel.peerPings[peer.endpointId],
                        onPing: { viewModel.pingPeer(peer) }
                    )
                }
            }
        }
    }

    private var dataPlaneLabel: String {
        guard let dp = viewModel.snapshot?.dataPlane else { return "Off" }
        return dp == .down ? "Off (mesh-only)" : dp.displayName
    }
}

private struct PeerRow: View {
    let peer: AgentPeer
    let pingState: PeerPingState?
    let onPing: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(peer.hostname.isEmpty ? peer.ip : peer.hostname)
                        .font(.headline)
                    Text(peer.ip)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Ping", action: onPing)
                    .buttonStyle(.bordered)
                    .disabled(pingState == .pinging)
            }

            HStack(spacing: 8) {
                Text(stateText)
                    .font(.caption)
                    .foregroundStyle(peer.online == true ? .green : .secondary)
                if let path = peer.path, path != .unspecified {
                    Text("path: \(path.displayName)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let rtt = peer.latencyMs {
                    Text(String(format: "rtt: %.1f ms", rtt))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if let pingState {
                switch pingState {
                case .pinging:
                    HStack(spacing: 6) {
                        ProgressView()
                            .controlSize(.small)
                        Text("Pinging...")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                case .ok(let latencyMs, let path):
                    Text(String(format: "Ping: %.1f ms (%@)", latencyMs, path.displayName))
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.blue)
                case .err(let message):
                    Text("Ping failed: \(message)")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
        }
        .padding(.vertical, 2)
    }

    private var stateText: String {
        if let conn = peer.connState, conn != .unspecified {
            return conn.displayName
        }
        if let online = peer.online {
            return online ? "online" : "offline"
        }
        return "unknown"
    }
}
