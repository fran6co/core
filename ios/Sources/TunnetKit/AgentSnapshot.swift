import Foundation

/// Mirrors `tunnet.agent.Lifecycle` in `proto/tunnet/agent.proto`.
public enum TunnetLifecycle: Equatable, Sendable {
    case unspecified
    case idle
    case joining
    case activating
    case running
    case stopping
    case failed
    case stopped
    case pendingApproval
    case unrecognized(Int32)

    public init(rawValue: Int32) {
        switch rawValue {
        case 0: self = .unspecified
        case 1: self = .idle
        case 2: self = .joining
        case 3: self = .activating
        case 4: self = .running
        case 5: self = .stopping
        case 6: self = .failed
        case 7: self = .stopped
        case 8: self = .pendingApproval
        default: self = .unrecognized(rawValue)
        }
    }

    public var displayName: String {
        switch self {
        case .unspecified: return "Unspecified"
        case .idle: return "Idle"
        case .joining: return "Joining"
        case .activating: return "Activating"
        case .running: return "Running"
        case .stopping: return "Stopping"
        case .failed: return "Failed"
        case .stopped: return "Stopped"
        case .pendingApproval: return "Pending approval"
        case .unrecognized(let v): return "Unknown(\(v))"
        }
    }
}

/// Mirrors `tunnet.agent.Mode` in `proto/tunnet/agent.proto`.
public enum TunnetMode: Equatable, Sendable {
    case unspecified
    case idle
    case direct
    case managed
    case unrecognized(Int32)

    public init(rawValue: Int32) {
        switch rawValue {
        case 0: self = .unspecified
        case 1: self = .idle
        case 2: self = .direct
        case 3: self = .managed
        default: self = .unrecognized(rawValue)
        }
    }

    public var displayName: String {
        switch self {
        case .unspecified: return "Unspecified"
        case .idle: return "Idle"
        case .direct: return "Direct"
        case .managed: return "Managed"
        case .unrecognized(let v): return "Unknown(\(v))"
        }
    }
}

/// Mirrors `tunnet.agent.DataPlane` in `proto/tunnet/agent.proto`.
public enum TunnetDataPlane: Equatable, Sendable {
    case unspecified
    case down
    case up
    case unrecognized(Int32)

    public init(rawValue: Int32) {
        switch rawValue {
        case 0: self = .unspecified
        case 1: self = .down
        case 2: self = .up
        default: self = .unrecognized(rawValue)
        }
    }

    public var displayName: String {
        switch self {
        case .unspecified: return "Unspecified"
        case .down: return "Off"
        case .up: return "Up"
        case .unrecognized(let v): return "Unknown(\(v))"
        }
    }
}

/// Mirrors `tunnet.agent.Role` in `proto/tunnet/agent.proto`.
public enum TunnetRole: Equatable, Sendable {
    case unspecified
    case coordinator
    case member
    case managed
    case unrecognized(Int32)

    public init(rawValue: Int32) {
        switch rawValue {
        case 0: self = .unspecified
        case 1: self = .coordinator
        case 2: self = .member
        case 3: self = .managed
        default: self = .unrecognized(rawValue)
        }
    }
}

/// Mirrors `tunnet.agent.PeerPath` in `proto/tunnet/agent.proto`.
public enum TunnetPeerPath: Equatable, Sendable {
    case unspecified
    case direct
    case relay
    case unrecognized(Int32)

    public init(rawValue: Int32) {
        switch rawValue {
        case 0: self = .unspecified
        case 1: self = .direct
        case 2: self = .relay
        default: self = .unrecognized(rawValue)
        }
    }

    public var displayName: String {
        switch self {
        case .unspecified: return "unknown"
        case .direct: return "direct"
        case .relay: return "relay"
        case .unrecognized(let v): return "unknown(\(v))"
        }
    }
}

/// Mirrors `tunnet.agent.PeerConn` in `proto/tunnet/agent.proto`.
public enum TunnetPeerConn: Equatable, Sendable {
    case unspecified
    case connected
    case dialing
    case idle
    case backoff
    case blocked
    case rejected
    case unrecognized(Int32)

    public init(rawValue: Int32) {
        switch rawValue {
        case 0: self = .unspecified
        case 1: self = .connected
        case 2: self = .dialing
        case 3: self = .idle
        case 4: self = .backoff
        case 5: self = .blocked
        case 6: self = .rejected
        default: self = .unrecognized(rawValue)
        }
    }

    public var displayName: String {
        switch self {
        case .unspecified: return "unknown"
        case .connected: return "connected"
        case .dialing: return "dialing"
        case .idle: return "idle"
        case .backoff: return "backoff"
        case .blocked: return "blocked"
        case .rejected: return "rejected"
        case .unrecognized(let v): return "unknown(\(v))"
        }
    }
}

public struct AgentSnapshotError: Equatable, Sendable {
    public let kind: TunnetErrorKind
    public let message: String

    public init(kind: TunnetErrorKind, message: String) {
        self.kind = kind
        self.message = message
    }
}

public struct AgentNetwork: Equatable, Sendable, Identifiable {
    public var id: String { networkId }
    public let networkId: String
    public let networkName: String
    public let ip: String
    public let mode: TunnetMode
    public let role: TunnetRole
    public let peersTotal: UInt32
    public let peersOnline: UInt32
}

public struct AgentPeer: Equatable, Sendable, Identifiable {
    public var id: String { "\(networkId):\(endpointId)" }
    public let networkId: String
    public let ip: String
    public let hostname: String
    public let endpointId: String
    public let tags: [String]
    public let online: Bool?
    public let latencyMs: Double?
    public let connState: TunnetPeerConn?
    public let path: TunnetPeerPath?
    public let bytesIn: UInt64?
    public let bytesOut: UInt64?
    public let lastSeenSecsAgo: UInt64?
    public let keepAlive: Bool?
    public let sshHostKey: String?
}

public struct AgentSnapshot: Equatable, Sendable {
    public let lifecycle: TunnetLifecycle
    public let mode: TunnetMode
    public let endpointId: String
    public let hostname: String
    public let dataPlane: TunnetDataPlane
    public let uptimeSecs: UInt64
    public let networks: [AgentNetwork]
    public let peers: [AgentPeer]
    public let error: AgentSnapshotError?
}

/// Zero-dependency protobuf3 wire decoder for `tunnet.agent.Snapshot`.
///
/// Reuses `ProtoCursor` from `NativeResult.swift` so `TunnetKit` stays free of
/// external SwiftPM dependencies while exposing typed snapshot data to apps.
public enum AgentSnapshotWire {
    public static func decode(_ data: Data) throws -> AgentSnapshot {
        var lifecycleRaw: Int32 = 0
        var modeRaw: Int32 = 0
        var endpointId = ""
        var hostname = ""
        var dataPlaneRaw: Int32 = 0
        var uptimeSecs: UInt64 = 0
        var networks: [AgentNetwork] = []
        var peers: [AgentPeer] = []
        var error: AgentSnapshotError?

        var cursor = ProtoCursor(data: data)
        while !cursor.isAtEnd {
            let tag = try cursor.readVarint()
            let fieldNumber = tag >> 3
            let wireType = tag & 0x07
            guard fieldNumber != 0 else {
                throw ProtoDecodeError.invalidTag
            }

            switch (fieldNumber, wireType) {
            case (1, 0):
                lifecycleRaw = Int32(truncatingIfNeeded: try cursor.readVarint())
            case (2, 0):
                modeRaw = Int32(truncatingIfNeeded: try cursor.readVarint())
            case (3, 2):
                endpointId = try cursor.readString()
            case (4, 2):
                hostname = try cursor.readString()
            case (5, 0):
                dataPlaneRaw = Int32(truncatingIfNeeded: try cursor.readVarint())
            case (6, 0):
                uptimeSecs = try cursor.readVarint()
            case (7, 2):
                let sub = try cursor.readLengthDelimited()
                networks.append(try decodeNetwork(sub))
            case (8, 2):
                let sub = try cursor.readLengthDelimited()
                peers.append(try decodePeer(sub))
            case (9, 2):
                let sub = try cursor.readLengthDelimited()
                error = try decodeError(sub)
            default:
                try cursor.skip(wireType: wireType)
            }
        }

        return AgentSnapshot(
            lifecycle: TunnetLifecycle(rawValue: lifecycleRaw),
            mode: TunnetMode(rawValue: modeRaw),
            endpointId: endpointId,
            hostname: hostname,
            dataPlane: TunnetDataPlane(rawValue: dataPlaneRaw),
            uptimeSecs: uptimeSecs,
            networks: networks,
            peers: peers,
            error: error
        )
    }

    private static func decodeError(_ data: Data) throws -> AgentSnapshotError {
        var kindRaw: Int32 = 0
        var message = ""
        var cursor = ProtoCursor(data: data)
        while !cursor.isAtEnd {
            let tag = try cursor.readVarint()
            let fieldNumber = tag >> 3
            let wireType = tag & 0x07
            guard fieldNumber != 0 else { throw ProtoDecodeError.invalidTag }
            switch (fieldNumber, wireType) {
            case (1, 0):
                kindRaw = Int32(truncatingIfNeeded: try cursor.readVarint())
            case (2, 2):
                message = try cursor.readString()
            default:
                try cursor.skip(wireType: wireType)
            }
        }
        return AgentSnapshotError(kind: TunnetErrorKind(rawValue: kindRaw), message: message)
    }

    private static func decodeNetwork(_ data: Data) throws -> AgentNetwork {
        var networkId = ""
        var networkName = ""
        var ip = ""
        var modeRaw: Int32 = 0
        var roleRaw: Int32 = 0
        var peersTotal: UInt32 = 0
        var peersOnline: UInt32 = 0

        var cursor = ProtoCursor(data: data)
        while !cursor.isAtEnd {
            let tag = try cursor.readVarint()
            let fieldNumber = tag >> 3
            let wireType = tag & 0x07
            guard fieldNumber != 0 else { throw ProtoDecodeError.invalidTag }
            switch (fieldNumber, wireType) {
            case (1, 2):
                networkId = try cursor.readString()
            case (2, 2):
                networkName = try cursor.readString()
            case (3, 2):
                ip = try cursor.readString()
            case (4, 0):
                modeRaw = Int32(truncatingIfNeeded: try cursor.readVarint())
            case (5, 0):
                roleRaw = Int32(truncatingIfNeeded: try cursor.readVarint())
            case (6, 0):
                peersTotal = UInt32(truncatingIfNeeded: try cursor.readVarint())
            case (7, 0):
                peersOnline = UInt32(truncatingIfNeeded: try cursor.readVarint())
            default:
                try cursor.skip(wireType: wireType)
            }
        }

        return AgentNetwork(
            networkId: networkId,
            networkName: networkName,
            ip: ip,
            mode: TunnetMode(rawValue: modeRaw),
            role: TunnetRole(rawValue: roleRaw),
            peersTotal: peersTotal,
            peersOnline: peersOnline
        )
    }

    private static func decodePeer(_ data: Data) throws -> AgentPeer {
        var networkId = ""
        var ip = ""
        var hostname = ""
        var endpointId = ""
        var tags: [String] = []
        var online: Bool?
        var latencyMs: Double?
        var connState: TunnetPeerConn?
        var path: TunnetPeerPath?
        var bytesIn: UInt64?
        var bytesOut: UInt64?
        var lastSeenSecsAgo: UInt64?
        var keepAlive: Bool?
        var sshHostKey: String?

        var cursor = ProtoCursor(data: data)
        while !cursor.isAtEnd {
            let tag = try cursor.readVarint()
            let fieldNumber = tag >> 3
            let wireType = tag & 0x07
            guard fieldNumber != 0 else { throw ProtoDecodeError.invalidTag }
            switch (fieldNumber, wireType) {
            case (1, 2):
                networkId = try cursor.readString()
            case (2, 2):
                ip = try cursor.readString()
            case (3, 2):
                hostname = try cursor.readString()
            case (4, 2):
                endpointId = try cursor.readString()
            case (5, 2):
                tags.append(try cursor.readString())
            case (6, 0):
                online = try cursor.readVarint() != 0
            case (7, 1):
                latencyMs = try cursor.readDouble()
            case (8, 0):
                connState = TunnetPeerConn(rawValue: Int32(truncatingIfNeeded: try cursor.readVarint()))
            case (9, 0):
                path = TunnetPeerPath(rawValue: Int32(truncatingIfNeeded: try cursor.readVarint()))
            case (10, 0):
                bytesIn = try cursor.readVarint()
            case (11, 0):
                bytesOut = try cursor.readVarint()
            case (12, 0):
                lastSeenSecsAgo = try cursor.readVarint()
            case (13, 0):
                keepAlive = try cursor.readVarint() != 0
            case (14, 2):
                sshHostKey = try cursor.readString()
            default:
                try cursor.skip(wireType: wireType)
            }
        }

        return AgentPeer(
            networkId: networkId,
            ip: ip,
            hostname: hostname,
            endpointId: endpointId,
            tags: tags,
            online: online,
            latencyMs: latencyMs,
            connState: connState,
            path: path,
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            lastSeenSecsAgo: lastSeenSecsAgo,
            keepAlive: keepAlive,
            sshHostKey: sshHostKey
        )
    }
}
