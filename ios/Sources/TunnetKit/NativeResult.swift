import Foundation

/// Mirrors `tunnet.agent.ErrorKind` in `proto/tunnet/agent.proto`.
///
/// Unknown future numeric values are preserved in `.unrecognized(Int32)` rather
/// than mapped onto an existing case.
public enum TunnetErrorKind: Equatable, Sendable {
    case unspecified
    case notJoined
    case alreadyJoined
    case invalidRequest
    case joinFailed
    case activateFailed
    case dataPlane
    case busy
    case stopped
    case failed
    case internalError
    case unrecognized(Int32)

    public init(rawValue: Int32) {
        switch rawValue {
        case 0: self = .unspecified
        case 1: self = .notJoined
        case 2: self = .alreadyJoined
        case 3: self = .invalidRequest
        case 4: self = .joinFailed
        case 5: self = .activateFailed
        case 6: self = .dataPlane
        case 7: self = .busy
        case 8: self = .stopped
        case 9: self = .failed
        case 10: self = .internalError
        default: self = .unrecognized(rawValue)
        }
    }

    public var rawValue: Int32 {
        switch self {
        case .unspecified: return 0
        case .notJoined: return 1
        case .alreadyJoined: return 2
        case .invalidRequest: return 3
        case .joinFailed: return 4
        case .activateFailed: return 5
        case .dataPlane: return 6
        case .busy: return 7
        case .stopped: return 8
        case .failed: return 9
        case .internalError: return 10
        case .unrecognized(let value): return value
        }
    }
}

/// Decoded command outcome from `tunnet_mobile_*`.
///
/// Branch on `kind`, never on `message`.
public enum NativeCommandResult: Equatable, Sendable {
    case ok
    case err(kind: TunnetErrorKind, message: String)
}

/// Protobuf3 wire decoder for `tunnet.agent.NativeResult`.
///
/// Field contract (`proto/tunnet/agent.proto`):
///   1: bool ok
///   2: ErrorKind kind (varint)
///   3: string message (length-delimited UTF-8)
public enum NativeResultWire {
    public static func decode(_ data: Data) -> NativeCommandResult {
        var ok = false
        var kindRaw: Int32 = 0
        var message = ""

        var cursor = ProtoCursor(data: data)
        do {
            while !cursor.isAtEnd {
                let tag = try cursor.readVarint()
                let fieldNumber = tag >> 3
                let wireType = tag & 0x07
                guard fieldNumber != 0 else {
                    throw ProtoDecodeError.invalidTag
                }

                switch (fieldNumber, wireType) {
                case (1, 0):
                    ok = try cursor.readVarint() != 0
                case (2, 0):
                    let raw = try cursor.readVarint()
                    kindRaw = Int32(truncatingIfNeeded: raw)
                case (3, 2):
                    let bytes = try cursor.readLengthDelimited()
                    guard let text = String(data: bytes, encoding: .utf8) else {
                        throw ProtoDecodeError.invalidUtf8
                    }
                    message = text
                default:
                    try cursor.skip(wireType: wireType)
                }
            }
        } catch {
            return .err(
                kind: .internalError,
                message: "could not parse agent response: \(error)"
            )
        }

        if ok {
            return .ok
        }
        return .err(kind: TunnetErrorKind(rawValue: kindRaw), message: message)
    }

    internal static func encode(ok: Bool, kindRaw: Int32 = 0, message: String = "") -> Data {
        var out = Data()
        if ok {
            out.append(0x08) // field 1, varint
            out.append(0x01)
        }
        if kindRaw != 0 {
            out.append(0x10) // field 2, varint
            appendVarint(UInt64(bitPattern: Int64(kindRaw)), to: &out)
        }
        if !message.isEmpty {
            let utf8 = Data(message.utf8)
            out.append(0x1A) // field 3, length-delimited
            appendVarint(UInt64(utf8.count), to: &out)
            out.append(utf8)
        }
        return out
    }

    private static func appendVarint(_ value: UInt64, to data: inout Data) {
        var v = value
        while v >= 0x80 {
            data.append(UInt8((v & 0x7F) | 0x80))
            v >>= 7
        }
        data.append(UInt8(v))
    }
}

internal enum ProtoDecodeError: Error {
    case truncated
    case varintOverflow
    case invalidTag
    case unsupportedWireType(UInt64)
    case invalidUtf8
}

internal struct ProtoCursor {
    private let bytes: [UInt8]
    private var offset: Int = 0

    init(data: Data) {
        self.bytes = Array(data)
    }

    var isAtEnd: Bool {
        offset >= bytes.count
    }

    mutating func readVarint() throws -> UInt64 {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while true {
            guard offset < bytes.count else {
                throw ProtoDecodeError.truncated
            }
            let byte = bytes[offset]
            offset += 1
            if shift == 63 && byte > 1 {
                throw ProtoDecodeError.varintOverflow
            }
            result |= UInt64(byte & 0x7F) << shift
            if (byte & 0x80) == 0 {
                return result
            }
            shift += 7
            if shift >= 64 {
                throw ProtoDecodeError.varintOverflow
            }
        }
    }

    mutating func readFixed64() throws -> UInt64 {
        guard 8 <= bytes.count - offset else {
            throw ProtoDecodeError.truncated
        }
        var bits: UInt64 = 0
        for i in 0..<8 {
            bits |= UInt64(bytes[offset + i]) << (UInt64(i) * 8)
        }
        offset += 8
        return bits
    }

    mutating func readDouble() throws -> Double {
        Double(bitPattern: try readFixed64())
    }

    mutating func readLengthDelimited() throws -> Data {
        let length = try readVarint()
        guard length <= UInt64(bytes.count - offset) else {
            throw ProtoDecodeError.truncated
        }
        let count = Int(length)
        let slice = Data(bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    mutating func readString() throws -> String {
        let data = try readLengthDelimited()
        guard let text = String(data: data, encoding: .utf8) else {
            throw ProtoDecodeError.invalidUtf8
        }
        return text
    }

    mutating func skip(wireType: UInt64) throws {
        switch wireType {
        case 0:
            _ = try readVarint()
        case 1:
            try advance(by: 8)
        case 2:
            _ = try readLengthDelimited()
        case 5:
            try advance(by: 4)
        default:
            throw ProtoDecodeError.unsupportedWireType(wireType)
        }
    }

    private mutating func advance(by count: Int) throws {
        guard count <= bytes.count - offset else {
            throw ProtoDecodeError.truncated
        }
        offset += count
    }
}
