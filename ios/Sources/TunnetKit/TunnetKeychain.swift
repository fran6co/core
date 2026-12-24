import CryptoKit
import Foundation
import Security

/// Outcome of a platform wrapping operation, mirroring `SealOp` on Android.
public struct SealOp: Equatable, Sendable {
    public let kind: Int32
    public let blob: Data
    public let message: String

    public init(kind: Int32, blob: Data = Data(), message: String = "") {
        self.kind = kind
        self.blob = blob
        self.message = message
    }
}

internal enum WrappingKeyError: Error {
    case keyUnavailable(OSStatus)
    case keyInvalidated(OSStatus)
    case operationFailed(OSStatus)
}

internal protocol WrappingKeyStore: Sendable {
    func existing() throws -> SymmetricKey?
    func getOrCreate() throws -> SymmetricKey
}

/// Keychain-backed AES-256 wrapping key storage.
///
/// Uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so the packet tunnel
/// extension can still unseal state while the device is locked after first unlock.
internal final class KeychainWrappingKeyStore: WrappingKeyStore, @unchecked Sendable {
    private let service: String
    private let account: String
    private let accessGroup: String?
    private let lock = NSLock()

    init(
        service: String = TunnetKeychain.service,
        account: String = TunnetKeychain.account,
        accessGroup: String? = nil
    ) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    func existing() throws -> SymmetricKey? {
        lock.lock()
        defer { lock.unlock() }
        return try readLocked()
    }

    func getOrCreate() throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }

        if let key = try readLocked() {
            return key
        }

        let newKey = SymmetricKey(size: .bits256)
        let keyData = newKey.withUnsafeBytes { Data($0) }

        var query = baseQuery()
        query[kSecValueData as String] = keyData
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecSuccess {
            return newKey
        }
        if status == errSecDuplicateItem {
            if let raced = try readLocked() {
                return raced
            }
        }
        throw mapStatus(status)
    }

    private func readLocked() throws -> SymmetricKey? {
        var query = baseQuery()
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw mapStatus(status)
        }
        guard let data = item as? Data, data.count == 32 else {
            throw WrappingKeyError.keyInvalidated(status)
        }
        return SymmetricKey(data: data)
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func mapStatus(_ status: OSStatus) -> WrappingKeyError {
        switch status {
        case errSecInteractionNotAllowed, errSecAuthFailed, errSecItemNotFound:
            return .keyUnavailable(status)
        case errSecDecode, errSecInvalidKeychain:
            return .keyInvalidated(status)
        default:
            return .operationFailed(status)
        }
    }
}

/// One device-bound AES-256-GCM wrapping key in the iOS Keychain.
///
/// Rust owns DEKs and identity files; this type only wraps and unwraps opaque
/// DEK bytes using `12-byte nonce || ciphertext || 16-byte tag`.
public final class TunnetKeychain: @unchecked Sendable {
    public static let service = "io.tunnet.wrap.v1"
    public static let account = "wrapping-key"

    public static let ok: Int32 = 0
    public static let keyUnavailable: Int32 = 1
    public static let keyInvalidated: Int32 = 2
    public static let ciphertextInvalid: Int32 = 3
    public static let decryptFailed: Int32 = 4
    public static let operationFailed: Int32 = 5
    public static let unsupported: Int32 = 6

    internal static let gcmNonceBytes = 12
    internal static let gcmTagBytes = 16

    private let store: WrappingKeyStore

    public convenience init(accessGroup: String? = nil) {
        self.init(store: KeychainWrappingKeyStore(accessGroup: accessGroup))
    }

    internal init(store: WrappingKeyStore) {
        self.store = store
    }

    public func wrap(_ plain: Data) -> SealOp {
        Self.wrapWith(store: store, plain: plain)
    }

    public func unwrap(_ wrapped: Data) -> SealOp {
        Self.unwrapWith(store: store, wrapped: wrapped)
    }

    internal static func wrapWith(store: WrappingKeyStore, plain: Data) -> SealOp {
        do {
            let key = try store.getOrCreate()
            let sealed = try AES.GCM.seal(plain, using: key)
            guard let combined = sealed.combined else {
                return SealOp(kind: operationFailed, message: "AES-GCM combined output unavailable")
            }
            return SealOp(kind: ok, blob: combined)
        } catch {
            return mapError(error)
        }
    }

    internal static func unwrapWith(store: WrappingKeyStore, wrapped: Data) -> SealOp {
        if wrapped.count < gcmNonceBytes + gcmTagBytes {
            return SealOp(kind: ciphertextInvalid, message: "wrapped DEK too short")
        }
        do {
            guard let key = try store.existing() else {
                return SealOp(kind: keyUnavailable, message: "wrapping key missing")
            }
            let box = try AES.GCM.SealedBox(combined: wrapped)
            let plain = try AES.GCM.open(box, using: key)
            return SealOp(kind: ok, blob: plain)
        } catch {
            return mapError(error)
        }
    }

    private static func mapError(_ error: Error) -> SealOp {
        if let keyError = error as? WrappingKeyError {
            switch keyError {
            case .keyUnavailable(let status):
                return SealOp(kind: keyUnavailable, message: "keychain unavailable (\(status))")
            case .keyInvalidated(let status):
                return SealOp(kind: keyInvalidated, message: "keychain key invalidated (\(status))")
            case .operationFailed(let status):
                return SealOp(kind: operationFailed, message: "keychain error (\(status))")
            }
        }
        if let cryptoError = error as? CryptoKitError {
            switch cryptoError {
            case .authenticationFailure:
                return SealOp(kind: decryptFailed, message: "AES-GCM authentication failed")
            case .incorrectParameterSize, .incorrectKeySize:
                return SealOp(kind: ciphertextInvalid, message: "invalid AES-GCM parameter size")
            default:
                return SealOp(kind: operationFailed, message: "\(cryptoError)")
            }
        }
        return SealOp(kind: operationFailed, message: "\(error)")
    }
}
