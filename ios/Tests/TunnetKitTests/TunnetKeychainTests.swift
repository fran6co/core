import CryptoKit
import XCTest
@testable import TunnetKit

private final class MemoryKeyStore: WrappingKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    var key: SymmetricKey?

    init(key: SymmetricKey? = nil) {
        self.key = key
    }

    func existing() throws -> SymmetricKey? {
        lock.lock()
        defer { lock.unlock() }
        return key
    }

    func getOrCreate() throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }
        if let key {
            return key
        }
        let created = SymmetricKey(size: .bits256)
        self.key = created
        return created
    }
}

final class TunnetKeychainTests: XCTestCase {
    func testWrapAndUnwrapRoundtrip() {
        let store = MemoryKeyStore()
        let plain = Data("tunnet-dek-32-bytes-0123456789ab".utf8)

        let wrapped = TunnetKeychain.wrapWith(store: store, plain: plain)
        XCTAssertEqual(wrapped.kind, TunnetKeychain.ok)
        XCTAssertEqual(
            wrapped.blob.count,
            TunnetKeychain.gcmNonceBytes + plain.count + TunnetKeychain.gcmTagBytes
        )

        let unwrapped = TunnetKeychain.unwrapWith(store: store, wrapped: wrapped.blob)
        XCTAssertEqual(unwrapped.kind, TunnetKeychain.ok)
        XCTAssertEqual(unwrapped.blob, plain)
    }

    func testWrapUsesFreshNonceEachTime() {
        let store = MemoryKeyStore()
        let plain = Data([1, 2, 3, 4, 5, 6, 7, 8])

        let first = TunnetKeychain.wrapWith(store: store, plain: plain)
        let second = TunnetKeychain.wrapWith(store: store, plain: plain)
        XCTAssertEqual(first.kind, TunnetKeychain.ok)
        XCTAssertEqual(second.kind, TunnetKeychain.ok)
        XCTAssertNotEqual(first.blob, second.blob)
    }

    func testUnwrapRejectsShortCiphertext() {
        let store = MemoryKeyStore(key: SymmetricKey(size: .bits256))
        let op = TunnetKeychain.unwrapWith(store: store, wrapped: Data(repeating: 0, count: 10))
        XCTAssertEqual(op.kind, TunnetKeychain.ciphertextInvalid)
    }

    func testUnwrapReportsMissingKey() {
        let store = MemoryKeyStore(key: nil)
        let op = TunnetKeychain.unwrapWith(store: store, wrapped: Data(repeating: 0, count: 40))
        XCTAssertEqual(op.kind, TunnetKeychain.keyUnavailable)
    }

    func testUnwrapDetectsTamperedCiphertext() {
        let store = MemoryKeyStore()
        let wrapped = TunnetKeychain.wrapWith(store: store, plain: Data("secret".utf8))
        XCTAssertEqual(wrapped.kind, TunnetKeychain.ok)

        var tampered = wrapped.blob
        tampered[tampered.count - 1] ^= 0xFF
        let op = TunnetKeychain.unwrapWith(store: store, wrapped: tampered)
        XCTAssertEqual(op.kind, TunnetKeychain.decryptFailed)
    }

    func testUnwrapFailsWithWrongKey() {
        let writer = MemoryKeyStore(key: SymmetricKey(size: .bits256))
        let reader = MemoryKeyStore(key: SymmetricKey(size: .bits256))
        let wrapped = TunnetKeychain.wrapWith(store: writer, plain: Data("secret".utf8))
        XCTAssertEqual(wrapped.kind, TunnetKeychain.ok)

        let op = TunnetKeychain.unwrapWith(store: reader, wrapped: wrapped.blob)
        XCTAssertEqual(op.kind, TunnetKeychain.decryptFailed)
    }
}
