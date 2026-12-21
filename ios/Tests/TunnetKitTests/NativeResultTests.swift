import XCTest
@testable import TunnetKit

final class NativeResultTests: XCTestCase {
    func testSuccessDecodesToOk() {
        let bytes = NativeResultWire.encode(ok: true)
        XCTAssertEqual(NativeResultWire.decode(bytes), .ok)
    }

    func testFailureBranchesOnKindNotMessage() {
        let bytes = NativeResultWire.encode(
            ok: false,
            kindRaw: TunnetErrorKind.invalidRequest.rawValue,
            message: "invite code is empty"
        )
        XCTAssertEqual(
            NativeResultWire.decode(bytes),
            .err(kind: .invalidRequest, message: "invite code is empty")
        )
    }

    func testUnknownKindIsPreservedAsUnrecognized() {
        let bytes = NativeResultWire.encode(
            ok: false,
            kindRaw: 99,
            message: "display only"
        )
        let decoded = NativeResultWire.decode(bytes)
        XCTAssertEqual(decoded, .err(kind: .unrecognized(99), message: "display only"))
        if case .err(let kind, _) = decoded {
            XCTAssertEqual(kind.rawValue, 99)
        } else {
            XCTFail("expected .err")
        }
    }

    func testUnknownFieldsAreSkipped() {
        var bytes = NativeResultWire.encode(
            ok: false,
            kindRaw: TunnetErrorKind.busy.rawValue,
            message: "still running"
        )
        // Field 9, varint (wire type 0): tag = (9 << 3) | 0 = 0x48, value = 42
        bytes.append(contentsOf: [0x48, 42])
        // Field 10, 64-bit (wire type 1): tag = (10 << 3) | 1 = 0x51, 8 bytes
        bytes.append(contentsOf: [0x51, 1, 2, 3, 4, 5, 6, 7, 8])
        // Field 11, length-delimited (wire type 2): tag = (11 << 3) | 2 = 0x5A, len 2
        bytes.append(contentsOf: [0x5A, 2, 0xAA, 0xBB])
        // Field 12, 32-bit (wire type 5): tag = (12 << 3) | 5 = 0x65, 4 bytes
        bytes.append(contentsOf: [0x65, 1, 2, 3, 4])

        XCTAssertEqual(
            NativeResultWire.decode(bytes),
            .err(kind: .busy, message: "still running")
        )
    }

    func testMalformedWireBytesYieldInternalError() {
        // Field 3 (length-delimited) claiming 20 bytes with only 2 present.
        let truncated = Data([0x1A, 20, 0x61, 0x62])
        if case .err(let kind, let message) = NativeResultWire.decode(truncated) {
            XCTAssertEqual(kind, .internalError)
            XCTAssertTrue(message.contains("could not parse agent response"))
        } else {
            XCTFail("expected internalError for truncated protobuf")
        }
    }

    func testEmptyMessageDecodesToUnspecifiedError() {
        XCTAssertEqual(
            NativeResultWire.decode(Data()),
            .err(kind: .unspecified, message: "")
        )
    }
}
