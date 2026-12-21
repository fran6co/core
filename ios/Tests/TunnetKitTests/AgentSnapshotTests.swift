import XCTest
@testable import TunnetKit

final class AgentSnapshotTests: XCTestCase {
    func testDecodesFullSnapshotWithNetworkPeerAndError() throws {
        var net = Data()
        appendString(field: 1, "net-1", to: &net)
        appendString(field: 2, "lab", to: &net)
        appendString(field: 3, "10.0.0.1", to: &net)
        appendVarint(field: 4, 2, to: &net) // direct
        appendVarint(field: 5, 2, to: &net) // member
        appendVarint(field: 6, 3, to: &net) // peers_total
        appendVarint(field: 7, 2, to: &net) // peers_online

        var peer = Data()
        appendString(field: 1, "net-1", to: &peer)
        appendString(field: 2, "10.0.0.2", to: &peer)
        appendString(field: 3, "box", to: &peer)
        appendString(field: 4, "abcdef", to: &peer)
        appendString(field: 5, "tag:dev", to: &peer)
        appendVarint(field: 6, 1, to: &peer) // online = true
        appendDouble(field: 7, 14.25, to: &peer) // latency_ms
        appendVarint(field: 8, 1, to: &peer) // connected
        appendVarint(field: 9, 1, to: &peer) // direct
        appendVarint(field: 10, 100, to: &peer)
        appendVarint(field: 11, 200, to: &peer)
        appendVarint(field: 12, 5, to: &peer)
        appendVarint(field: 13, 1, to: &peer)

        var err = Data()
        appendVarint(field: 1, 6, to: &err) // data_plane
        appendString(field: 2, "off", to: &err)

        var snap = Data()
        appendVarint(field: 1, 4, to: &snap) // running
        appendVarint(field: 2, 2, to: &snap) // direct
        appendString(field: 3, "self-id", to: &snap)
        appendString(field: 4, "iphone", to: &snap)
        appendVarint(field: 5, 1, to: &snap) // down
        appendVarint(field: 6, 42, to: &snap) // uptime
        appendMessage(field: 7, net, to: &snap)
        appendMessage(field: 8, peer, to: &snap)
        appendMessage(field: 9, err, to: &snap)

        let decoded = try AgentSnapshotWire.decode(snap)
        XCTAssertEqual(decoded.lifecycle, .running)
        XCTAssertEqual(decoded.mode, .direct)
        XCTAssertEqual(decoded.endpointId, "self-id")
        XCTAssertEqual(decoded.hostname, "iphone")
        XCTAssertEqual(decoded.dataPlane, .down)
        XCTAssertEqual(decoded.uptimeSecs, 42)
        XCTAssertEqual(decoded.networks.count, 1)
        XCTAssertEqual(decoded.networks[0].ip, "10.0.0.1")
        XCTAssertEqual(decoded.networks[0].role, .member)
        XCTAssertEqual(decoded.peers.count, 1)
        XCTAssertEqual(decoded.peers[0].hostname, "box")
        XCTAssertEqual(decoded.peers[0].online, true)
        XCTAssertEqual(decoded.peers[0].latencyMs, 14.25)
        XCTAssertEqual(decoded.peers[0].connState, .connected)
        XCTAssertEqual(decoded.peers[0].path, .direct)
        XCTAssertEqual(decoded.peers[0].tags, ["tag:dev"])
        XCTAssertEqual(decoded.error, AgentSnapshotError(kind: .dataPlane, message: "off"))
    }

    func testUnknownEnumValuesPreserved() throws {
        var snap = Data()
        appendVarint(field: 1, 99, to: &snap)
        appendVarint(field: 5, 77, to: &snap)

        let decoded = try AgentSnapshotWire.decode(snap)
        XCTAssertEqual(decoded.lifecycle, .unrecognized(99))
        XCTAssertEqual(decoded.dataPlane, .unrecognized(77))
    }

    func testTruncatedSnapshotThrows() {
        let truncated = Data([0x1A, 10, 0x61, 0x62])
        XCTAssertThrowsError(try AgentSnapshotWire.decode(truncated))
    }

    private func appendVarint(field: UInt64, _ value: UInt64, to data: inout Data) {
        appendRawVarint((field << 3) | 0, to: &data)
        appendRawVarint(value, to: &data)
    }

    private func appendDouble(field: UInt64, _ value: Double, to data: inout Data) {
        appendRawVarint((field << 3) | 1, to: &data)
        var bits = value.bitPattern.littleEndian
        withUnsafeBytes(of: &bits) { data.append(contentsOf: $0) }
    }

    private func appendString(field: UInt64, _ value: String, to data: inout Data) {
        appendMessage(field: field, Data(value.utf8), to: &data)
    }

    private func appendMessage(field: UInt64, _ payload: Data, to data: inout Data) {
        appendRawVarint((field << 3) | 2, to: &data)
        appendRawVarint(UInt64(payload.count), to: &data)
        data.append(payload)
    }

    private func appendRawVarint(_ value: UInt64, to data: inout Data) {
        var v = value
        while v >= 0x80 {
            data.append(UInt8((v & 0x7F) | 0x80))
            v >>= 7
        }
        data.append(UInt8(v))
    }
}
