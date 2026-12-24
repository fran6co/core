import NetworkExtension
import XCTest
@testable import TunnetKit

final class VpnTunnelSpecTests: XCTestCase {
    private func parse(
        addrs: [String],
        routes: [String],
        dns: [String] = [],
        mtu: Int = 1280,
        allowIpv6Passthrough: Bool = true,
        inheritUnderlyingMetered: Bool = true
    ) -> VpnTunnelSpec {
        VpnTunnelSpec.parse(
            addrs: addrs,
            routes: routes,
            dns: dns,
            mtu: mtu,
            allowIpv6Passthrough: allowIpv6Passthrough,
            inheritUnderlyingMetered: inheritUnderlyingMetered
        )
    }

    func testValidRequestIsAppliedMechanically() {
        let spec = parse(addrs: ["10.1.2.3"], routes: ["10.1.0.0/16"])
        guard case .ready(let ready) = spec else {
            XCTFail("expected ready spec, got \(spec)")
            return
        }
        XCTAssertEqual(ready.addresses, [TunnelAddress(ip: "10.1.2.3", prefixLength: 32)])
        XCTAssertEqual(ready.routes, [TunnelRoute(network: "10.1.0.0", prefixLength: 16)])
        XCTAssertTrue(ready.dns.isEmpty)
        XCTAssertEqual(ready.mtu, 1280)
        XCTAssertTrue(ready.allowIpv6Passthrough)
        XCTAssertTrue(ready.inheritUnderlyingMetered)
    }

    func testHostBitsInRouteAreNormalized() {
        let spec = parse(addrs: ["10.9.0.1"], routes: ["10.9.4.5/16"])
        guard case .ready(let ready) = spec else {
            XCTFail("expected ready spec")
            return
        }
        XCTAssertEqual(ready.routes, [TunnelRoute(network: "10.9.0.0", prefixLength: 16)])
    }

    func testEmptyAddressesAreRejected() {
        if case .invalid = parse(addrs: [], routes: ["10.1.0.0/16"]) {
            // expected
        } else {
            XCTFail("expected invalid")
        }
    }

    func testEmptyRoutesAreRejected() {
        if case .invalid = parse(addrs: ["10.1.2.3"], routes: []) {
            // expected
        } else {
            XCTFail("expected invalid")
        }
    }

    func testUnparseableRouteFailsWholeRequest() {
        if case .invalid = parse(addrs: ["10.1.2.3"], routes: ["10.1.0.0/16", "not-a-cidr"]) {
            // expected
        } else {
            XCTFail("expected invalid")
        }
    }

    func testInvalidAddressFails() {
        if case .invalid = parse(addrs: ["fe80::1"], routes: ["10.1.0.0/16"]) {
            // expected
        } else {
            XCTFail("expected invalid")
        }
    }

    func testInvalidMtuFails() {
        if case .invalid = parse(addrs: ["10.1.2.3"], routes: ["10.1.0.0/16"], mtu: 0) {
            // expected
        } else {
            XCTFail("expected invalid")
        }
    }

    func testDefaultRouteIsRejected() {
        if case .invalid = parse(addrs: ["10.1.2.3"], routes: ["0.0.0.0/0"]) {
            // expected
        } else {
            XCTFail("expected invalid")
        }
    }

    func testInvalidDnsServerFailsWholeRequest() {
        if case .invalid = parse(
            addrs: ["10.1.2.3"],
            routes: ["10.1.0.0/16"],
            dns: ["not-an-ip"]
        ) {
            // expected
        } else {
            XCTFail("expected invalid")
        }
    }

    func testMakeNetworkSettingsPopulatesIPv4RoutesAndDns() {
        let spec = parse(
            addrs: ["10.38.150.60"],
            routes: ["10.38.0.0/16", "192.0.2.53/32"],
            dns: ["192.0.2.53"],
            mtu: 1280
        )
        guard case .ready(let ready) = spec else {
            XCTFail("expected ready spec")
            return
        }

        let settings = ready.makeNetworkSettings()
        XCTAssertEqual(settings.mtu, NSNumber(value: 1280))
        XCTAssertNil(settings.ipv6Settings)

        guard let ipv4 = settings.ipv4Settings else {
            XCTFail("expected ipv4Settings")
            return
        }
        XCTAssertEqual(ipv4.addresses, ["10.38.150.60"])
        XCTAssertEqual(ipv4.subnetMasks, ["255.255.255.255"])

        let included = ipv4.includedRoutes ?? []
        XCTAssertEqual(included.count, 2)
        XCTAssertEqual(included[0].destinationAddress, "10.38.0.0")
        XCTAssertEqual(included[0].destinationSubnetMask, "255.255.0.0")
        XCTAssertEqual(included[1].destinationAddress, "192.0.2.53")
        XCTAssertEqual(included[1].destinationSubnetMask, "255.255.255.255")

        guard let dns = settings.dnsSettings else {
            XCTFail("expected dnsSettings")
            return
        }
        XCTAssertEqual(dns.servers, ["192.0.2.53"])
        XCTAssertEqual(dns.matchDomains, [""])
    }

    func testMakeNetworkSettingsOmitsDnsWhenEmpty() {
        let spec = parse(addrs: ["10.1.2.3"], routes: ["10.1.0.0/16"], dns: [])
        guard case .ready(let ready) = spec else {
            XCTFail("expected ready spec")
            return
        }
        let settings = ready.makeNetworkSettings()
        XCTAssertNil(settings.dnsSettings)
    }

    func testSubnetMaskConversion() {
        XCTAssertEqual(VpnTunnelSpec.subnetMask(forPrefixLength: 32), "255.255.255.255")
        XCTAssertEqual(VpnTunnelSpec.subnetMask(forPrefixLength: 24), "255.255.255.0")
        XCTAssertEqual(VpnTunnelSpec.subnetMask(forPrefixLength: 16), "255.255.0.0")
        XCTAssertEqual(VpnTunnelSpec.subnetMask(forPrefixLength: 8), "255.0.0.0")
        XCTAssertEqual(VpnTunnelSpec.subnetMask(forPrefixLength: 1), "128.0.0.0")
    }
}
