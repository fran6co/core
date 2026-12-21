import Foundation
import NetworkExtension

public struct TunnelAddress: Equatable, Sendable {
    public let ip: String
    public let prefixLength: Int

    public init(ip: String, prefixLength: Int) {
        self.ip = ip
        self.prefixLength = prefixLength
    }

    public var subnetMask: String {
        VpnTunnelSpec.subnetMask(forPrefixLength: prefixLength)
    }
}

public struct TunnelRoute: Equatable, Sendable {
    public let network: String
    public let prefixLength: Int

    public init(network: String, prefixLength: Int) {
        self.network = network
        self.prefixLength = prefixLength
    }

    public var subnetMask: String {
        VpnTunnelSpec.subnetMask(forPrefixLength: prefixLength)
    }
}

/// Validated `NEPacketTunnelNetworkSettings` inputs.
///
/// Mirrors `VpnTunnelSpec.kt` on Android: the host applies this mechanically
/// and never invents mesh addresses or routes.
public enum VpnTunnelSpec: Equatable, Sendable {
    public struct Ready: Equatable, Sendable {
        public let addresses: [TunnelAddress]
        public let routes: [TunnelRoute]
        public let dns: [String]
        public let mtu: Int
        public let allowIpv6Passthrough: Bool
        public let inheritUnderlyingMetered: Bool

        public init(
            addresses: [TunnelAddress],
            routes: [TunnelRoute],
            dns: [String],
            mtu: Int,
            allowIpv6Passthrough: Bool,
            inheritUnderlyingMetered: Bool
        ) {
            self.addresses = addresses
            self.routes = routes
            self.dns = dns
            self.mtu = mtu
            self.allowIpv6Passthrough = allowIpv6Passthrough
            self.inheritUnderlyingMetered = inheritUnderlyingMetered
        }

        /// Build `NEPacketTunnelNetworkSettings` from this validated spec.
        public func makeNetworkSettings(
            tunnelRemoteAddress: String = "127.0.0.1",
            dnsMatchDomains: [String] = [""]
        ) -> NEPacketTunnelNetworkSettings {
            let settings = NEPacketTunnelNetworkSettings(
                tunnelRemoteAddress: tunnelRemoteAddress
            )
            settings.mtu = NSNumber(value: mtu)

            let ipv4 = NEIPv4Settings(
                addresses: addresses.map(\.ip),
                subnetMasks: addresses.map(\.subnetMask)
            )
            ipv4.includedRoutes = routes.map { route in
                NEIPv4Route(
                    destinationAddress: route.network,
                    subnetMask: route.subnetMask
                )
            }
            settings.ipv4Settings = ipv4

            // When allowIpv6Passthrough is true, leave ipv6Settings nil so
            // iOS keeps IPv6 traffic on the underlay.

            if !dns.isEmpty {
                let dnsSettings = NEDNSSettings(servers: dns)
                dnsSettings.matchDomains = dnsMatchDomains
                settings.dnsSettings = dnsSettings
            }

            return settings
        }
    }

    case ready(Ready)
    case invalid(String)

    public static func parse(
        addrs: [String],
        routes: [String],
        dns: [String],
        mtu: Int,
        allowIpv6Passthrough: Bool,
        inheritUnderlyingMetered: Bool
    ) -> VpnTunnelSpec {
        if addrs.isEmpty {
            return .invalid("no tunnel address supplied")
        }
        if routes.isEmpty {
            return .invalid("no routes supplied; refusing a tunnel that captures nothing")
        }
        if !(576...9000).contains(mtu) {
            return .invalid("mtu \(mtu) is outside 576..9000")
        }

        var addresses: [TunnelAddress] = []
        addresses.reserveCapacity(addrs.count)
        for addr in addrs {
            guard let ip = parseIpv4(addr) else {
                return .invalid("invalid tunnel address: \(addr)")
            }
            addresses.append(TunnelAddress(ip: ip, prefixLength: 32))
        }

        var parsedRoutes: [TunnelRoute] = []
        parsedRoutes.reserveCapacity(routes.count)
        for route in routes {
            guard let parsed = parseCidr(route) else {
                return .invalid("invalid route: \(route)")
            }
            parsedRoutes.append(parsed)
        }

        var servers: [String] = []
        servers.reserveCapacity(dns.count)
        for server in dns {
            guard let ip = parseIpv4(server) else {
                return .invalid("invalid dns server: \(server)")
            }
            servers.append(ip)
        }

        return .ready(
            Ready(
                addresses: addresses,
                routes: parsedRoutes,
                dns: servers,
                mtu: mtu,
                allowIpv6Passthrough: allowIpv6Passthrough,
                inheritUnderlyingMetered: inheritUnderlyingMetered
            )
        )
    }

    internal static func parseIpv4(_ text: String) -> String? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [Int] = []
        octets.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty, let value = Int(part), (0...255).contains(value) else {
                return nil
            }
            octets.append(value)
        }
        return octets.map(String.init).joined(separator: ".")
    }

    internal static func parseCidr(_ cidr: String) -> TunnelRoute? {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        guard let prefix = Int(parts[1]), (1...32).contains(prefix) else { return nil }
        guard let ip = parseIpv4(String(parts[0])) else { return nil }
        let octets = ip.split(separator: ".").compactMap { UInt32($0) }
        guard octets.count == 4 else { return nil }
        let value = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
        let mask: UInt32 = prefix == 32 ? 0xFFFF_FFFF : (0xFFFF_FFFF << (32 - prefix))
        let network = value & mask
        let text = "\((network >> 24) & 0xFF).\((network >> 16) & 0xFF)." +
            "\((network >> 8) & 0xFF).\(network & 0xFF)"
        return TunnelRoute(network: text, prefixLength: prefix)
    }

    internal static func subnetMask(forPrefixLength prefix: Int) -> String {
        let clamped = max(0, min(32, prefix))
        let mask: UInt32 = clamped == 0 ? 0 : (0xFFFF_FFFF << (32 - clamped))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF)." +
            "\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }
}
