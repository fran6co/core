import Darwin
import Foundation

/// Locates the kernel `utun` socket owned by `NEPacketTunnelProvider` and
/// duplicates it for transfer to the Rust agent.
///
/// iOS does not expose the raw `utun` descriptor as public API on
/// `NEPacketTunnelFlow`. Like WireGuard's iOS app, we scan open file
/// descriptors for a peer socket connected to the `com.apple.net.utun_control`
/// kernel control domain (`AF_SYSTEM`), then `dup()` it so Rust can own and
/// close its copy without closing `NEPacketTunnelProvider`'s descriptor.
public enum UtunFileDescriptor {
    /// Darwin `AF_SYSTEM` (not exposed in the iOS SDK's public Darwin overlay).
    internal static let afSystem: UInt8 = 32
    /// Darwin `_IOWR('N', 3, struct ctl_info)` (`sizeof(ctl_info) == 100`).
    internal static let ctliocginfo: UInt = 0xC064_4E03
    internal static let utunControlName = "com.apple.net.utun_control"

    /// Binary-compatible layout of Darwin `struct ctl_info` (100 bytes).
    internal struct CtlInfo {
        var ctl_id: UInt32 = 0
        var ctl_name: (
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar
        ) = (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        )
    }

    /// Binary-compatible layout of Darwin `struct sockaddr_ctl` (32 bytes).
    internal struct SockaddrCtl {
        var sc_len: UInt8 = 0
        var sc_family: UInt8 = 0
        var ss_sysaddr: UInt16 = 0
        var sc_id: UInt32 = 0
        var sc_unit: UInt32 = 0
        var sc_reserved: (UInt32, UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0, 0)
    }

    /// Scan descriptors `0...maxFd` for the `utun` kernel control socket.
    public static func find(maxFd: Int32 = 1024) -> Int32? {
        var ctlInfo = CtlInfo()
        withUnsafeMutableBytes(of: &ctlInfo.ctl_name) { buffer in
            let utf8 = Array(utunControlName.utf8)
            for (index, byte) in utf8.enumerated() where index < buffer.count - 1 {
                buffer[index] = byte
            }
        }

        for fd: Int32 in 0...maxFd {
            var addr = SockaddrCtl()
            var len = socklen_t(MemoryLayout<SockaddrCtl>.size)
            let ret = withUnsafeMutablePointer(to: &addr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    getpeername(fd, saPtr, &len)
                }
            }
            if ret != 0 || addr.sc_family != afSystem {
                continue
            }
            if ctlInfo.ctl_id == 0 {
                let ioctlRet = withUnsafeMutablePointer(to: &ctlInfo) { infoPtr in
                    ioctl(fd, ctliocginfo, infoPtr)
                }
                if ioctlRet != 0 {
                    continue
                }
            }
            if addr.sc_id == ctlInfo.ctl_id {
                return fd
            }
        }
        return nil
    }

    /// Duplicate a descriptor with `FD_CLOEXEC` so Rust can own and close it
    /// independently of `NEPacketTunnelProvider`.
    public static func duplicateForAgent(_ fd: Int32) -> Int32? {
        let duplicated = dup(fd)
        guard duplicated >= 0 else {
            return nil
        }
        if fcntl(duplicated, F_SETFD, FD_CLOEXEC) < 0 {
            close(duplicated)
            return nil
        }
        return duplicated
    }

    /// Locate the active `utun` descriptor and return a duplicated copy owned
    /// by the caller.
    public static func findAndDuplicate(maxFd: Int32 = 1024) -> Int32? {
        guard let fd = find(maxFd: maxFd) else {
            return nil
        }
        return duplicateForAgent(fd)
    }
}
