import Darwin
import XCTest
@testable import TunnetKit

final class UtunFileDescriptorTests: XCTestCase {
    func testDarwinControlStructLayoutsMatchKernelAbi() {
        // Darwin <sys/kern_control.h>:
        //   struct ctl_info { u_int32_t ctl_id; char ctl_name[96]; }; -> 100 bytes
        //   struct sockaddr_ctl { u_char sc_len; u_char sc_family; u_int16_t ss_sysaddr;
        //                         u_int32_t sc_id; u_int32_t sc_unit; u_int32_t sc_reserved[5]; }; -> 32 bytes
        XCTAssertEqual(MemoryLayout<UtunFileDescriptor.CtlInfo>.size, 100)
        XCTAssertEqual(MemoryLayout<UtunFileDescriptor.SockaddrCtl>.size, 32)
    }

    func testDuplicateForAgentYieldsIndependentCloexecDescriptor() {
        var fds: [Int32] = [-1, -1]
        XCTAssertEqual(pipe(&fds), 0)
        defer {
            if fds[0] >= 0 { close(fds[0]) }
            if fds[1] >= 0 { close(fds[1]) }
        }

        guard let duplicated = UtunFileDescriptor.duplicateForAgent(fds[0]) else {
            XCTFail("duplicateForAgent returned nil")
            return
        }
        XCTAssertNotEqual(duplicated, fds[0])
        XCTAssertGreaterThanOrEqual(duplicated, 0)

        let flags = fcntl(duplicated, F_GETFD)
        XCTAssertNotEqual(flags & FD_CLOEXEC, 0)

        // Closing the duplicated descriptor must not close the original.
        XCTAssertEqual(close(duplicated), 0)
        XCTAssertGreaterThanOrEqual(fcntl(fds[0], F_GETFD), 0)
    }
}
