// FrameTests.swift -- the Swift codec against the golden bytes Go writes.
//
// NEVER RUN: no Swift toolchain was available where this was written. Run
// with `swift test` in deploy/shims/macos.

import XCTest
@testable import DSSOneShimCore

/// Keep in step with goldenRequest in deploy/shims/shims_test.go.
let goldenRequest = VerdictRequest(
    id: 0x0102030405060708,
    pid: 4242,
    size: 123456789,
    sid: "S-1-5-21-1-2-3-1001",
    channel: "usb",
    operation: "write",
    user: "",
    process: "C:\\Windows\\explorer.exe",
    path: "E:\\payroll \u{20B9} Q3.xlsx",
    destKind: "removable",
    destVolume: "E:",
    destSerial: "0401abcd"
)

func goldenBytes(_ name: String, file: StaticString = #filePath, line: UInt = #line) throws -> [UInt8] {
    // Tests/DSSOneShimCoreTests/FrameTests.swift -> deploy/shims/testdata
    let url = URL(fileURLWithPath: "\(#filePath)")
        .deletingLastPathComponent() // DSSOneShimCoreTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // macos
        .deletingLastPathComponent() // shims
        .appendingPathComponent("testdata")
        .appendingPathComponent(name)
    let hex = try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    var out = [UInt8]()
    var i = hex.startIndex
    while i < hex.endIndex {
        let j = hex.index(i, offsetBy: 2)
        guard let b = UInt8(hex[i..<j], radix: 16) else {
            XCTFail("bad hex in \(name)", file: file, line: line)
            return []
        }
        out.append(b)
        i = j
    }
    return out
}

final class FrameTests: XCTestCase {
    func testRequestMatchesTheGoEncoder() throws {
        let want = try goldenBytes("request.hex")
        XCTAssertEqual(encodeRequest(goldenRequest), want)
    }

    func testGoldenDenyIsApplied() throws {
        let bytes = try goldenBytes("response_deny.hex")
        let r = decodeResponse(bytes)
        XCTAssertEqual(r, VerdictResponse(id: 0x0102030405060708, decision: DSVR.decisionDeny, reason: DSVR.reasonPolicyDeny))
        XCTAssertTrue(shouldDeny(r, expectedID: 0x0102030405060708))
    }

    func testEverythingElseAllows() throws {
        let good = try goldenBytes("response_deny.hex")
        let id: UInt64 = 0x0102030405060708

        XCTAssertFalse(shouldDeny(decodeResponse(Array(good.prefix(15))), expectedID: id), "short")
        XCTAssertFalse(shouldDeny(decodeResponse(good), expectedID: id + 1), "wrong id")
        XCTAssertFalse(shouldDeny(nil, expectedID: id), "no response")

        var bad = good
        bad[0] ^= 0xff
        XCTAssertNil(decodeResponse(bad), "bad magic")

        bad = good
        bad[4] = 2
        XCTAssertNil(decodeResponse(bad), "bad version")

        bad = good
        bad[6] = 7
        XCTAssertFalse(shouldDeny(decodeResponse(bad), expectedID: id), "unknown decision")

        bad = good
        bad[7] = 200
        XCTAssertTrue(shouldDeny(decodeResponse(bad), expectedID: id), "an unknown reason does not stop a deny")
    }

    func testOversizeFrameIsRefusedNotTruncated() {
        var r = goldenRequest
        r.path = String(repeating: "a", count: DSVR.maxFrameBytes)
        XCTAssertNil(encodeRequest(r))
    }
}

final class TimingTests: XCTestCase {
    func testBudget() {
        let s: UInt64 = 1_000_000_000
        XCTAssertNil(AskBudget.nanos(remaining: 0))
        XCTAssertNil(AskBudget.nanos(remaining: s), "nothing left after the margin")
        XCTAssertNil(AskBudget.nanos(remaining: s + 10_000_000), "less than the minimum")
        XCTAssertEqual(AskBudget.nanos(remaining: 3 * s), 2 * s)
        XCTAssertEqual(AskBudget.nanos(remaining: 60 * s), 5 * s, "capped at DSVR_SHIM_TIMEOUT_MS")
    }

    func testMachConversion() {
        XCTAssertEqual(machTicksToNanos(1000, numer: 1, denom: 1), 1000)
        XCTAssertEqual(machTicksToNanos(24_000_000, numer: 125, denom: 3), 1_000_000_000)
        XCTAssertEqual(machTicksToNanos(UInt64.max, numer: 125, denom: 3), UInt64.max, "saturates")
        XCTAssertEqual(nanosUntil(deadline: 10, now: 20, numer: 1, denom: 1), 0)
        XCTAssertEqual(nanosUntil(deadline: 30, now: 20, numer: 1, denom: 1), 10)
    }
}

final class VolumeTests: XCTestCase {
    func usb() -> DiskFacts { DiskFacts(isInternal: false, isRemovable: true, isEjectable: true, deviceProtocol: "USB") }
    func ssd() -> DiskFacts { DiskFacts(isInternal: true, isRemovable: false, isEjectable: false, deviceProtocol: "Apple Fabric") }

    func testClassify() {
        XCTAssertEqual(classify(VolumeFacts(fsType: "msdos", isLocal: true, isReadOnly: false, disk: usb())), .removable)
        XCTAssertEqual(classify(VolumeFacts(fsType: "apfs", isLocal: true, isReadOnly: false, disk: ssd())), .other)
        XCTAssertEqual(classify(VolumeFacts(fsType: "smbfs", isLocal: false, isReadOnly: false, disk: nil)), .network)
        XCTAssertEqual(classify(VolumeFacts(fsType: "msdos", isLocal: true, isReadOnly: true, disk: usb())), .other,
                       "read-only: nothing to gate")
        XCTAssertEqual(classify(VolumeFacts(fsType: "hfs", isLocal: true, isReadOnly: false,
                                            disk: DiskFacts(isInternal: false, isRemovable: false, isEjectable: true, deviceProtocol: "Disk Image"))),
                       .other, "a mounted image is not a device")
        XCTAssertEqual(classify(VolumeFacts(fsType: "devfs", isLocal: true, isReadOnly: false, disk: nil)), .other)
        XCTAssertEqual(classify(VolumeFacts(fsType: "autofs", isLocal: false, isReadOnly: false, disk: nil)), .other)
    }

    func testMountTable() {
        let t = MountTable(entries: [
            MountEntry(mountPoint: "/", kind: .other, serial: ""),
            MountEntry(mountPoint: "/Volumes/STICK", kind: .removable, serial: "0401"),
            MountEntry(mountPoint: "/Volumes/STICK/nested", kind: .network, serial: ""),
        ])
        XCTAssertEqual(t.lookup("/Volumes/STICK/a.txt")?.kind, .removable)
        XCTAssertEqual(t.lookup("/Volumes/STICK/nested/b")?.kind, .network)
        XCTAssertEqual(t.lookup("/Volumes/STICKY/c")?.mountPoint, "/", "a prefix that is not a path component does not match")
        XCTAssertTrue(t.isStale(for: "/Volumes/NEW/x", watchedPrefixes: ["/Volumes/"]))
        XCTAssertFalse(t.isStale(for: "/Volumes/STICK/x", watchedPrefixes: ["/Volumes/"]))
        XCTAssertFalse(t.isStale(for: "/Users/a/x", watchedPrefixes: ["/Volumes/"]))
    }
}

final class PendingTableTests: XCTestCase {
    func testDeliverWakesTheWaiter() {
        let t = PendingTable(capacity: 4)
        let id = t.reserve()!
        DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(20)) {
            t.deliver(VerdictResponse(id: id, decision: DSVR.decisionDeny, reason: DSVR.reasonPolicyDeny))
        }
        let r = t.wait(id, timeoutNanos: 2_000_000_000)
        XCTAssertTrue(shouldDeny(r, expectedID: id))
        XCTAssertEqual(t.count, 0)
    }

    func testTimeoutAllowsAndForgets() {
        let t = PendingTable(capacity: 4)
        let id = t.reserve()!
        XCTAssertNil(t.wait(id, timeoutNanos: 10_000_000))
        XCTAssertEqual(t.count, 0)
        t.deliver(VerdictResponse(id: id, decision: DSVR.decisionDeny, reason: 0)) // late: dropped
    }

    func testFullTableRefuses() {
        let t = PendingTable(capacity: 1)
        XCTAssertNotNil(t.reserve())
        XCTAssertNil(t.reserve())
    }

    func testFailAllReleasesEveryone() {
        let t = PendingTable(capacity: 4)
        let a = t.reserve()!, b = t.reserve()!
        DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(20)) { t.failAll() }
        XCTAssertNil(t.wait(a, timeoutNanos: 2_000_000_000))
        XCTAssertNil(t.wait(b, timeoutNanos: 10_000_000))
    }
}
