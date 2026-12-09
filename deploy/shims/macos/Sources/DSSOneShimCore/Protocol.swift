// Protocol.swift -- the DSVR wire format, in Swift.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER RUN. No Swift toolchain was available
// where this was written. `swift test` in deploy/shims/macos runs the tests
// beside it against the same golden bytes the Go encoder and the C driver
// codec are checked against (deploy/shims/testdata).
//
// Mirror of internal/agent/verdict/protocol.go and
// deploy/shims/include/dssone_verdict.h. The `public static let` lines in
// `DSVR` are parsed by internal/agent/verdict/swift_protocol_test.go, which
// fails when they drift from protocol.go. Edit them together.
//
// Pure Foundation: no Endpoint Security, no sockets, so it builds and tests
// on any machine with a Swift toolchain.

import Foundation

public enum DSVR {
    public static let magic: UInt32 = 0x44535652
    public static let version: UInt16 = 1
    public static let maxFrameBytes: Int = 131072
    public static let requestHeaderBytes: Int = 36
    public static let responseBytes: Int = 16
    public static let shimTimeoutMs: Int = 5000

    public static let decisionAllow: UInt8 = 0
    public static let decisionDeny: UInt8 = 1

    public static let reasonPolicyAllow: UInt8 = 0
    public static let reasonPolicyDeny: UInt8 = 1
    public static let reasonTimeout: UInt8 = 2
    public static let reasonUnavailable: UInt8 = 3
    public static let reasonSuppressed: UInt8 = 4
    public static let reasonFailClosed: UInt8 = 5
}

/// One operation the extension is holding, as the agent will see it.
///
/// The string fields are in wire order (DSVR_STR_*). `sid` carries the
/// process's effective uid as a decimal string, the convention the Linux
/// enforcer uses; the agent fills `user` from it.
public struct VerdictRequest: Equatable {
    public var id: UInt64
    public var pid: UInt32
    public var size: Int64
    public var sid: String
    public var channel: String
    public var operation: String
    public var user: String
    public var process: String
    public var path: String
    public var destKind: String
    public var destVolume: String
    public var destSerial: String

    public init(id: UInt64 = 0, pid: UInt32 = 0, size: Int64 = 0,
                sid: String = "", channel: String = "", operation: String = "",
                user: String = "", process: String = "", path: String = "",
                destKind: String = "", destVolume: String = "", destSerial: String = "") {
        self.id = id
        self.pid = pid
        self.size = size
        self.sid = sid
        self.channel = channel
        self.operation = operation
        self.user = user
        self.process = process
        self.path = path
        self.destKind = destKind
        self.destVolume = destVolume
        self.destSerial = destSerial
    }

    /// The strings in DSVR_STR_* order. Append only.
    public var wireStrings: [String] {
        [sid, channel, operation, user, process, path, destKind, destVolume, destSerial]
    }
}

public struct VerdictResponse: Equatable {
    public var id: UInt64
    public var decision: UInt8
    public var reason: UInt8

    public init(id: UInt64, decision: UInt8, reason: UInt8) {
        self.id = id
        self.decision = decision
        self.reason = reason
    }
}

extension Array where Element == UInt8 {
    @inline(__always)
    mutating func appendLE<T: FixedWidthInteger>(_ v: T) {
        Swift.withUnsafeBytes(of: v.littleEndian) { append(contentsOf: $0) }
    }
}

@inline(__always)
func readLE<T: FixedWidthInteger>(_ b: [UInt8], _ offset: Int, as _: T.Type) -> T {
    var v: T = 0
    for i in 0..<MemoryLayout<T>.size {
        v |= T(truncatingIfNeeded: b[offset + i]) << (8 * i)
    }
    return v
}

/// Encodes a request frame, or returns nil when it would exceed
/// `DSVR.maxFrameBytes` -- in which case the caller allows without asking.
public func encodeRequest(_ r: VerdictRequest) -> [UInt8]? {
    let values = r.wireStrings.map { Array($0.utf8) }
    var size = DSVR.requestHeaderBytes
    for v in values {
        size += 4 + v.count
        if size > DSVR.maxFrameBytes {
            return nil
        }
    }

    var out = [UInt8]()
    out.reserveCapacity(size)
    out.appendLE(DSVR.magic)
    out.appendLE(DSVR.version)
    out.appendLE(UInt16(0))
    out.appendLE(r.id)
    out.appendLE(r.pid)
    out.appendLE(UInt32(0))
    out.appendLE(UInt64(bitPattern: r.size))
    out.appendLE(UInt16(values.count))
    out.appendLE(UInt16(0))
    for v in values {
        out.appendLE(UInt32(v.count))
        out.append(contentsOf: v)
    }
    return out
}

/// Decodes a response, or returns nil for anything short, with the wrong
/// magic, or with the wrong version. nil means ALLOW.
public func decodeResponse(_ b: [UInt8]) -> VerdictResponse? {
    guard b.count >= DSVR.responseBytes else { return nil }
    guard readLE(b, 0, as: UInt32.self) == DSVR.magic,
          readLE(b, 4, as: UInt16.self) == DSVR.version else { return nil }
    return VerdictResponse(id: readLE(b, 8, as: UInt64.self), decision: b[6], reason: b[7])
}

/// The only way a deny is applied: a response that decoded, echoes the id
/// that was sent, and carries DSVR_DECISION_DENY. Reasons are logging-only.
public func shouldDeny(_ response: VerdictResponse?, expectedID: UInt64) -> Bool {
    guard let r = response, r.id == expectedID else { return false }
    return r.decision == DSVR.decisionDeny
}
