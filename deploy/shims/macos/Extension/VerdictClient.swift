// VerdictClient.swift -- the extension's side of the agent's Unix socket.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER RUN.
//
// The agent listens on /var/run/dssone/verdict.sock
// (internal/agent/verdict/listener_darwin.go): a root-owned 0700 directory,
// a 0600 socket, root-only peers. This connects to it once and keeps the
// connection, sending DSVR request frames and matching the agent's
// out-of-order responses by id (PendingTable).
//
// The rule every function here keeps: the Endpoint Security handler never
// waits on anything but a bounded semaphore. Connecting happens on a
// background queue; a write that cannot complete in 250 ms fails; a missing
// connection is an immediate ALLOW. ask() returning false means ALLOW.

import Darwin
import Dispatch
import Foundation
import os

final class VerdictClient {
    static let defaultSocketPath = "/var/run/dssone/verdict.sock"

    private let path: String
    private let log = Logger(subsystem: "com.dataspace.dlp.agent.endpoint-security", category: "verdict")
    private let table = PendingTable(capacity: 64)

    private let stateLock = NSLock()
    private var fd: Int32 = -1
    private var generation: UInt64 = 0
    private var connectScheduled = false
    private var backoffSeconds = 1

    private let writeLock = NSLock()
    private let connectQueue = DispatchQueue(label: "com.dataspace.dlp.verdict.connect", qos: .utility)

    init(path: String = VerdictClient.defaultSocketPath) {
        self.path = path
    }

    func start() {
        scheduleConnect(after: 0)
    }

    /// Asks the agent and waits at most `budgetNanos`. Returns true only for
    /// a valid DENY that echoes this request's id.
    func ask(_ request: VerdictRequest, budgetNanos: UInt64) -> Bool {
        stateLock.lock()
        let fd = self.fd
        let gen = self.generation
        stateLock.unlock()
        guard fd >= 0 else {
            scheduleConnect(after: 0)
            return false
        }

        guard let id = table.reserve() else {
            return false // as many questions in flight as allowed: allow
        }
        var r = request
        r.id = id
        guard let frame = encodeRequest(r) else {
            table.cancel(id)
            return false // over the frame limit: allow
        }
        guard writeAll(fd, frame) else {
            table.cancel(id)
            drop(generation: gen, reason: "write failed")
            return false
        }
        return shouldDeny(table.wait(id, timeoutNanos: budgetNanos), expectedID: id)
    }

    // MARK: - connection

    private func scheduleConnect(after seconds: Int) {
        stateLock.lock()
        if connectScheduled || fd >= 0 {
            stateLock.unlock()
            return
        }
        connectScheduled = true
        stateLock.unlock()
        connectQueue.asyncAfter(deadline: .now() + .seconds(seconds)) { [self] in
            connectNow()
        }
    }

    private func connectNow() {
        let s = socket(AF_UNIX, SOCK_STREAM, 0)
        var ok = s >= 0
        if ok {
            var one: Int32 = 1
            setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            // A write that cannot finish in 250 ms fails rather than holding
            // an Endpoint Security message toward its deadline.
            var tv = timeval(tv_sec: 0, tv_usec: 250_000)
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            ok = connectUnix(s, path) && peerIsRoot(s)
        }

        stateLock.lock()
        connectScheduled = false
        if ok {
            fd = s
            generation &+= 1
            backoffSeconds = 1
            let gen = generation
            stateLock.unlock()
            log.info("connected to the agent")
            let reader = Thread { [self] in readLoop(fd: s, generation: gen) }
            reader.name = "verdict-reader"
            reader.start()
            return
        }
        let wait = backoffSeconds
        backoffSeconds = min(backoffSeconds * 2, 10)
        stateLock.unlock()

        if s >= 0 { close(s) }
        scheduleConnect(after: wait)
    }

    private func connectUnix(_ s: Int32, _ path: String) -> Bool {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8) + [0]
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return false }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: bytes)
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        return rc == 0
    }

    /// The agent runs as root. Anything else answering on this path is a
    /// squatter and is not asked.
    private func peerIsRoot(_ s: Int32) -> Bool {
        var uid: uid_t = 0
        var gid: gid_t = 0
        return getpeereid(s, &uid, &gid) == 0 && uid == 0
    }

    private func drop(generation gen: UInt64, reason: String) {
        stateLock.lock()
        guard gen == generation, fd >= 0 else {
            stateLock.unlock()
            return
        }
        let old = fd
        fd = -1
        stateLock.unlock()

        log.error("lost the agent connection: \(reason, privacy: .public)")
        // shutdown wakes the reader; it closes the descriptor.
        shutdown(old, SHUT_RDWR)
        table.failAll()
        scheduleConnect(after: 1)
    }

    // MARK: - I/O

    private func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
        writeLock.lock()
        defer { writeLock.unlock() }
        var off = 0
        while off < bytes.count {
            let n = bytes.withUnsafeBytes { raw in
                write(fd, raw.baseAddress! + off, raw.count - off)
            }
            if n > 0 {
                off += n
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                return false // EAGAIN after SO_SNDTIMEO, EPIPE, ...
            }
        }
        return true
    }

    private func readLoop(fd: Int32, generation gen: UInt64) {
        var buf = [UInt8](repeating: 0, count: DSVR.responseBytes)
        while true {
            var got = 0
            while got < buf.count {
                let n = buf.withUnsafeMutableBytes { raw in
                    read(fd, raw.baseAddress! + got, raw.count - got)
                }
                if n > 0 {
                    got += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    drop(generation: gen, reason: n == 0 ? "agent closed the socket" : "read failed")
                    close(fd)
                    return
                }
            }
            guard let resp = decodeResponse(buf) else {
                // Lost framing: nothing after this can be trusted.
                drop(generation: gen, reason: "malformed response")
                close(fd)
                return
            }
            table.deliver(resp)
        }
    }
}
