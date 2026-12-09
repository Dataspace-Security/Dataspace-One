// PendingTable.swift -- matching answers to questions on one socket.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER RUN.
//
// The agent answers concurrent requests on one connection in whatever order
// it finishes them (internal/agent/verdict/server.go), so responses are
// matched to waiters by the id echoed in each one. Every outcome that is not
// a matching response -- a timeout, a dropped connection, a table that is
// full -- hands the waiter nil, which the caller applies as ALLOW.

import Dispatch
import Foundation

public final class PendingTable {
    private final class Slot {
        let ready = DispatchSemaphore(value: 0)
        var response: VerdictResponse?
    }

    private let lock = NSLock()
    private var slots: [UInt64: Slot] = [:]
    private var next: UInt64 = 1

    /// At most this many questions in flight; past it, reserve() fails and
    /// the caller allows at once rather than queue.
    public let capacity: Int

    public init(capacity: Int = 64) {
        self.capacity = capacity
    }

    public var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return slots.count
    }

    /// Reserves an id for a new question, or nil when the table is full.
    public func reserve() -> UInt64? {
        lock.lock()
        defer { lock.unlock() }
        guard slots.count < capacity else { return nil }
        let id = next
        next = next &+ 1
        if next == 0 { next = 1 }
        slots[id] = Slot()
        return id
    }

    /// Hands a response to whoever is waiting for its id. A response nobody
    /// is waiting for (it timed out, or it is not ours) is dropped.
    public func deliver(_ response: VerdictResponse) {
        lock.lock()
        let slot = slots.removeValue(forKey: response.id)
        lock.unlock()
        guard let slot else { return }
        slot.response = response
        slot.ready.signal()
    }

    /// Waits for the response to `id`, at most `timeoutNanos`. nil on
    /// timeout, on failAll(), or for an id that was never reserved.
    public func wait(_ id: UInt64, timeoutNanos: UInt64) -> VerdictResponse? {
        lock.lock()
        let slot = slots[id]
        lock.unlock()
        guard let slot else { return nil }

        let nanos = Int(clamping: timeoutNanos)
        if slot.ready.wait(timeout: .now() + .nanoseconds(nanos)) == .timedOut {
            cancel(id)
            return nil
        }
        // Written before signal(); the semaphore orders the read after it.
        return slot.response
    }

    /// Forgets a reservation that will never be sent.
    public func cancel(_ id: UInt64) {
        lock.lock()
        slots.removeValue(forKey: id)
        lock.unlock()
    }

    /// Releases every waiter with no response: the connection is gone.
    public func failAll() {
        lock.lock()
        let all = slots
        slots.removeAll()
        lock.unlock()
        for slot in all.values {
            slot.ready.signal()
        }
    }
}
