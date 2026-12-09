// Timing.swift -- how long the extension may wait for the agent.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER RUN.
//
// Endpoint Security gives every AUTH message a deadline (es_message_t.deadline,
// in mach absolute time). Missing it gets the client killed, which takes
// enforcement off the machine until launchd restarts the extension. So the
// wait for the agent is the smaller of the protocol's hard timeout and the
// time left before the deadline minus a safety margin -- and when that leaves
// too little to be worth asking, the answer is ALLOW, immediately.

import Foundation

public enum AskBudget {
    /// Answer at least this long before Endpoint Security's deadline.
    public static let safetyMarginNanos: UInt64 = 1_000_000_000
    /// Below this, asking is pointless; allow at once.
    public static let minimumNanos: UInt64 = 50_000_000

    /// Nanoseconds to wait for the agent, or nil to allow without asking.
    public static func nanos(remaining: UInt64) -> UInt64? {
        guard remaining > safetyMarginNanos,
              remaining - safetyMarginNanos >= minimumNanos else { return nil }
        let hard = UInt64(DSVR.shimTimeoutMs) * 1_000_000
        return min(hard, remaining - safetyMarginNanos)
    }
}

/// Converts mach absolute-time ticks to nanoseconds without overflowing, for
/// any timebase (Apple silicon's is 125/3; Intel's is 1/1).
public func machTicksToNanos(_ ticks: UInt64, numer: UInt32, denom: UInt32) -> UInt64 {
    guard denom != 0 else { return 0 }
    let product = ticks.multipliedFullWidth(by: UInt64(numer))
    // The quotient overflows only past ~584 years of nanoseconds; saturate.
    guard product.high < UInt64(denom) else { return UInt64.max }
    return UInt64(denom).dividingFullWidth((high: product.high, low: product.low)).quotient
}

/// Nanoseconds from `now` until `deadline`, both in mach ticks; 0 when the
/// deadline has passed.
public func nanosUntil(deadline: UInt64, now: UInt64, numer: UInt32, denom: UInt32) -> UInt64 {
    guard deadline > now else { return 0 }
    return machTicksToNanos(deadline - now, numer: numer, denom: denom)
}
