// Volumes.swift -- which mounts are in scope, decided from statfs facts.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER RUN.
//
// The extension reads the mount table with getfsstat(MNT_NOWAIT) -- statfs
// structs for every mount, without a round trip to any network server -- and
// asks DiskArbitration about the local disks. This file is the pure decision
// made from those facts, so it can be tested without a Mac.
//
// Only removable and network volumes are in scope. The rule mirrors the
// Windows instance-setup callback and the Linux mount classifier: anything
// that is not clearly one of the two is left alone.

import Foundation

public enum VolumeKind: Equatable {
    case removable
    case network
    case other

    /// The channel and destination kind the agent knows this as
    /// (internal/agent/collector, policy.DestinationKinds); nil when out of
    /// scope.
    public var wire: (channel: String, destKind: String)? {
        switch self {
        case .removable: return ("usb", "removable")
        case .network: return ("network_share", "share")
        case .other: return nil
        }
    }
}

/// What DiskArbitration says about the disk behind a local mount.
public struct DiskFacts: Equatable {
    public var isInternal: Bool?
    public var isRemovable: Bool
    public var isEjectable: Bool
    public var deviceProtocol: String?

    public init(isInternal: Bool?, isRemovable: Bool, isEjectable: Bool, deviceProtocol: String?) {
        self.isInternal = isInternal
        self.isRemovable = isRemovable
        self.isEjectable = isEjectable
        self.deviceProtocol = deviceProtocol
    }
}

/// What statfs says about a mount, plus the disk facts for a local one.
public struct VolumeFacts: Equatable {
    public var fsType: String
    public var isLocal: Bool
    public var isReadOnly: Bool
    public var disk: DiskFacts?

    public init(fsType: String, isLocal: Bool, isReadOnly: Bool, disk: DiskFacts?) {
        self.fsType = fsType
        self.isLocal = isLocal
        self.isReadOnly = isReadOnly
        self.disk = disk
    }
}

let networkFileSystems: Set<String> = ["smbfs", "afpfs", "nfs", "webdav"]
let virtualProtocols: Set<String> = ["Disk Image", "Virtual Interface"]
let removableProtocols: Set<String> = ["USB", "Secure Digital", "FireWire"]

public func classify(_ f: VolumeFacts) -> VolumeKind {
    // Nothing is ever written to a read-only mount; there is nothing to ask.
    if f.isReadOnly {
        return .other
    }
    if networkFileSystems.contains(f.fsType) {
        return .network
    }
    guard f.isLocal, let d = f.disk else {
        return .other
    }
    if let p = d.deviceProtocol, virtualProtocols.contains(p) {
        // A mounted disk image is a file on some other disk.
        return .other
    }
    if d.isInternal == false || d.isRemovable || d.isEjectable {
        return .removable
    }
    if let p = d.deviceProtocol, removableProtocols.contains(p) {
        return .removable
    }
    return .other
}

public struct MountEntry: Equatable {
    public var mountPoint: String
    public var kind: VolumeKind
    public var serial: String

    public init(mountPoint: String, kind: VolumeKind, serial: String) {
        self.mountPoint = mountPoint
        self.kind = kind
        self.serial = serial
    }
}

/// A snapshot of the mount table, for longest-prefix lookup.
public struct MountTable {
    private let entries: [MountEntry]

    public init(entries: [MountEntry]) {
        // Longest mount point first, so a nested mount wins over its parent.
        self.entries = entries.sorted { $0.mountPoint.utf8.count > $1.mountPoint.utf8.count }
    }

    /// The mount that contains `path`, or nil.
    public func lookup(_ path: String) -> MountEntry? {
        for e in entries {
            if e.mountPoint == "/" || path == e.mountPoint || path.hasPrefix(e.mountPoint + "/") {
                return e
            }
        }
        return nil
    }

    /// True when `path` is under a watched prefix but the snapshot resolves it
    /// to a mount outside that prefix: a volume mounted since the snapshot
    /// was taken. The caller allows this one and refreshes the table.
    public func isStale(for path: String, watchedPrefixes: [String]) -> Bool {
        guard let prefix = watchedPrefixes.first(where: { path.hasPrefix($0) }) else {
            return false
        }
        guard let e = lookup(path) else {
            return true
        }
        return !(e.mountPoint + "/").hasPrefix(prefix)
    }
}
