// VolumeWatcher.swift -- the mount table, kept current off the hot path.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER RUN.
//
// statfs on a path inside an Endpoint Security handler can hang on an
// unresponsive network server, and a hung handler is a missed deadline and a
// killed client. So the handler never calls statfs. This reads every mount
// with getfsstat(MNT_NOWAIT) -- which returns cached statfs data without
// asking any server -- on a background queue every few seconds, asks
// DiskArbitration about each new local disk once, and publishes a MountTable
// the handler searches in memory.
//
// A volume mounted since the last snapshot is not in the table: the handler
// allows that operation and requests a refresh (MountTable.isStale). The gap
// is at most one refresh interval, and it fails open.

import DiskArbitration
import Darwin
import Dispatch
import Foundation
import IOKit

final class VolumeWatcher {
    static let watchedPrefixes = ["/Volumes/", "/Network/"]
    static let refreshInterval = DispatchTimeInterval.seconds(5)

    private let lock = NSLock()
    private var table = MountTable(entries: [])
    private var diskCache: [String: (DiskFacts, String)] = [:] // BSD name -> facts, serial
    private var refreshQueued = false

    private let queue = DispatchQueue(label: "com.dataspace.dlp.volumes", qos: .utility)
    private var timer: DispatchSourceTimer?
    private let session = DASessionCreate(kCFAllocatorDefault)

    func start() {
        queue.sync { refreshNow() }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + Self.refreshInterval, repeating: Self.refreshInterval)
        t.setEventHandler { [weak self] in self?.refreshNow() }
        t.resume()
        timer = t
    }

    /// The in-scope mount containing `path`, or nil. Never blocks on I/O.
    func lookup(_ path: String) -> MountEntry? {
        lock.lock()
        let t = table
        lock.unlock()
        if t.isStale(for: path, watchedPrefixes: Self.watchedPrefixes) {
            requestRefresh()
            return nil
        }
        guard let e = t.lookup(path), e.kind != .other else { return nil }
        return e
    }

    private func requestRefresh() {
        lock.lock()
        if refreshQueued {
            lock.unlock()
            return
        }
        refreshQueued = true
        lock.unlock()
        queue.async { [weak self] in self?.refreshNow() }
    }

    private func refreshNow() {
        lock.lock()
        refreshQueued = false
        lock.unlock()

        let count = getfsstat(nil, 0, MNT_NOWAIT)
        guard count > 0 else { return }
        // statfs is both a struct and a function in Darwin, and in an
        // expression ([statfs](repeating: statfs(), ...)) Swift picks the
        // function. A raw, zeroed buffer bound to the struct type avoids it.
        let capacity = Int(count) + 8
        let bytes = capacity * MemoryLayout<statfs>.stride
        let raw = UnsafeMutableRawPointer.allocate(byteCount: bytes, alignment: MemoryLayout<statfs>.alignment)
        defer { raw.deallocate() }
        raw.initializeMemory(as: UInt8.self, repeating: 0, count: bytes)
        let mounts = raw.bindMemory(to: statfs.self, capacity: capacity)
        let n = getfsstat(mounts, Int32(bytes), MNT_NOWAIT)
        guard n > 0 else { return }

        var entries: [MountEntry] = []
        var seen = Set<String>()
        for st in UnsafeBufferPointer(start: mounts, count: Int(n)) {
            let on = Self.cString(st.f_mntonname)
            let from = Self.cString(st.f_mntfromname)
            let type = Self.cString(st.f_fstypename)
            let local = st.f_flags & UInt32(MNT_LOCAL) != 0
            let readOnly = st.f_flags & UInt32(MNT_RDONLY) != 0

            var disk: DiskFacts?
            var serial = ""
            if local, from.hasPrefix("/dev/") {
                let bsd = String(from.dropFirst("/dev/".count))
                seen.insert(bsd)
                (disk, serial) = describe(bsd: bsd)
            }
            let kind = classify(VolumeFacts(fsType: type, isLocal: local, isReadOnly: readOnly, disk: disk))
            entries.append(MountEntry(mountPoint: on, kind: kind, serial: kind == .removable ? serial : ""))
        }

        lock.lock()
        table = MountTable(entries: entries)
        diskCache = diskCache.filter { seen.contains($0.key) }
        lock.unlock()
    }

    /// DiskArbitration facts and the USB serial for a BSD name, cached for as
    /// long as the disk stays mounted.
    private func describe(bsd: String) -> (DiskFacts?, String) {
        lock.lock()
        if let hit = diskCache[bsd] {
            lock.unlock()
            return (hit.0, hit.1)
        }
        lock.unlock()

        guard let session,
              let disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsd),
              let desc = DADiskCopyDescription(disk) as? [CFString: Any] else {
            return (nil, "")
        }
        let facts = DiskFacts(
            isInternal: desc[kDADiskDescriptionDeviceInternalKey] as? Bool,
            isRemovable: desc[kDADiskDescriptionMediaRemovableKey] as? Bool ?? false,
            isEjectable: desc[kDADiskDescriptionMediaEjectableKey] as? Bool ?? false,
            deviceProtocol: desc[kDADiskDescriptionDeviceProtocolKey] as? String
        )
        let serial = usbSerial(disk)

        lock.lock()
        diskCache[bsd] = (facts, serial)
        lock.unlock()
        return (facts, serial)
    }

    /// The USB serial number device-control rules match on, read from the
    /// nearest USB device above the disk's IOMedia in the registry.
    private func usbSerial(_ disk: DADisk) -> String {
        let media = DADiskCopyIOMedia(disk)
        guard media != 0 else { return "" }
        defer { IOObjectRelease(media) }
        let options = IOOptionBits(kIORegistryIterateRecursively | kIORegistryIterateParents)
        for key in ["USB Serial Number", "kUSBSerialNumberString"] {
            if let v = IORegistryEntrySearchCFProperty(media, kIOServicePlane, key as CFString,
                                                       kCFAllocatorDefault, options) as? String {
                return v.trimmingCharacters(in: .whitespaces)
            }
        }
        return ""
    }

    private static func cString<T>(_ tuple: T) -> String {
        withUnsafeBytes(of: tuple) { raw in
            String(decoding: raw.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
    }
}
