// EndpointSecurityShim.swift -- the Endpoint Security client.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.
// Needs the com.apple.developer.endpoint-security.client entitlement, which
// Apple has not granted this project yet (deploy/shims/macos/README.md).
//
// The dumb half of ADR-0004 on macOS. For an AUTH event whose target is on a
// removable or network volume it builds one DSVR request, asks the agent with
// a budget that always leaves time to answer before the Endpoint Security
// deadline, and applies the answer. Every other outcome is ALLOW.
//
//   AUTH_OPEN with FWRITE        -> "write"     path = the file opened
//   AUTH_CREATE                  -> "write"     path = the file created
//   AUTH_RENAME onto the volume  -> "rename"    path = the source (it has content)
//   AUTH_CLONE  onto the volume  -> "file_copy" path = the source
//   AUTH_COPYFILE onto the volume-> "file_copy" path = the source
//
// Two kinds of muting keep the volume of events, and the blast radius, small:
//   - inverted target-path muting: only events whose target is under
//     /Volumes/ or /Network/ are delivered at all (macOS 13+);
//   - process muting: this extension and the agent (whose content inspection
//     opens files on the very volumes being gated, and must not wait on
//     itself).

import EndpointSecurity
import Dispatch
import Foundation
import os

/// FWRITE from <sys/fcntl.h>, as Endpoint Security reports open flags.
private let kFWRITE: Int32 = 0x0002

enum ShimError: Error {
    case newClient(es_new_client_result_t)
    case subscribe
}

final class EndpointSecurityShim {
    static let agentExecutable = "/usr/local/bin/dssone-agent"

    private var client: OpaquePointer?
    private let verdicts: VerdictClient
    private let volumes: VolumeWatcher
    private let log = Logger(subsystem: "com.dataspace.dlp.agent.endpoint-security", category: "es")

    /// Questions are answered off the Endpoint Security delivery queue so one
    /// slow answer never delays the next message. At most `maxInFlight`;
    /// past that, ALLOW at once (the agent's own MaxInFlight is the same).
    private let askQueue = DispatchQueue(label: "com.dataspace.dlp.es.ask", qos: .userInitiated, attributes: .concurrent)
    private let inFlight = DispatchSemaphore(value: 64)

    private let timebase: mach_timebase_info_data_t = {
        var tb = mach_timebase_info_data_t()
        mach_timebase_info(&tb)
        return tb
    }()

    init(verdicts: VerdictClient, volumes: VolumeWatcher) {
        self.verdicts = verdicts
        self.volumes = volumes
    }

    func start() throws {
        var c: OpaquePointer?
        let res = es_new_client(&c) { [self] client, message in
            handle(client, message)
        }
        guard res == ES_NEW_CLIENT_RESULT_SUCCESS, let c else {
            // NOT_ENTITLED: no entitlement in the signature.
            // NOT_PERMITTED: no Full Disk Access (TCC / the PPPC profile).
            // NOT_PRIVILEGED: not running as root.
            throw ShimError.newClient(res)
        }
        client = c

        muteOwnProcess(c)
        if es_mute_path(c, Self.agentExecutable, ES_MUTE_PATH_TYPE_LITERAL) != ES_RETURN_SUCCESS {
            log.error("could not mute the agent; its own reads would be asked about")
        }

        if es_invert_muting(c, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS {
            for prefix in VolumeWatcher.watchedPrefixes {
                _ = es_mute_path(c, prefix, ES_MUTE_PATH_TYPE_TARGET_PREFIX)
            }
        } else {
            // Correct but expensive: every event on the machine is delivered
            // and the handler filters by path before doing anything else.
            log.error("target-path muting inversion unavailable; filtering every event in the handler")
        }

        let events: [es_event_type_t] = [
            ES_EVENT_TYPE_AUTH_OPEN,
            ES_EVENT_TYPE_AUTH_CREATE,
            ES_EVENT_TYPE_AUTH_RENAME,
            ES_EVENT_TYPE_AUTH_CLONE,
            ES_EVENT_TYPE_AUTH_COPYFILE,
        ]
        guard es_subscribe(c, events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
            es_delete_client(c)
            client = nil
            throw ShimError.subscribe
        }
        _ = es_clear_cache(c)
        log.info("Endpoint Security client running")
    }

    private func muteOwnProcess(_ c: OpaquePointer) {
        var token = audit_token_t()
        var size = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &token) { p in
            p.withMemoryRebound(to: integer_t.self, capacity: Int(size)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &size)
            }
        }
        if kr == KERN_SUCCESS {
            _ = es_mute_process(c, &token)
        } else {
            log.error("could not read this process's audit token to mute it")
        }
    }

    // MARK: - handler (Endpoint Security's delivery queue; must not block)

    private func handle(_ client: OpaquePointer, _ msg: UnsafePointer<es_message_t>) {
        guard msg.pointee.action_type == ES_ACTION_TYPE_AUTH else { return }

        guard let request = buildRequest(msg) else {
            respond(client, msg, deny: false)
            return
        }

        let remaining = nanosUntil(deadline: msg.pointee.deadline, now: mach_absolute_time(),
                                   numer: timebase.numer, denom: timebase.denom)
        guard let budget = AskBudget.nanos(remaining: remaining) else {
            respond(client, msg, deny: false)
            return
        }
        guard inFlight.wait(timeout: .now()) == .success else {
            respond(client, msg, deny: false)
            return
        }

        es_retain_message(msg)
        askQueue.async { [self] in
            defer {
                es_release_message(msg)
                inFlight.signal()
            }
            let deny = verdicts.ask(request, budgetNanos: budget)
            respond(client, msg, deny: deny)
        }
    }

    /// Exactly one response per message. Never cached: the answer depends on
    /// policy and content that change, and a cached ALLOW for an open would
    /// let every later write through without asking.
    private func respond(_ client: OpaquePointer, _ msg: UnsafePointer<es_message_t>, deny: Bool) {
        if msg.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
            // AUTH_OPEN takes a flags result; 0 refuses the open,
            // UInt32.max authorises every requested flag.
            _ = es_respond_flags_result(client, msg, deny ? 0 : UInt32.max, false)
        } else {
            _ = es_respond_auth_result(client, msg, deny ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW, false)
        }
    }

    // MARK: - facts

    /// The request for an in-scope event, or nil to allow without asking.
    private func buildRequest(_ msg: UnsafePointer<es_message_t>) -> VerdictRequest? {
        let m = msg.pointee

        let path: String   // what the agent inspects
        let target: String // where it is going, which decides scope
        let operation: String
        var size: Int64 = 0

        switch m.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN:
            guard m.event.open.fflag & kFWRITE != 0 else { return nil }
            let file = m.event.open.file.pointee
            guard !file.path_truncated else { return nil }
            path = esString(file.path)
            target = path
            operation = "write"
            size = Int64(file.stat.st_size)

        case ES_EVENT_TYPE_AUTH_CREATE:
            let ev = m.event.create
            if ev.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                path = esString(ev.destination.existing_file.pointee.path)
            } else {
                path = join(esString(ev.destination.new_path.dir.pointee.path),
                            esString(ev.destination.new_path.filename))
            }
            target = path
            operation = "write"

        case ES_EVENT_TYPE_AUTH_RENAME:
            let ev = m.event.rename
            let src = ev.source.pointee
            path = esString(src.path)
            if ev.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                target = esString(ev.destination.existing_file.pointee.path)
            } else {
                target = join(esString(ev.destination.new_path.dir.pointee.path),
                              esString(ev.destination.new_path.filename))
            }
            operation = "rename"
            size = Int64(src.stat.st_size)

        case ES_EVENT_TYPE_AUTH_CLONE:
            let ev = m.event.clone
            let src = ev.source.pointee
            path = esString(src.path)
            target = join(esString(ev.target_dir.pointee.path), esString(ev.target_name))
            operation = "file_copy"
            size = Int64(src.stat.st_size)

        case ES_EVENT_TYPE_AUTH_COPYFILE:
            let ev = m.event.copyfile
            let src = ev.source.pointee
            path = esString(src.path)
            if let existing = ev.target_file {
                target = esString(existing.pointee.path)
            } else {
                target = join(esString(ev.target_dir.pointee.path), esString(ev.target_name))
            }
            operation = "file_copy"
            size = Int64(src.stat.st_size)

        default:
            return nil
        }

        guard !path.isEmpty, let volume = volumes.lookup(target), let wire = volume.kind.wire else {
            return nil
        }

        let process = m.process.pointee
        let token = process.audit_token
        return VerdictRequest(
            pid: UInt32(bitPattern: audit_token_to_pid(token)),
            size: size,
            sid: String(audit_token_to_euid(token)),
            channel: wire.channel,
            operation: operation,
            user: "", // the agent resolves the uid
            process: esString(process.executable.pointee.path),
            path: path,
            destKind: wire.destKind,
            destVolume: volume.mountPoint,
            destSerial: volume.serial
        )
    }
}

private func esString(_ t: es_string_token_t) -> String {
    guard t.length > 0, let data = t.data else { return "" }
    return data.withMemoryRebound(to: UInt8.self, capacity: t.length) {
        String(decoding: UnsafeBufferPointer(start: $0, count: t.length), as: UTF8.self)
    }
}

private func join(_ dir: String, _ name: String) -> String {
    dir.hasSuffix("/") ? dir + name : dir + "/" + name
}
