// main.swift -- entry point of the DSS ONE Endpoint Security system extension.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.
//
// Runs as root under launchd once the host app has activated it
// (HostApp/ShimActivation.swift) and MDM has approved it
// (deploy/macos/profiles/dssone-agent-system-extension.mobileconfig).
//
// Starting order matters: the mount table and the agent connection come up
// before the Endpoint Security client, so the first AUTH message already has
// both. Neither is required: with no agent every question is an immediate
// ALLOW, and with an empty mount table nothing is in scope.

import Dispatch
import Foundation
import os

let mainLog = Logger(subsystem: "com.dataspace.dlp.agent.endpoint-security", category: "main")

let volumes = VolumeWatcher()
volumes.start()

let verdicts = VerdictClient()
verdicts.start()

let shim = EndpointSecurityShim(verdicts: verdicts, volumes: volumes)
do {
    try shim.start()
} catch {
    // Exiting lets launchd restart us; a client that never starts is visible
    // to the agent as "no extension connected" (shim_healthy false).
    mainLog.fault("Endpoint Security client failed to start: \(String(describing: error), privacy: .public)")
    exit(EXIT_FAILURE)
}

dispatchMain()
