// main.swift -- the host app: `DSS ONE Shim.app/Contents/MacOS/DSS ONE Shim
// --activate | --deactivate`.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER RUN.
//
// No window. Exit status: 0 done, 1 failed, 2 timed out, 3 needs a reboot,
// 4 needs user approval (no MDM profile). See ShimActivation.Exit.

import Dispatch
import Foundation

let args = CommandLine.arguments.dropFirst()
let activate: Bool
switch args.first {
case "--activate":
    activate = true
case "--deactivate":
    activate = false
default:
    FileHandle.standardError.write(Data("usage: DSS ONE Shim --activate | --deactivate\n".utf8))
    exit(64) // EX_USAGE
}

let activation = ShimActivation()
activation.submit(activate: activate)

// sysextd normally answers within seconds; do not hang an installer.
DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(120)) {
    FileHandle.standardError.write(Data("dssone-shim: no answer from sysextd in 120 s\n".utf8))
    exit(ShimActivation.Exit.timedOut.rawValue)
}

dispatchMain()
