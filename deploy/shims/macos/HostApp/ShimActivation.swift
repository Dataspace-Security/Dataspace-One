// ShimActivation.swift -- activates or deactivates the system extension.
//
// SOURCE BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER RUN.
//
// A system extension can only be activated by the app that embeds it, from
// /Applications. This is that app's whole job: submit one
// OSSystemExtensionRequest and exit with its outcome, so the agent pkg's
// postinstall (and preinstall, for removal) can drive it from a script. With
// the MDM system-extension profile in place no user approval is needed.

import Foundation
import SystemExtensions

final class ShimActivation: NSObject, OSSystemExtensionRequestDelegate {
    /// Must match PRODUCT_BUNDLE_IDENTIFIER of the extension in project.yml
    /// and the profile's AllowedSystemExtensions (deploy/shims/shims_test.go
    /// checks all three).
    static let extensionIdentifier = "com.dataspace.dlp.agent.endpoint-security"

    enum Exit: Int32 {
        case done = 0
        case failed = 1
        case timedOut = 2
        case needsReboot = 3
        case needsApproval = 4
    }

    func submit(activate: Bool) {
        let request = activate
            ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: Self.extensionIdentifier, queue: .main)
            : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: Self.extensionIdentifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        // An upgrade always replaces the running version.
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        // Without the MDM profile a person has to approve this in System
        // Settings. A managed fleet should never get here.
        FileHandle.standardError.write(Data(
            "dssone-shim: waiting for approval; deploy dssone-agent-system-extension.mobileconfig through MDM\n".utf8))
        exit(Exit.needsApproval.rawValue)
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        switch result {
        case .completed:
            exit(Exit.done.rawValue)
        case .willCompleteAfterReboot:
            exit(Exit.needsReboot.rawValue)
        @unknown default:
            exit(Exit.failed.rawValue)
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        FileHandle.standardError.write(Data("dssone-shim: \(error.localizedDescription)\n".utf8))
        exit(Exit.failed.rawValue)
    }
}
