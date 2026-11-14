> **SCAFFOLDING -- NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT OR LOADED. Contains no kernel or system-extension code.**
> UNVERIFIED. Every box below is unchecked.

# macOS signing and approval checklist

- [ ] Enroll in the Apple Developer Program and obtain a Developer ID Application certificate.
- [ ] Request the Endpoint Security entitlement `com.apple.developer.endpoint-security.client` from Apple (long lead time; start early).
- [ ] Create a provisioning profile carrying the entitlement.
- [ ] Sign with the hardened runtime enabled.
- [ ] Notarize with `notarytool submit --wait`, then staple.
- [ ] Prepare the MDM profile: system extension approval (team ID, bundle ID) and a PPPC payload granting Full Disk Access to the extension and the agent.
- [ ] Test the MDM-delivered approval on a clean, supervised Mac.
- [ ] Define and rehearse the kill switch (ADR-0004 control 4): how to deactivate the extension remotely and what happens when the agent is stopped (extension must allow everything).
- [ ] Confirm every failure path responds `ES_AUTH_RESULT_ALLOW` well before the message deadline.
