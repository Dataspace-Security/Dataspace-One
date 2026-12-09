> **NOT FUNCTIONAL -- SOURCE WRITTEN, BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.**
> Every box below is unchecked.

# macOS signing and approval checklist

Phase 0 procurement items are marked **[P0]**.

- [ ] **[P0]** Enroll in the Apple Developer Program and obtain a Developer ID Application certificate; record the Team ID.
- [ ] **[P0]** Request the Endpoint Security entitlement `com.apple.developer.endpoint-security.client` from Apple (long lead time; start early).
- [ ] **[P0]** A Mac with Xcode 15+ for building, and a clean, supervised test Mac enrolled in MDM.
- [ ] Create two Developer ID provisioning profiles: host app (`com.dataspace.dlp.agent`, System Extension capability) and extension (`com.dataspace.dlp.agent.endpoint-security`, Endpoint Security); put their names and the Team ID in `project.yml`.
- [ ] Run `swift test` for the core; build signed with the hardened runtime (`BUILD.md` steps 1-3).
- [ ] Notarize with `notarytool submit --wait`, then staple.
- [ ] Replace `REPLACE_WITH_TEAM_ID` in `deploy/macos/profiles/dssone-agent-system-extension.mobileconfig`; drop its PLACEHOLDER marking only once a signed build exists.
- [ ] Add a PPPC (Full Disk Access) entry for the extension's bundle ID with its code requirement.
- [ ] Test the MDM-delivered approval on the clean, supervised Mac: activation exits 0 with no user prompt.
- [ ] Rehearse the kill switch (ADR-0004 control 4): `--deactivate`; `systemextensionsctl uninstall <TeamID> com.dataspace.dlp.agent.endpoint-security` (SIP off, lab only); removing the MDM profile; stopping the agent (the extension must then allow everything immediately).
- [ ] Confirm every failure path responds `ES_AUTH_RESULT_ALLOW` well before the message deadline (`BUILD.md` step 6).
