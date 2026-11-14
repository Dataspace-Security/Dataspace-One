> **SCAFFOLDING -- NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT OR LOADED. Contains no kernel or system-extension code.**
> UNVERIFIED. Every box below is unchecked.

# Windows driver signing checklist

- [ ] Procure an EV code-signing certificate from a supported CA (lead time: days to weeks; identity vetting).
- [ ] Store the private key on a hardware token (HSM or FIPS token); no exportable key on build machines.
- [ ] Create a Microsoft Partner Center (Hardware Dev Center) account and register the EV certificate.
- [ ] Submit the driver package for attestation signing.
- [ ] Optional: run the Hardware Lab Kit (HLK) tests and submit results for WHQL.
- [ ] Review Secure Boot implications: production machines with Secure Boot require a Microsoft-signed driver; test signing is lab-only.
- [ ] Define and rehearse the rollback and safe-mode kill-switch procedure (ADR-0004 control 4): how an operator disables the driver when the agent or driver misbehaves, including from safe mode and via remote management.
- [ ] Confirm the driver passes everything through when the agent is absent (fail-open).
- [ ] Record the signed package hash and the submission ID in the release notes.
