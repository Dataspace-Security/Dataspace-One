> **NOT FUNCTIONAL -- SOURCE WRITTEN, NEVER COMPILED OR BUILT, NEVER SIGNED, NEVER LOADED.**
> Every box below is unchecked.

# Windows driver signing checklist

Phase 0 procurement items are marked **[P0]**.

- [ ] **[P0]** Procure an EV code-signing certificate from a supported CA (lead time: days to weeks; identity vetting).
- [ ] **[P0]** Store the private key on a hardware token (HSM or FIPS token); no exportable key on build machines.
- [ ] **[P0]** Create a Microsoft Partner Center (Hardware Dev Center) account and register the EV certificate.
- [ ] **[P0]** Request a minifilter altitude from Microsoft and replace the placeholder in `minifilter/dssonefilter.inf`.
- [ ] **[P0]** A Windows build machine (Visual Studio 2022 + WDK) and a Windows lab VM.
- [ ] Build Release x64, clean of `/W4 /WX`, Code Analysis and Static Driver Verifier findings (`BUILD.md` step 1).
- [ ] Work through every unchecked item in `README.md`'s static review checklist in the lab VM under Driver Verifier.
- [ ] Package `dssonefilter.sys`, `.inf`, `.cat` into a CAB; sign the CAB with the EV certificate.
- [ ] Submit the CAB for attestation signing; record the submission ID.
- [ ] Optional: run the Hardware Lab Kit (HLK) tests and submit results for WHQL.
- [ ] Review Secure Boot implications: production machines with Secure Boot load only Microsoft-signed drivers; test signing is lab-only.
- [ ] Rehearse the kill switch (ADR-0004 control 4): `fltmc unload dssonefilter`; `sc config dssonefilter start= disabled`; safe mode boots without the driver; remote removal through the MSI.
- [ ] Confirm the driver passes everything through when the agent is absent, suspended, or answering slowly (5 s then allow).
- [ ] Record the signed package hash and the submission ID in the release notes.
