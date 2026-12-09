> **NOT FUNCTIONAL -- SOURCE WRITTEN, BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.**
> None of these steps has been run. They are the intended procedure.

# Building, test-signing and loading dssonefilter.sys

Each step lists the Phase 0 item it is blocked on.

## 0. What can be checked today, on Linux

    /snap/bin/go test ./deploy/shims/ ./internal/agent/verdict/

compiles `minifilter/dsvr_frame.c` with the host C compiler (UBSan, and ASan
where the environment allows), compares its frame with Go's byte for byte,
and checks `dssone_port.h` against `fltport.go`. Nothing else in the driver
is compiled.

## 1. Compile -- needs a Windows build machine with Visual Studio 2022 + WDK

    msbuild deploy\shims\windows\minifilter\dssonefilter.vcxproj /p:Configuration=Debug /p:Platform=x64
    msbuild deploy\shims\windows\minifilter\dssonefilter.vcxproj /p:Configuration=Release /p:Platform=x64

Add `/p:DssOneEnableWfp=true` to link the WFP callout. Fix every `/W4 /WX`
warning and every Code Analysis finding (the project enables both). Then run
Static Driver Verifier from Visual Studio (Driver > Launch Static Driver
Verifier) and work through `README.md`'s review checklist against its
results.

Output: `dssonefilter.sys`, `dssonefilter.inf` (stamped), `dssonefilter.cat`.

## 2. Test-sign and load -- needs a Windows lab VM (no Phase 0 item; a VM)

In the lab VM only, never on a customer or production machine:

    bcdedit /set testsigning on        (reboot)
    signtool sign /fd sha256 /a /s PrivateCertStore /n "DSS ONE Test" dssonefilter.sys
    inf2cat /driver:. /os:10_X64
    signtool sign /fd sha256 /a /s PrivateCertStore /n "DSS ONE Test" dssonefilter.cat
    pnputil /add-driver dssonefilter.inf /install    (or RUNDLL32 SETUPAPI.DLL,InstallHinfSection DefaultInstall 132 dssonefilter.inf)
    fltmc load dssonefilter
    fltmc instances -f dssonefilter                  (expect: USB and \Device\Mup only)

Snapshot the VM before the first load. Run with Driver Verifier enabled:

    verifier /standard /driver dssonefilter.sys      (reboot)

Then, with the agent in enforce mode (it calls FilterLoad itself):

- copy to a USB stick with a blocking device-control policy -> access denied;
- the same with the agent service suspended -> the copy waits 5 s, then succeeds;
  after resuming, the agent logs "enforcement driver allowed operations
  without an answer" with `timeouts=1` at its next driver-counter read (every
  ten minutes);
- `fltmc unload dssonefilter` during a copy -> unload succeeds, copy completes;
- boot to safe mode -> `fltmc filters` does not list dssonefilter.

## 3. Altitude -- needs an altitude allocated by Microsoft (Phase 0)

Replace `Instance1.Altitude` in the INF. 265000 is a placeholder inside the
Content Screener range and belongs to someone else.

## 4. Production signing -- needs the EV certificate and Partner Center (Phase 0)

See `SIGNING_CHECKLIST.md`: package the `.sys`, `.inf` and `.cat` into a CAB,
sign the CAB with the EV certificate, submit for attestation signing in
Partner Center, download the Microsoft-signed package.

## 5. Ship -- needs step 4

The MSI (`scripts/build-msi.sh`) installs the signed package with the INF and
leaves the service demand-start. The agent loads the driver in enforce mode.
Not wired into the MSI yet.
