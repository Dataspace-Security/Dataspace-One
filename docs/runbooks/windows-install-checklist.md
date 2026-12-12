# Windows install checklist

Run this on a clean Windows 10 or 11 x64 machine, and on a second one that
already has the previous agent, before a release is announced. Nothing here
can be tested from the build machine: two Windows install failures (an
antivirus block, and error 1603 on upgrade) were found by customers, not by
CI.

Record the version, the machine, who ran it and the result of each step in
the release ticket.

## Before you start

- A test workspace, an enrolment token and the release's `DSSOneSetup-x64.exe`
  and `DataspaceOneAgent-x64.msi`.
- Chrome or Edge, signed in to the console as an admin.
- Two machines: **A** clean, **B** with the previous release installed and
  running (let it self-update once if it does that; the 1603 came from an
  agent that had updated itself in place).
- Antivirus on, as a customer would have it. Note which product and version.

## 1. Download and install on machine A

1. Console › Devices › Add devices › One device. Download the installer in
   the browser.
2. Expect: no antivirus block and no SmartScreen "unknown publisher" wall.
   If one appears, write down the product, the message and the file name
   (the file is named `DSSOneSetup_<code>.exe`, the same bytes for everyone).
3. Double-click, approve the administrator prompt.
4. Expect: progress, then a success message. No code to type.
5. Console: the device appears within two minutes, in the right group, online.
6. `Get-Service DSSOneAgent` is Running.

## 2. Same install, code not in a download record

Copy the installer to a USB stick, run it from there (this drops the download
record), or download the link with `?embed=1`. Expect the install still
enrols. If it does not, the file name's code or the stamp is missing.

## 3. Upgrade on machine B

1. Run the new installer over the running agent.
2. Expect: success, no 1603. The service is Running afterward, still the same
   device in the console (same identity, not a second row).
3. If it fails, collect `%TEMP%\DSSOneSetup-install.log` and
   `C:\ProgramData\DSS ONE\install-error.txt`. Search the log for
   `Return value 3` and for `2753`. A 2753 on `dssone_agent.exe` means the
   File table versions are missing: `msiinfo export DataspaceOneAgent.msi File`
   must show a Version on every `.exe` (scripts/build-msi.sh checks this).

## 4. Many devices

1. Install the MSI silently with the fleet token:
   `msiexec /i DataspaceOneAgent-x64.msi TOKEN=<token> /qn /l*v msi.log`.
2. Expect exit code 0 and the device in the console.
3. `msiexec /x DataspaceOneAgent-x64.msi UNINSTALLCODE=<code> /qn` removes it;
   without the code a protected removal is refused.

## 5. Signing

On the installer and the MSI: `Get-AuthenticodeSignature` is Valid, the
publisher is the one you expect, and the timestamp is present. Note whether
the certificate chains to a publicly trusted root; if it does not, expect
antivirus and SmartScreen warnings and say so in the release notes.

## 6. Antivirus

If a product blocked anything, submit the file to its vendor as a false
positive with the file hash, and note the ticket number here. Repeat step 1
after the vendor clears it.

## Pass or fail

Pass only if steps 1, 3 and 4 succeed. Steps 2, 5 and 6 are recorded, and a
failure in them is a known issue in the release notes, not a silent pass.
