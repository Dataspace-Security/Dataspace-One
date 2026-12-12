# ADR 0024: installers people download and double-click

Status: accepted, 2026-12-09.

## Context

People install the agent on their own computers by downloading a file and
opening it, then approving the administrator prompt. There is no command line,
no code to type and no settings file. This is a multi-tenant service, so every
device must land in the right organisation, workspace and device group. That
has to come from the download itself.

## Decision

**A download link carries an enrolment code:**
`https://<console>/dl/<code>/<installer>`.
- The code (`dsone1.`, the agent address and an enrolment token) is the one
  "Add devices" mints. The token belongs to one workspace, its organisation,
  one device group and optionally a site (`enrollment_tokens`).
- A device that installs from the file enrols with it, so it lands exactly
  there and nowhere else.
- The route is public, like `/downloads/agent/`. It checks the code's form,
  and enrolment decides whether the token is still usable (unrevoked,
  unexpired, uses left).
- Responses are `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

**Windows: `DSSOneSetup.exe`** (`cmd/dssone-setup`).
- A GUI program with the MSI inside it.
- The server serves the signed setup byte for byte, named with the code, so
  every customer gets the same file. A file that differs for every download
  has no reputation, and antivirus products (Trend Micro's among them)
  blocked it as an unknown executable. With `?embed=1` it stamps the code
  into the file instead, at the end of the Authenticode certificate table,
  whose sizes it updates (`installtag.Stamp`); the signature stays valid.
- Double-click → the Windows administrator prompt → "Install the DSS ONE agent
  on this computer?", naming the organisation's server → Windows Installer's
  own progress bar (`msiexec /passive` with `TOKEN=`) → a success or failure
  message, with the agent's reason when it has one.
- The setup reads the code from a stamp if there is one, then from the
  Zone.Identifier stream Windows writes on downloads (it records the link),
  then from the file name.

**Linux: `.deb` and `.rpm`.**
- The server adds the code to a `.deb`'s contents as
  `/usr/share/dssone-agent/enrolment-code`, root-only (`installtag.StampDeb`;
  gzip is pinned in nfpm). dpkg does not check signatures on a downloaded
  .deb, so this is sound.
- The install step reads the code, enrols, and empties the file.
- An `.rpm` is signed over its payload, so it is not changed. The code is in
  its name, and in the `user.xdg.origin.url` attribute Chrome and Firefox set
  on downloads.
- The software centre does not say which file it installed, so the install
  step (`dssone-agent find-download-code`) looks at the newest DSS ONE package
  downloaded in the last six hours in people's Downloads folders.

**macOS: `.dmg` (or `.pkg`).**
- Both are signed and notarised over their contents, so neither is changed.
  The code is in the name, and in the `kMDItemWhereFroms` attribute every
  macOS browser records.
- Installer.app passes the package path to the install step. For a `.pkg`
  opened from a mounted `.dmg`, the step finds the disk image behind the
  volume (`hdiutil info`) and reads that.

**The console** ("Add devices", one device) offers the real installer for
each system. "Download installer" is a plain navigation, so the browser
records the address, and "Copy download link" gives a link to send to people.
It says which group the device will join. The terminal command stays below,
for IT staff.

**MDM and fleet tools keep the MSI and `.pkg`** with the code as a property
or setting.

**When nothing came with the file, the person is asked for the link.** This
is the one place anything is typed. A pasted link or a bare code both work.
- **Windows:** the setup shows Windows' own input box before the
  administrator prompt, and hands the code to its elevated copy in a private
  temporary file, never on a command line.
- **macOS:** the installer's step shows a dialog to the person at the screen
  (`osascript` in their session).
- **Linux:** the install step shows a zenity or kdialog window in the
  signed-in desktop. If nobody can be asked then, "Connect to your
  organisation" is in the application menu and opens at sign-in while the
  machine is not connected. It asks for the link, then installs through the
  desktop's administrator prompt (`pkexec`), with the code on standard input
  (`install -token-stdin`).

**Where things go on the endpoint.** The agent's folder is DSSONE:
`C:\ProgramData\DSSONE`, `/Library/Application Support/DSSONE` and
`/var/lib/dssone` (per-user installs: `%LOCALAPPDATA%\DSSONE`, and the
equivalents on the other systems).
- Downloaded patches wait in its `Patches` folder.
- An agent from before is moved over at its next install, upgrade or start,
  and a service registered with the old folder is pointed at the new one.

**Patches are downloaded by the endpoint, never through the server.** This is
vendor first, for every rollout including fleet ones, so a thousand endpoints
do not funnel through the control plane.
- An endpoint fetches the vendor's address itself, after trying its site's
  relay and neighbours.
- A package with no vendor address (imported, offline) comes from the object
  store by presigned link. It is streamed through the server only when the
  store cannot presign.

## Consequences and limits

- A link is as much a secret as its code: whoever has it can enrol a device
  into that workspace and group, until the token is used up, expires or is
  revoked. The one-device flow mints single-use codes.
- A macOS or `.rpm` file that is renamed and has lost its download attribute
  (copied through a file share, for example) does not know its workspace. The
  person is then asked for the link.
- Windows and `.deb` files carry the code inside, so renaming or passing them
  on keeps it.
- The Windows setup has not been run on Windows, nor the macOS path on a Mac.
  The stamping is tested, including a real `dpkg-deb` reading a stamped
  package and Go's PE reader on a stamped Windows build.
