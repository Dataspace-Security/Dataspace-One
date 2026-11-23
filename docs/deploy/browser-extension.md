# The DSS ONE browser extension: what installing the agent does

Browser coverage (uploads and pastes, the channel most data leaves by) needs
two things on a machine:

1. **The native messaging host.** The extension talks to the agent only
   through `dssone-browser-host`, and a browser starts a host only when it is
   registered with it and its manifest names the extension's ID.
2. **The extension itself**, put into the browser by a force-install policy
   (`ExtensionInstallForcelist`, `"<id>;<update.xml URL>"`) so a user cannot
   remove it.

`dssone-agent install` now does both, as far as each platform allows, and
`dssone-agent uninstall` takes away exactly what it added. The code is
`internal/agent/browserinstall`; what it writes is pinned by tests there.

| | |
| --- | --- |
| Extension ID | `kjmlincpmmlchhfolkpeodjfbdbfedah`, fixed by the public `key` in `web/extension/manifest.json` |
| Native host name | `com.dataspace.dlp` |
| Update manifest | `https://<console>/downloads/extension/update.xml` |
| Package | `https://<console>/downloads/extension/dssone.crx` (CRX3, signed) |

The server publishes the last two when `dssone.crx` is in its
`-agent-dist-dir`; it writes `update.xml` itself from `-base-url`, with the
package's SHA-256, so a browser refuses a package that does not match. The
one-line installers pass the update URL to `install` automatically when the
server has an extension; the MSI and the Linux packages take it as a setting.

## What is honoured where

| | Native host | Force-install policy written | Honoured by the browser |
| --- | --- | --- | --- |
| **Windows**, system install (MSI, installer as admin) | HKLM keys for Chrome, Edge, Chromium, Brave → `C:\Program Files\Dataspace One\com.dataspace.dlp.json` | HKLM `SOFTWARE\Policies\{Google\Chrome,Microsoft\Edge}\ExtensionInstallForcelist`, next free numbered value | **Only on machines joined to Active Directory or Entra ID, enrolled in MDM (Intune), or (Chrome) in Chrome Browser Cloud Management.** |
| **Windows**, per-user (`-user`) | HKCU, same keys | no (needs admin) | – |
| **Linux**, system | `/etc/opt/chrome`, `/etc/chromium`, `/etc/opt/edge` `…/native-messaging-hosts/com.dataspace.dlp.json` | `…/policies/managed/dssone.json` for Chrome, Chromium, Edge | yes |
| **Linux**, per-user | `~/.config/{google-chrome,chromium,microsoft-edge,BraveSoftware/Brave-Browser}/NativeMessagingHosts` | no | – |
| **macOS**, system | `/Library/Google/Chrome`, `/Library/Microsoft/Edge`, `/Library/Application Support/Chromium` `…/NativeMessagingHosts` | **no: macOS browsers read policy only from MDM profiles** | push `deploy/macos/profiles/dssone-extension.mobileconfig` ([jamf.md](jamf.md)) |
| **macOS**, per-user | `~/Library/Application Support/…/NativeMessagingHosts` | no | – |
| **Firefox** | not registered | not written | blocked: needs a Mozilla-signed XPI (see below) |

### Windows: the managed-machine rule

Chrome and Edge on Windows ignore a force-install of an extension from outside
their own stores unless the machine is managed: joined to an Active Directory
domain, joined to Entra ID or enrolled in MDM, or (Chrome only) enrolled in
Chrome Browser Cloud Management. On an unmanaged home or small-office PC the
policy shows in `chrome://policy` and the extension is not installed.

The agent writes the policy anyway (it starts working the day the machine is
enrolled) and says so at install time. It also reports, on every heartbeat,
whether the machine looks managed, so the device page can say why the
extension is not reporting: *"Not domain/MDM-managed: Chrome ignores off-store
force-install; use the Chrome Web Store listing (pending) or enrol the
machine."*

What removes the limitation is a store listing (Chrome Web Store, Microsoft
Edge Add-ons). Those need developer accounts that are on the procurement list
and not in hand. Until then, unmanaged Windows machines need the extension
installed by hand, or enrolment.

### Existing policy is left alone

- **Windows:** our entry goes in the first free numbered value of the
  forcelist key; an entry for our ID that is already there (from a GPO, or an
  earlier install) is updated in place, never duplicated. Uninstall deletes
  only entries naming our ID and renumbers the ones after it so Chrome, which
  reads `1`, `2`, … up to the first gap, still sees them. A gap someone else
  left is not closed by uninstall; install fills the first one, since that is
  the only slot Chrome is sure to read, which also makes any entries after it
  readable again.
- **Linux:** the agent owns `dssone.json` and nothing else. If another file in
  the same `policies/managed` directory also sets `ExtensionInstallForcelist`,
  the browser uses only one of the two; install warns, and the fix is to merge
  our entry into that file.

### Linux and macOS: how the host reaches a system agent

The browser host runs as the signed-in user; a system agent runs as root and
keeps its state where only root can read it. So a system agent serves the
browser channel from a runtime directory of its own, not from its state
directory:

| | Socket | Directory created by |
| --- | --- | --- |
| Linux | `/run/dssone/browser.sock` | systemd (`RuntimeDirectory=dssone` in the unit), or the agent |
| macOS | `/var/run/dssone/browser.sock` | the agent, at start |

The directory is root-owned and 0755, so only root can put a socket there; the
socket is 0666, so every signed-in user's host can connect. The agent asks the
kernel which user each connection belongs to and records browser events
against that user. A per-user install keeps its socket, 0600, in its own state
directory, and the host looks there second. Details: [docs/AGENT.md](../AGENT.md),
"How the browser host reaches the agent".

Agents before this change put the socket in the state directory, where the
host could not reach it: on those, the extension installed and let everything
through, and the device page showed it as not reporting. The fix is in both
`dssone-agent` and `dssone-browser-host`, and the agent's self-update replaces
only `dssone-agent`, so a fleet needs the new **package** (deb, rpm, macOS pkg)
for the browser channel to start working.

## Settings

| Route | How to give the update URL |
| --- | --- |
| One-line installer | automatic, when the server serves an extension |
| MSI | `EXTENSION_UPDATE_URL=https://one.example.com/downloads/extension/update.xml` |
| deb / rpm / macOS pkg | `EXTENSION_UPDATE_URL=` in `/etc/dssone/agent.env` |
| By hand | `dssone-agent install <code> -extension-update-url https://…/update.xml` |

It is remembered in the agent's state directory, so an upgrade without it keeps
it. `-extension-update-url none` stops the agent writing policy (for a fleet
whose policy comes from GPO or MDM instead); the native host is still
registered. `dssone-agent uninstall -keep-browser` (or `DSSONE_KEEP_BROWSER=1`
in its environment, which is what the installers set, since the agent they
call may predate the flag) leaves both in place when the agent is being
replaced, so the browser does not drop the extension and its local state in
between.

The group policy script in `deploy/gpo/` remains an alternative for AD fleets
that prefer policy to come from GPO.

## Building and signing the package

`scripts/build-extension.sh` packs `web/extension` into `dssone.crx` with
`cmd/dssone-crx` (there is no Chrome in the build). The package must be signed
with the private key matching the manifest's `key`, or it installs under a
different ID than every policy names; the script refuses a key that does not
match. The key is the `DSSONE_EXTENSION_KEY` secret in CI (release and Temps
deploy workflows); without it they publish no extension rather than a wrong
one. `DEV=1` signs with a throwaway key for trying the build.

Checked here: the package parses and verifies as CRX3 in tests; Chrome 158's
own `--pack-extension` output parses with the same code and gives the same
ID; the unpacked extension and the archive inside `dssone.crx` both load in
headless Chrome as `kjmlincpmmlchhfolkpeodjfbdbfedah`. Not checked: a browser
installing the CRX through a force-install policy (that needs root on Linux or
a managed Windows/Mac machine).

## Firefox: blocked on signing

Firefox installs only Mozilla-signed extensions (an unlisted AMO submission is
enough), and its MV3 runs the background as an event page rather than a
service worker, so the manifest needs a Firefox variant
(`browser_specific_settings.gecko.id`, `background.scripts`). Its native host
manifest uses `allowed_extensions` instead of `allowed_origins`, and policy is
`policies.json` / `ExtensionSettings`. None of that is built: it waits on an
AMO developer account, which joins the procurement list beside the Chrome Web
Store and Edge Add-ons accounts.
