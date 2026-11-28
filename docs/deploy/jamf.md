# Deploying the agent to Macs with Jamf Pro

Nothing here has been run on a Mac or in a Jamf instance; there is neither in
this project yet. The pieces are checked as far as they can be without one, as
noted against each.

## What to upload

| Piece | Where | What it does |
| --- | --- | --- |
| `DataspaceOneAgent-<version>.pkg` | `scripts/build-macos-pkg.sh` (needs a Mac; unsigned) | `/usr/local/bin/dssone-agent` and `/usr/local/bin/dssone-browser-host`, universal binaries |
| `install-agent.sh` | `deploy/macos/jamf/` | policy script, priority **After**: enrols with parameter 4 (TOKEN), 5 (SERVER), 6 (PROXY) |
| `uninstall-agent.sh` | `deploy/macos/jamf/` | removal: parameter 4 `purge` to delete the identity, parameter 5 the device's uninstall code while tamper protection is on |
| `dssone-agent-pppc.mobileconfig` | `deploy/macos/profiles/` | Full Disk Access (code requirement is a placeholder until the agent is signed) |
| `dssone-agent-login-items.mobileconfig` | `deploy/macos/profiles/` | keeps the LaunchDaemon from being switched off in Login Items |
| `dssone-extension.mobileconfig` | `deploy/macos/profiles/` | force-installs the DSS ONE browser extension in Chrome and Edge (below) |

The profiles are parsed with Python's `plistlib` and checked for the keys and
identifiers that matter in `deploy/macos_profiles_test.go`.

## The browser extension

`dssone-agent install` on a Mac registers the extension's native messaging
host with Chrome, Edge and Chromium
(`/Library/Google/Chrome/NativeMessagingHosts/com.dataspace.dlp.json` and the
like), pointing at `/usr/local/bin/dssone-browser-host`. It does **not** put
the extension into the browsers, because it cannot: on macOS, Chrome and Edge
read force-install policy only from managed preferences installed by an MDM
profile, and honour an install from outside their stores only on an
MDM-managed Mac.

So the extension comes from the profile:

1. Open `deploy/macos/profiles/dssone-extension.mobileconfig` and replace
   `REPLACE_WITH_CONSOLE_ORIGIN` (twice) with your console's host, so each
   entry reads
   `kjmlincpmmlchhfolkpeodjfbdbfedah;https://one.example.com/downloads/extension/update.xml`.
   The ID is the extension's fixed ID; the update manifest and the signed
   package are served by your DSS ONE server (they exist when the server's
   `-agent-dist-dir` holds `dssone.crx`; check by opening the URL).
2. In Jamf Pro: **Computers > Configuration Profiles > Upload**, scope it to
   the same computers as the agent policy.
3. On a Mac, `chrome://policy` and `edge://policy` should then list
   `ExtensionInstallForcelist` with that entry, and the extension appears in
   `chrome://extensions` as installed by your organisation.

It holds two payloads, `com.google.Chrome` and `com.microsoft.Edge`. If you
already push a Chrome or Edge profile with its own `ExtensionInstallForcelist`,
add the entry to that list instead: two profiles setting the same key for the
same browser do not merge.

The agent reports on each heartbeat whether a profile names the extension
(read from `/Library/Managed Preferences`), and the device page shows it under
Protection. An extension that is installed but not reporting on a Mac is
expected for a system install today: see "Linux and macOS limitation" in
[browser-extension.md](browser-extension.md).

What is not covered: Safari (no extension), Brave (no documented machine-wide
native host location on macOS; it is registered per user by `install -user`),
and Firefox (blocked on Mozilla signing; see
[browser-extension.md](browser-extension.md)).
