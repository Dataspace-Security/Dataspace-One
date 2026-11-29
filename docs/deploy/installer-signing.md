# Signing the agent installers

The release and deploy workflows build the agent's packaged installers on every
run: `DataspaceOneAgent-x64.msi`, `DataspaceOneAgent-<version>.pkg`,
`dssone-agent_<version>-1_<arch>.deb` and `dssone-agent-<version>-1.<arch>.rpm`,
plus apt and yum metadata. **Each is signed only when its secrets exist.**
Without them it is still built and served, unsigned, and `installers.json` says
`"signed": false` for it. The console's Add devices page shows exactly what
`installers.json` says.

Nothing reads a secret except the signing step that needs it. The workflows
pass secrets by name. No secret is written to the repository or printed.

## Secrets to add

Add these under the repository's **Settings › Secrets and variables › Actions**.

| Secret | What it is | Used by |
|---|---|---|
| `WINDOWS_SIGNING_CERT` | Base64 of a PKCS#12 (`.pfx`) file holding the Authenticode code-signing certificate, its chain and its private key | `scripts/sign-msi.sh` (osslsigncode) |
| `WINDOWS_SIGNING_PASSWORD` | The `.pfx` password | same |
| `APPLE_DEVELOPER_ID_APPLICATION` | Base64 `.p12`: the **Developer ID Application** certificate and key. It signs the agent binaries inside the package, with the hardened runtime, which notarization requires | `scripts/macos-keychain.sh`, `build-macos-pkg.sh` |
| `APPLE_DEVELOPER_ID_APPLICATION_PASSWORD` | Its `.p12` password | same |
| `APPLE_DEVELOPER_ID_INSTALLER` | Base64 `.p12`: the **Developer ID Installer** certificate and key, which signs the `.pkg` | `scripts/macos-keychain.sh`, `sign-macos-pkg.sh` (productsign) |
| `APPLE_DEVELOPER_ID_INSTALLER_PASSWORD` | Its `.p12` password | same |
| `APPLE_NOTARY_APPLE_ID` | The Apple ID that submits to the notary service | `sign-macos-pkg.sh` (notarytool) |
| `APPLE_NOTARY_PASSWORD` | An app-specific password for that Apple ID | same |
| `APPLE_NOTARY_TEAM_ID` | The Apple developer team ID | same |
| `LINUX_GPG_KEY` | ASCII-armoured GPG **private** key that signs the `.rpm` packages and the apt/yum metadata | `sign-linux-packages.sh` (rpmsign), `build-linux-repo.sh` |
| `LINUX_GPG_PASSPHRASE` | Its passphrase (leave empty if it has none) | same |

Optional repository **variable** (not a secret): `WINDOWS_TIMESTAMP_URL`, an
RFC 3161 timestamp server. The default is `http://timestamp.digicert.com`.

A base64 value for a secret: `base64 -w0 cert.pfx` (Linux) or
`base64 -i cert.p12` (macOS).

## What each signature means, and how it is checked

| Installer | Signed with | Checked by (in CI, before it is recorded) | Console label |
|---|---|---|---|
| MSI | Authenticode (osslsigncode, SHA-256, timestamped) | `osslsigncode verify` (this alone records the `SIGNATURES` line); in a release, `signtool verify /pa` on windows-latest then gates publishing, after the line is recorded | Signed |
| .pkg | productsign with Developer ID Installer; binaries codesigned; notarized and stapled | `pkgutil --check-signature`, `xcrun stapler validate`, `spctl --assess --type install` | Notarized (or Signed, when only signed) |
| .rpm | `rpm --addsign` (GPG) | `rpm -K` against only the exported public key | Signed |
| .deb | not signed per package: apt checks the repository, not the file | the apt repository's `InRelease` by `gpgv`; the manifest marks a `.deb` "apt-repository" only when that verified `InRelease` lists the `Packages` hash and `Packages` lists the `.deb`'s hash | Signed repo |
| apt / yum metadata | GPG (`InRelease`, `Release.gpg`, `repodata/repomd.xml.asc`) | `gpgv` against the exported key | Signed repo |

Each check that passes writes a line to `SIGNATURES`: the file's SHA-256, its
name, the scheme, and the check. `cmd/dssone-installer-manifest` marks a file
as signed only when such a line exists **and** its hash matches the file. If a
file changes after it was verified, the build fails rather than carrying the
claim over. The server checks `installers.json` against the files and
`SHA256SUMS` when it starts, and refuses to start on a mismatch.

## Things to know before adding the certificates

- **Windows: a hardware-backed key.** Since 2023 the CA/B Forum has required
  new code-signing keys, OV and EV alike, to live on a hardware token or a
  cloud HSM. Such a key has no `.pfx` to export. In that case, replace the
  `osslsigncode sign` call in `scripts/sign-msi.sh` with your vendor's signer
  (for example Azure Trusted Signing, DigiCert KeyLocker, or a PKCS#11
  engine). Keep its verify and `SIGNATURES` lines as they are.
- **Only the MSI is Authenticode-signed.** The raw `dssone-agent-*.exe` binaries
  stay unsigned, so the release's `SHA256SUMS` still rebuilds byte for byte
  (ADR-0009). The one-line installer downloads those raw binaries.
- **macOS needs both Developer ID certificates.** Apple refuses to notarize a
  package whose binaries are not signed with the hardened runtime. Signed
  without the `APPLE_NOTARY_*` secrets, the package is recorded as signed but
  not notarized, and the console says "Signed", never "Notarized".
- **The PPPC profile** (`deploy/macos/profiles`) still has a placeholder code
  requirement. Update it to the Developer ID Application team once the
  binaries are signed.
- **Linux repository.** The server serves the agent folder as an apt flat
  repository and a yum repository (see `docs/deploy/linux.md`). While the
  metadata is unsigned, clients need `[trusted=yes]` (apt) or `gpgcheck=0`
  (dnf). Don't keep that once `LINUX_GPG_KEY` is set.

## Where it runs

- `.github/workflows/release.yml`: the `installers-*` jobs build, sign, verify
  and attach every installer to the release, with `installers.json`,
  `SIGNATURES` and `SHA256SUMS.installers`.
- `.github/workflows/deploy-temps.yml`: builds the MSI, `.deb` and `.rpm` into
  the server image's agent folder (`-agent-dist-dir`), signs them when the
  Windows and Linux secrets exist, and writes `installers.json` and
  `SHA256SUMS` with `scripts/finish-agent-dist.sh`. The `.pkg` needs a Mac, so
  it comes from the release only.
- `.github/workflows/install-matrix.yml` (nightly): builds unsigned and fails
  if anything claims to be signed.

For a self-hosted server, copy the release's installers, `SIGNATURES` and the
raw binaries into the agent folder, extract `installers-repodata.tar.gz` there,
then run `scripts/finish-agent-dist.sh <folder> <version>`.
