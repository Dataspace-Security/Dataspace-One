# Signing the agent installers

The release and deploy workflows build the agent's packaged installers on every
run: `DataspaceOneAgent-x64.msi`, `DataspaceOneAgent-<version>.pkg`,
`dssone-agent_<version>-1_<arch>.deb` and `dssone-agent-<version>-1.<arch>.rpm`,
plus apt and yum metadata, and the Windows setup people double-click,
`DSSOneSetup-x64.exe`. **Each is signed only when its secrets exist.**
Without them it is still built and served, unsigned, and `installers.json` says
`"signed": false` for it. The console's Add devices page shows exactly what
`installers.json` says.

Nothing reads a secret except the signing step that needs it. The workflows
pass secrets by name. No secret is written to the repository or printed.

## Secrets to add

Add these under the repository's **Settings › Secrets and variables › Actions**.

| Secret | What it is | Used by |
|---|---|---|
| `WINDOWS_SIGNING_CERT` | Base64 of a PKCS#12 (`.pfx`) file holding the Authenticode code-signing certificate, its chain and its private key | `scripts/sign-windows.sh` (osslsigncode), `SIGNING_MODE` `pfx` |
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

Optional repository **variables** (not secrets): `WINDOWS_TIMESTAMP_URL`, an
RFC 3161 timestamp server (default `http://timestamp.digicert.com`), and
`SIGNING_MODE`, which picks the Windows signer (below).

A base64 value for a secret: `base64 -w0 cert.pfx` (Linux) or
`base64 -i cert.p12` (macOS).

## Windows signers (`SIGNING_MODE`)

`scripts/sign-windows.sh` signs any `.exe`, `.dll` or `.msi` it is given,
verifies each with `osslsigncode verify`, and only then records it in
`SIGNATURES`. A file that does not verify stays unsigned and the step fails.
(`scripts/sign-msi.sh` still works; it runs `sign-windows.sh`.)

| `SIGNING_MODE` | Signer | Needs | State |
|---|---|---|---|
| unset | `pfx` when `WINDOWS_SIGNING_CERT` is set, otherwise nothing is signed (the step says so and passes) | | |
| `none` | nothing is signed | | |
| `pfx` | osslsigncode with a `.pfx` | `WINDOWS_SIGNING_CERT`, `WINDOWS_SIGNING_PASSWORD` | Working |
| `internal-ca` | osslsigncode with a `.pfx` from **your own CA** (`scripts/internal-ca.sh`); verified against the root in the `.pfx` | `WINDOWS_SIGNING_CERT`, `WINDOWS_SIGNING_PASSWORD` | Working; trusted only on machines that have your root ([internal-signing.md](internal-signing.md)) |
| `sslcom-esigner` | SSL.com eSigner, through SSL.com's CodeSignTool | `ESIGNER_USERNAME`, `ESIGNER_PASSWORD`, `ESIGNER_CREDENTIAL_ID`, `ESIGNER_TOTP_SECRET` (secrets), `CODESIGNTOOL_DIR` | **Stub**: names what is missing, and fails even when configured |
| `certum-simplysign` | Certum SimplySign, through osslsigncode and Certum's PKCS#11 library | `CERTUM_PKCS11_MODULE`, `CERTUM_CERT_FILE`, `CERTUM_KEY_ID` (a PKCS#11 URI), optional `CERTUM_PIN` | **Stub**: as above |

The stubs exist so a cloud-HSM certificate can be dropped in without touching
the workflows: finish the `sign_*` function for the provider in
`scripts/sign-windows.sh` (its comment gives the command), keep the verify and
`SIGNATURES` part, and set the variable. Neither has been run against a real
account. Two things to know: CodeSignTool takes its password on the command
line, and SimplySign unlocks its key with a one-time code from Certum's phone
app, so unattended CI needs whatever Certum offers for that. The workflows pass
only `SIGNING_MODE` and the `WINDOWS_*` values today; add the provider's
secrets to the signing steps' `env:` when its stub is finished.

What gets signed on Windows, in order: the programs the MSI packs
(`dssone-agent`, `dssone-browser-host`, `dssone-session`), then the MSI, then
`DSSOneSetup-x64.exe`, which embeds that MSI. The server's per-download code
stamp goes after the signature and keeps it valid.

## Version information and manifest

Every Windows program, signed or not, carries version information (publisher
"Dataspace Security", product, description, version), an application manifest
(Windows 10 and 11; `DSSOneSetup.exe` asks for administrator rights,
everything else runs as invoker) and the product icon. `scripts/winres.sh`
generates them with a pinned go-winres before each Windows `go build`
(`build-release.sh`, `build-setup-exe.sh`, the deploy workflow). An unsigned,
nameless executable is what antivirus machine-learning heuristics flag; these
resources, and a signature, are what a legitimate one looks like. go-winres
writes no timestamps, so the release stays reproducible.

## What each signature means, and how it is checked

| Installer | Signed with | Checked by (in CI, before it is recorded) | Console label |
|---|---|---|---|
| MSI, the programs inside it, `DSSOneSetup-x64.exe` | Authenticode (osslsigncode, SHA-256, timestamped) | `osslsigncode verify` (this alone records the `SIGNATURES` line); in a release, `signtool verify /pa` on windows-latest then gates publishing, after the line is recorded | Signed |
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
  cloud HSM. Such a key has no `.pfx` to export, so `SIGNING_MODE=pfx` does
  not apply: finish one of the cloud stubs above (or add another provider,
  such as Azure Trusted Signing or DigiCert KeyLocker, the same way). Keep the
  verify and `SIGNATURES` lines as they are.
- **The raw binaries stay unsigned.** The MSI, the programs inside it and the
  setup are signed; the raw `dssone-agent-*.exe` downloads are not, so the
  release's `SHA256SUMS` still rebuilds byte for byte (ADR-0009). The one-line
  installer downloads those raw binaries, and an agent that updates itself
  takes the raw binary too, so an MSI-installed agent's program is unsigned
  again after a self-update.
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
