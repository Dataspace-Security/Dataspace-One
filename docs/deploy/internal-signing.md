# Signing the agent without buying a certificate

This page covers Windows, Linux, macOS and the other things the product signs. Windows
comes first and takes most of the page. Sections: [Windows](#manual-setup),
[Linux](#linux), [macOS](#macos), [what is already signed with your own keys](#already-your-own-keys).

## Automatic setup (recommended)

Nothing to buy, and nothing to create or paste by hand except one token, once:

1. Save a fine-grained personal access token for this repository (permissions: **Secrets**
   and **Variables**, read and write) as the repository secret **`SIGNING_ADMIN_TOKEN`**. GitHub
   does not let a workflow's own token write secrets, so this one step cannot be removed.
2. Run the **Signing setup** workflow once (Actions › Signing setup › Run workflow, mode
   `init`).

That is all. The workflow makes the Windows signing CA and the Linux GPG key and stores them
as the secrets and variables the build reads, and sets `SIGNING_MODE=internal-ca`. From then on:

* **Signing is automatic.** Every release and deploy signs the Windows programs, the MSI and
  the setup exe, and signs the Linux packages and repository.
* **Renewal is automatic.** The workflow runs monthly and reissues the Windows signing
  certificate when it is within 90 days of expiry. Machines need no change, because they trust
  the root, which does not change.
* **Trust is automatic on enrolment.** The build publishes the public root as
  `signing-root.crt` beside the agent downloads. The one-line Windows install
  (`irm <console>/install/windows.ps1 | iex`), run as administrator, trusts that root on the
  machine, checking it against the SHA-256 written into the script and `SHA256SUMS`, and
  enrols the machine in the same step. No Group Policy is needed. (The root is limited to code
  signing, so this does not make the machine trust it for websites.) The script gets its trust
  from your console's origin, as it already does for the agent binary: someone who controls
  that origin could serve a different agent too.

What this costs. For renewal to run with nobody present, the **root key is stored as a
repository secret**. Anyone who can read the repository's secrets, or run workflows that use
them, could mint code-signing certificates your machines trust. The alternative is to keep the
root key offline and renew by hand (the manual steps below). Choose by who can touch your
repository's secrets. Replacing the root (`force`) makes machines that trusted the old one
reject new builds, so the workflow refuses unless you say so.

The manual steps below are for doing it without the workflow, or for Group Policy
distribution to machines that are not enrolled through the install script (MSI deployments
through Intune or Configuration Manager, for example).

A public code-signing certificate costs money and, since 2023, must live on a hardware
token or a cloud HSM. For machines you manage, you can sign with a certificate from **your
own certificate authority** instead. It costs nothing and the existing build signs with it.

**What it gives you, and what it does not.** Windows and Defender accept the signature, and
show "Dataspace Security" as the publisher, **only on machines that trust your root
certificate**. On any other machine the agent is as unsigned as before and SmartScreen still
warns. So it fits your own fleet and customers who agree to deploy your root; it does not fit
a public download. It also does not sign the kernel minifilter driver: Windows loads only
Microsoft-signed drivers when Secure Boot is on (`deploy/shims/windows/SIGNING_CHECKLIST.md`).

> Nothing here has been run on a Windows machine. The signing and verification below were
> run on Linux with `osslsigncode`; the Windows trust script and the Group Policy steps are
> written from Microsoft's documentation. Try them on one machine first.

## Manual setup

### 1. Create the CA and the signing certificate (once)

On a trusted workstation, with `openssl`:

```sh
export ROOT_CA_PASSPHRASE=...        # protects the root key
export SIGNING_PFX_PASSWORD=...      # protects the signing key and signing.pfx
scripts/internal-ca.sh init signing-ca
```

This makes, in `signing-ca/` (git-ignored; keys never go in the repository):

| File | What | Where it goes |
|---|---|---|
| `root.key` | The root CA's private key, encrypted | **Offline.** Copy it somewhere safe and delete it from the workstation. It is needed only to issue a new signing certificate. |
| `root.crt` | The root certificate (public) | Every machine that should trust the agent |
| `signing.crt` | The code-signing certificate (public), valid 2 years | Trusted Publishers on those machines |
| `signing.pfx` | Certificate, chain and key | The `WINDOWS_SIGNING_CERT` secret |

The script prints the root's SHA-256 fingerprint. Write it down; machines check it.

### 2. Tell the build to sign

In the repository's **Settings › Secrets and variables › Actions**:

* secret `WINDOWS_SIGNING_CERT`: `base64 -w0 signing-ca/signing.pfx`
* secret `WINDOWS_SIGNING_PASSWORD`: the `SIGNING_PFX_PASSWORD` you chose
* variable `SIGNING_MODE`: `internal-ca`

The release and deploy workflows then sign the programs the MSI packs, the MSI and the setup
exe, and verify each against your root (`scripts/sign-windows.sh`; see
[installer-signing.md](installer-signing.md)). `installers.json` records them as signed.
Signatures are timestamped (`WINDOWS_TIMESTAMP_URL`, default DigiCert's free timestamp
server), so they stay valid after the signing certificate expires.

### 3. Make the machines trust it

`deploy/gpo/trust-signing-ca.ps1` imports the root into Trusted Root and the signing
certificate into Trusted Publishers, after checking the root's SHA-256 against the one you
pass. Pick one:

* **Group Policy (domain machines).** Either run the script as a computer **startup script**
  from a share the machines can read, or in the GPO editor import the two certificates by
  hand: *Computer Configuration › Policies › Windows Settings › Security Settings › Public Key
  Policies*, `root.crt` under **Trusted Root Certification Authorities** and `signing.crt`
  under **Trusted Publishers**.
* **Intune (Entra-joined machines).** Run `trust-signing-ca.ps1` as a **platform script**
  (run as SYSTEM). It places the root in Trusted Root and the signing certificate in Trusted
  Publishers in one go. (A *Trusted certificate* profile can also deploy `root.crt` to the
  Root store, but it has no store for Trusted Publishers.)
* **By hand, to test.** On one machine, as administrator:
  `.\trust-signing-ca.ps1 -RootCertPath root.crt -SignerCertPath signing.crt -ExpectedRootSha256 <fingerprint>`

Check on a machine: right-click the installed `dssone-agent.exe` › Properties › Digital
Signatures, or `Get-AuthenticodeSignature "C:\Program Files\Dataspace One\dssone-agent.exe"`
should say `Valid`.

## Renewing

The signing certificate lasts 2 years. Before it expires, with `root.key` back on a trusted
workstation:

```sh
scripts/internal-ca.sh renew signing-ca
```

Update `WINDOWS_SIGNING_CERT`, and deploy the new `signing.crt` to Trusted Publishers.
Agents already signed and timestamped keep their valid signature. The root lasts 10 years.

## Keeping it safe

* The root key can mint a certificate that signs anything your machines will trust. Keep it
  offline, with a passphrase, and few people able to reach it.
* If the signing key leaks, remove its certificate from Trusted Publishers
  (`trust-signing-ca.ps1 -Remove` with that certificate) and issue a new one. This CA publishes
  no revocation list, so removal from the machines is the revocation.
* If you later buy a public certificate, set `SIGNING_MODE` to `pfx` (or a cloud signer) and
  the machines need no change beyond trusting that CA, which Windows already does.

## Linux

Linux needs no certificate authority and nothing to buy. The packages and the apt/yum
repository are signed with a **GPG key you make yourself**, and clients trust it by fetching its
public half from your console.

```sh
export LINUX_GPG_PASSPHRASE=...
KEY_EMAIL=packages@yourcompany.example scripts/internal-gpg.sh signing-gpg
```

Add the secrets the printed steps name (`LINUX_GPG_KEY` is the contents of
`signing-gpg/linux-signing.key.asc`, and `LINUX_GPG_PASSPHRASE`). The build then signs the
`.rpm` files and the repository metadata (`scripts/sign-linux-packages.sh`,
`scripts/build-linux-repo.sh`) and publishes the public key as
`dssone-archive-keyring.gpg` and `RPM-GPG-KEY-dssone`. Clients install the repository as in
[linux.md](linux.md) and keep `gpgcheck` and `repo_gpgcheck` on. Compare the key's fingerprint
with the one the script printed when you first add the repository.

A `.deb` file is not signed on its own, because apt checks the repository's signature, not the
package's. The key expires after 3 years (`KEY_EXPIRY`); make a new one, update the secret and
the clients re-fetch the key.

## macOS

macOS is different, and I have not been able to try it: there is no Mac in the build here.

* **Installed through your MDM (Jamf, Intune, Kandji).** Packages pushed by an MDM are not
  quarantined, so Gatekeeper does not block them. This works today with no Apple account,
  using the profiles in `deploy/macos/profiles` and [jamf.md](jamf.md). The package is
  unsigned, and the scripts say so.
* **Downloaded by a person.** Gatekeeper accepts only software signed with an **Apple
  Developer ID** certificate and notarized by Apple. A certificate from your own CA cannot
  stand in for that, and your own root is not trusted by Gatekeeper however you deploy it. The
  Apple Developer Program costs about US$99 a year, which is the cheap route here, and
  `scripts/sign-macos-pkg.sh` already does the signing and notarizing once the secrets named
  in [installer-signing.md](installer-signing.md) exist.

## Already your own keys

These are signed with keys the product makes and holds, so there is nothing to buy:

* policy bundles and patch content (the per-tenant signing keys; `dssonectl content sign`),
* the browser extension (a CRX3 signed with the extension key),
* the release binaries' provenance (GitHub's build attestation, free).

## What cannot be done without a purchase

* Windows machines you do not manage, and public downloads: SmartScreen reputation needs a
  public certificate.
* The kernel minifilter driver on Secure Boot machines: Microsoft signs it
  (`deploy/shims/windows/SIGNING_CHECKLIST.md`).
* A Mac user downloading the package themselves: Apple Developer ID and notarization.
