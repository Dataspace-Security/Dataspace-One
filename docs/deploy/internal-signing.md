# Signing the Windows agent with your own CA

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

## 1. Create the CA and the signing certificate (once)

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

## 2. Tell the build to sign

In the repository's **Settings › Secrets and variables › Actions**:

* secret `WINDOWS_SIGNING_CERT`: `base64 -w0 signing-ca/signing.pfx`
* secret `WINDOWS_SIGNING_PASSWORD`: the `SIGNING_PFX_PASSWORD` you chose
* variable `SIGNING_MODE`: `internal-ca`

The release and deploy workflows then sign the programs the MSI packs, the MSI and the setup
exe, and verify each against your root (`scripts/sign-windows.sh`; see
[installer-signing.md](installer-signing.md)). `installers.json` records them as signed.
Signatures are timestamped (`WINDOWS_TIMESTAMP_URL`, default DigiCert's free timestamp
server), so they stay valid after the signing certificate expires.

## 3. Make the machines trust it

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
