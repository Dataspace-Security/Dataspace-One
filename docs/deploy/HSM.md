# Key managers and HSMs: where the deployment key lives

What is protected: the deployment key-encryption key (KEK). Every signing key
the control plane holds -- the bundle and patch signing keys, each tenant's
agent CA, the backup signing key -- is stored sealed under a data key, and the
data key is wrapped by the KEK (`internal/server/pki` envelope sealing). With a
key manager configured, the KEK never exists in the server: it lives in the key
manager, which wraps and unwraps the data keys on request
(`internal/server/kms`), logs every unwrap in the customer's own audit trail,
and can be revoked to make the whole store unreadable.

## Supported key managers

| `DLP_KMS_BACKEND` | Service | HSM-backed when |
|---|---|---|
| `vault` (default) | HashiCorp Vault Transit | Vault Enterprise with an HSM seal or managed keys (PKCS#11 to your HSM) |
| `aws` | AWS KMS | the key is in a CloudHSM custom key store, or always FIPS 140-3 L3 in KMS |
| `azure` | Azure Key Vault, Azure Managed HSM | the key is an RSA-HSM key (Premium vault) or lives in a Managed HSM (`*.managedhsm.azure.net`) |
| `gcp` | Google Cloud KMS | the key's protection level is `HSM` (Cloud HSM) or `EXTERNAL` (EKM) |

Settings are `DLP_KMS_*` (and `DLP_KMS_NEXT_*` for a rekey); the same
`_TIMEOUT` and `_TOKEN_FILE` apply to all of them.

Azure: `DLP_KMS_ADDR=https://<vault>.vault.azure.net` (or the Managed HSM URL),
`DLP_KMS_KEY`, optional `DLP_KMS_KEY_VERSION`, and either
`DLP_KMS_AZURE_TENANT_ID` + `DLP_KMS_AZURE_CLIENT_ID` +
`DLP_KMS_AZURE_CLIENT_SECRET(_FILE)` or `DLP_KMS_TOKEN_FILE` from workload
identity. The application needs the key permissions wrapKey and unwrapKey only.
The wrapped value records the key version, so rotating the key in the vault
needs nothing on our side.

GCP: `DLP_KMS_KEY=projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>` and
`DLP_KMS_GCP_CREDENTIALS_FILE` (a service account key with
`roles/cloudkms.cryptoKeyEncrypterDecrypter` on that key only) or
`DLP_KMS_TOKEN_FILE`. Cloud KMS ciphertext names its own key version.

Every backend is called through a circuit breaker: when the key manager is down,
the server fails fast with "key manager unavailable" and the
`DLPKeyManagerCircuitOpen` alert fires, instead of every request waiting out
two timeouts.

## Why there is no direct PKCS#11 provider

A PKCS#11 provider loads the HSM vendor's C library into the server process.
Every Go binding for it (miekg/pkcs11 and its forks) does that through cgo,
and the server is a static, cgo-free binary on a scratch image, cross-compiled
and reproducibly built (`docs/adr/0009`). A vendor `.so` would make the build
platform-specific, the image non-scratch, and the reproducibility claim false,
for every customer, to serve the few whose HSM has no network key manager in
front of it. Each row above reaches the same hardware through a network API
the vendor supports, with the HSM's own audit and access control. If your HSM
has only PKCS#11, put Vault Enterprise in front of it (its Transit engine can
use a PKCS#11 managed key, or Vault can be sealed by the HSM) and use the
`vault` backend.

## What the HSM does not cover

Signing itself happens in the server's memory with the unwrapped signing key:
the HSM protects the keys at rest and gates every unwrap, not every signature.
Moving signing into the HSM (an asymmetric Sign call per bundle) is possible
with Cloud KMS, Key Vault and AWS KMS asymmetric keys and is not built; the
threat model (`docs/THREAT_MODEL.md`) records the residual risk.
