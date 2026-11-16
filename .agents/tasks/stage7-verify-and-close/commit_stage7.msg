Stage 7 verify-and-close: e2e CA-KEK sealer + provisioning artifacts

e2e/seed: mint a real ed25519 bundle signing key (pki.NewSigningKey + a
rawSealer identity adapter for the KEK-free path) instead of a 26/34-byte
placeholder that pki.LoadSigningKey rejects and EnsureSigningKey never
replaces — the seeded row would 500 on the first real /bundles/publish and
never self-heal. run.sh now detects operator KMS/_FILE key config
(DLP_KMS_ADDR / DLP_CA_KEK_FILE) and defers to it instead of forcing the
zero-byte default; byte-identical otherwise.

deploy/gpo: GPO + fleet provisioning for the Windows rollout (drive-letter
mapping, removable/WPD write guards, extension + native-host force-install,
psexec/WinRM fleet deploy) authored against the real MSI props
(SERVER/TOKEN), service name, and 6-field `dssone-agent status` output.

deploy/examples/policies.json: the 4 core policies in the bundle wire
shape ([]policy.Policy) with a guard test (deploy/policies_test.go).
Fixes the doc's shadow-IT domain patterns, which were silent no-ops: the
evaluator only supports a leading `*.` wildcard, so `*wetransfer.com`
et al. matched no host and would ship armed but dead.

web/extension: synchronous capture-phase drop listener that inspects each
dropped file before the dropzone receives it (check/resolve/notice,
fail-open on error) + 11 vitest cases.

IMPLEMENTATION.md: ops playbook rewritten against the current tree (fail-open
location, tenancy/edition, real CLI surface, MSI properties, native-host
target, metric names, isNoise) with all credentials sanitized to
placeholders.
</content>
