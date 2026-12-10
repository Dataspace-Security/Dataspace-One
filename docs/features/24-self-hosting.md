# Self-hosting

Running the control plane yourself: on Kubernetes with the Helm chart, on one VM with the
appliance, or on a network with no internet. This page says what each piece does and links
to the guides that walk through it.

PRD items 36 (self-hosted), 46 (support bundles), 25 and 28 (point-in-time recovery), 23
and 24 (control-plane reliability), and the regional distribution and air-gap parts of P2.
Commits 5961855a, 9dd5a817, b5a7eb4f, 11bb58fa and the P2 branch.

## Status

| Status | Items |
| --- | --- |
| Shipped | 10 |
| Partial | 2 |
| Not started | 0 |

## Shipped

### `[x]` Helm chart
`deploy/helm/dssone`, in two shapes: **combined** (one Deployment runs the console, agent
listener, ingest and workers) or **split** (the console with the workers, and the agent
listener with ingest on its own LoadBalancer, scaling separately). Database migrations run
as a pre-install and pre-upgrade Job that alone holds the schema-owning credential.
Ingress, autoscaling, PodDisruptionBudgets and a default-deny NetworkPolicy are included.
Secrets come from a Secret you create, keyed by the server's own `DLP_*` names. Values files
for small, medium, large and 100k+ fleets. Guide: [deploy/helm.md](../deploy/helm.md).

### `[x]` Appliance
`deploy/appliance`: cloud-init plus Docker Compose on one VM, with PostgreSQL, WAL archiving
and nightly base backups. For fleets up to about 1,000 endpoints. Guide:
[deploy/appliance.md](../deploy/appliance.md).

### `[x]` Sizing guide
By endpoint count, with the load model behind each figure:
[deploy/SIZING.md](../deploy/SIZING.md).

### `[x]` Upgrades with rollback
`dssonectl upgrade plan` rehearses every pending migration inside a transaction that is then
rolled back, and refuses a downgrade. `apply` takes the server's own backup first and records
it. `rollback` restores that backup. Migrations only go forward, so rollback is always a
restore. Runbook: [runbooks/upgrade.md](../runbooks/upgrade.md).

### `[x]` Point-in-time recovery
WAL archiving to S3, GCS or a separate disk (refusing to overwrite a different segment), a
restore-to-a-moment script, and a drill in CI that restores to a point, crashes, restores to
latest and prints the measured RPO and RTO (failing above the SLO). Runbook:
[runbooks/pitr.md](../runbooks/pitr.md).

### `[x]` Consented support bundles
Owner-only. You choose the sections, the consent text is stored, and the consent and every
download are audited. The bundle is a redacted zip built by the job queue; deployment
configuration and logs are included only on single-tenant installs. From the console
(Settings) or `dssonectl support-bundle` (against the server, or `-offline` on the host).

### `[x]` Key managers and HSMs
The key-encryption key can live in HashiCorp Vault Transit, AWS KMS, Azure Key Vault or
Managed HSM, or Google Cloud KMS, HSM-backed where that service offers it. No in-process
PKCS#11 (it would need cgo); put Vault in front of a PKCS#11-only HSM. Guide:
[deploy/HSM.md](../deploy/HSM.md).

### `[x]` Air-gapped content bundles
A connected deployment exports a signed offline bundle (monthly: the vulnerability
catalogue, KEV, CVSS and EPSS scores, the month's patch catalogue and optionally an agent
update; or an emergency KEV-only bundle), carried across the gap and imported where the
exporting key is trusted. Bundles expire (45 days monthly, 14 days emergency, 90 at most);
the console shows a banner when the feed is older than 35 days or expired. Licences renew
offline with a request file out and a renewal file in. Guide:
[deploy/airgap.md](../deploy/airgap.md).

### `[x]` Regions
Per-workspace regions, each with its own object store and sites. The signed settings each
device receives name its region's store and relays, used when a patch grant names no site
relay or mirror. Guide: [deploy/regions.md](../deploy/regions.md).

### `[x]` Control-plane reliability
`Idempotency-Key` on every authenticated state-changing request (24 hours, per caller;
a replay answers with `Idempotent-Replayed`). Circuit breakers around SIEM, ticketing,
cloud connectors and every key manager. Operator feature flags per workspace and global,
audited. A durable job queue with leases, priorities, per-workspace fairness, back-off and
dead letters, with queue-depth and oldest-job alerts in `deploy/monitoring/alert-rules.yml`.
Release channels (stable and beta) per workspace; API deprecations announced with
`Deprecation` and `Sunset` headers and `GET /api/v1/deprecations`.

## Partial

### `[~]` Not yet run at full scale or on a live cluster here
The chart is linted and rendered for every size in CI (`helm lint --strict`,
`helm template`) but has not been installed on a live cluster by the project. Sizing figures
are a model, not a 100,000-endpoint load test. There is no Packer image: the appliance is
cloud-init and Compose. Replication and high-availability failover are documented, not
automated or drilled; there is no region failover.

### `[~]` Older workers not on the new job queue
Webhook, SIEM and automation workers keep their own leases.

## Related

- [11-platform-deployment.md](11-platform-deployment.md)
- [13-production-readiness-operations.md](13-production-readiness-operations.md)
- [25-editions.md](25-editions.md)
- [deploy/README.md](../deploy/README.md): putting the agent on many machines.
