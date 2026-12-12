# Installing the control plane with Helm

For running DSS One on your own Kubernetes cluster. The chart is `deploy/helm/dssone`. For
one VM instead, use the [appliance](appliance.md); for how big each part should be, read
[SIZING.md](SIZING.md) first.

**Status.** The chart is linted (`helm lint --strict`) and rendered for every size in CI
(`helm template`), and a Go test checks its Secret names against the server. It has not been
installed on a live cluster by the project. Install it in a test namespace first.

## What you need

- Kubernetes 1.25 or later, with an ingress controller for the console and a way to give a
  Service a LoadBalancer address for the agent listener.
- PostgreSQL that you run (a managed service is fine; the project's own stacks use
  PostgreSQL 18). The chart does not
  install a database.
- A TLS certificate for the console host, and one for the agent listener from a CA the
  fleet trusts.
- Optional: S3-compatible object storage (needed for split mode at medium size and up).

## 1. Create the secrets

The chart never takes secret values in `values.yaml`. It reads a Secret whose keys are the
server's own environment variable names, so the same names work in Compose, systemd and
here:

```bash
kubectl create namespace dssone
kubectl -n dssone create secret generic dssone-env --from-env-file=dssone.env
kubectl -n dssone create secret tls dssone-agent-tls --cert=agents.crt --key=agents.key
kubectl -n dssone create secret tls dssone-console-tls --cert=console.crt --key=console.key
```

`dssone.env` holds `DLP_DATABASE_URL`, `DLP_SYSTEM_DATABASE_URL`, `DLP_MIGRATE_DATABASE_URL`,
`DLP_CA_KEK`, the SMTP credentials and the platform and status admin tokens, plus any
optional `DLP_KMS_*` or `DLP_OBJECTSTORE_S3_*` settings. Use your secret manager (External
Secrets, Vault Agent, sealed-secrets) if you have one. The migrate Job can read its
credential from a separate Secret (`migrateSecret`) so the long-running pods never mount
the schema-owning credential.

## 2. Choose a size and a shape

| Fleet | Values file | Shape |
|---|---|---|
| up to 1,000 | `values.yaml` (or `values-small.yaml`) | `combined`: one Deployment does everything |
| 1,000 to 10,000 | `values-medium.yaml` | `split`: console with workers, and the agent listener with ingest, scaling separately |
| 10,000 to 50,000 | `values-large.yaml` | `split`, autoscaled, spread over zones |
| 100,000 and more | `values-100k.yaml` | `split`, autoscaled; about one ingest replica per 10,000 endpoints at the morning peak |

## 3. Install

```bash
helm install dssone deploy/helm/dssone -n dssone \
  -f deploy/helm/dssone/values-medium.yaml \
  --set baseURL=https://dss.bank.example \
  --set agentURL=https://agents.dss.bank.example:8443 \
  --set ingress.host=dss.bank.example
```

The migrate Job runs first (a pre-install hook). The console starts only after it succeeds.
`agentURL` is the address agents are given; leave it empty and enrolment is off.

## What the chart sets up

- **Security.** Pods run as a non-root user with a read-only root file system, no
  privilege escalation and every capability dropped. A default-deny NetworkPolicy admits
  traffic in only from the ingress controller, the monitoring namespace and (for the agent
  listener) the fleet. Outbound it allows DNS and either everything or, once you list them
  in `networkPolicy.egressCIDRs`, only those ranges (your database, SMTP, SIEM, ticketing,
  key manager, identity provider). Set the list: the default is open egress.
- **Availability.** PodDisruptionBudgets and (in the larger sizes) HorizontalPodAutoscalers
  for both tiers.
- **Metrics** on port 9100, with an optional Prometheus `ServiceMonitor`. Alert rules and a
  Grafana dashboard are in `deploy/monitoring`.

## Upgrading

Use the `dssonectl` of the release you are upgrading to: `dssonectl upgrade plan`, then
`helm upgrade` (the migrate Job runs as a pre-upgrade hook). Take the backup that
`dssonectl upgrade apply` takes, or your own, first: migrations only go forward, so a
rollback is a restore. Full steps: [runbooks/upgrade.md](../runbooks/upgrade.md).

## Related

- [SIZING.md](SIZING.md)
- [HSM.md](HSM.md): keeping the key-encryption key in a key manager.
- [runbooks/pitr.md](../runbooks/pitr.md): point-in-time recovery for the database.
- [regions.md](regions.md)
