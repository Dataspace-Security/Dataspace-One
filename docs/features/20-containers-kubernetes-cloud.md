# Containers, Kubernetes and cloud-managed updates

Vulnerabilities in container images without running them, a gate that keeps unapproved
images out of a cluster, rolling node maintenance, and the updates a cloud provider applies
to its managed databases and Kubernetes services. A running container is never patched in
place: the product tells you which image needs rebuilding and notices when it has been
replaced.

PRD items 7.17, 7.18, 13 and 14 (branch merged as 14caeb9c and following, migrations 0610
to 0613).

## Status

| Status | Items |
| --- | --- |
| Shipped | 9 |
| Partial | 2 |
| Not started | 0 |

## Shipped

### `[x]` Registries
Docker Registry v2 / OCI distribution with token authentication; GitHub Container Registry,
Azure Container Registry and Harbor through the same API; Amazon ECR with an AWS key. Image
inventory per digest with tags, platform, creation time and the base image when the image
declares it.

### `[x]` Image vulnerabilities without running the image
Layers are streamed and read for Debian/Ubuntu package status (including distroless), Alpine
apk and RPM's SQLite database, with deleted files applied and every layer checked against
its digest. Packages are matched by exact version against the imported vulnerability
catalogue and scored with the imported CVSS and KEV data.

### `[x]` SBOMs
A CycloneDX 1.5 SBOM per image. You can also upload CycloneDX or SPDX 2.x JSON for an image,
which is matched in the same way (the way to cover language packages inside an image).

### `[x]` Signatures
cosign signatures are looked up and key-based ECDSA (P-256, P-384) signatures are verified,
including that the signed payload names this image's digest.

### `[x]` Base-image advice
A newer tag of the same base, or of the image itself, with fewer findings, chosen only from
images that have been scanned.

### `[x]` Promotion control in Kubernetes
A policy (signature required, a severity threshold, known-exploited vulnerabilities,
unscanned images, exempt namespaces; audit or enforce) answered as a Kubernetes validating
admission webhook for Pods, workloads with pod templates and CronJobs.

### `[x]` Rebuild tracking
A "rebuild needed" item per repository and CVE opens when a running digest has the finding,
and closes only when a different digest without it is seen running.

### `[x]` Kubernetes clusters and rolling node maintenance
A cluster connection (API address, service-account token, CA) is read-only by default and
shows the version, nodes (linked to enrolled devices), add-ons and their versions, running
image digests, and upgrade readiness (kubelet version skew and APIs that the next version
removes). With writes allowed on the connection, rolling node maintenance cordons a node,
drains it through the Eviction API (PodDisruptionBudgets honoured), waits for the agent's
patching on that node, uncordons it and checks it is Ready, one node at a time. A second
person approves; it can be paused, resumed or cancelled, and pauses itself on errors and
timeouts.

### `[x]` Provider-managed updates
Amazon RDS versions and pending maintenance, EKS versions, AKS versions and upgrade
profiles, Azure SQL servers, Cloud SQL maintenance versions and schedules, and GKE
versions, read with the cloud discovery credentials and shown on their own (never as
endpoint packages). **Apply now** exists only for RDS pending maintenance and Cloud SQL
reschedule-to-now, after a second person with the `cloud.maintenance.apply` permission
approves.

## Partial

### `[~]` Not read or not verified
Keyless cosign signatures (Fulcio and Rekor) are reported as present but not verified.
Older RPM databases (Berkeley DB, NDB) and zstd-compressed layers are noted but not read.
Language-ecosystem packages inside an image are only covered through an uploaded SBOM.
Version-range matching is not done: the catalogue lists exact versions, as on endpoints.

### `[~]` Started elsewhere, or API only
Apply-now for Azure SQL, AKS, EKS and GKE is started in the provider's own console.
Automatic rebuilds are your CI's job: the product tracks them. Adding a registry, a
cluster, the admission policy and a region is done through the API; the console page reads.

## Where in the console

**Settings › Integrations › Containers and cloud** (`/settings/containers`): images,
base-image advice, rebuilds needed, Kubernetes clusters and provider-managed updates.
The older single-connection read pages are **Container images** (`/settings/images`) and
**Cloud** (`/settings/cloud`).

## API

`/api/v1/containers/registries` (CRUD, `scan`), `GET /api/v1/containers/images`,
`/images/detail`, `/images/sbom`, `POST /api/v1/containers/sboms`,
`GET/PUT /api/v1/containers/policy`, `POST /api/v1/containers/policy/webhook-token`,
`GET /api/v1/containers/recommendations|remediations`; the admission endpoint
`POST /api/admission/v1/{secret}`; `/api/v1/k8s/clusters` (CRUD, `read`, `maintenance`),
`POST /api/v1/k8s/maintenance/{id}/{action}`; `GET /api/v1/cloud/managed`,
`POST /api/v1/cloud/managed/read`, `POST /api/v1/cloud/managed/maintenance` and
`/{id}/{decision}`.

## Related

- [19-servers-infrastructure-patching.md](19-servers-infrastructure-patching.md)
- [24-self-hosting.md](24-self-hosting.md): offline content bundles and regions.
