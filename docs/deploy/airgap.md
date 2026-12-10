# Air-gapped deployments

Two separate things carry DSS One into a network with no internet:

1. **The install bundle**: the server images, agent binaries and a Compose stack in one
   verified archive. Its step-by-step guide ships inside the bundle as `INSTALL.md`
   (`deploy/airgap/INSTALL.md` in the source): verify the checksums, load the images, set
   the secrets, bind the licence, start.
2. **Offline content bundles**, every month after that: the vulnerability feed and patch
   catalogue the isolated deployment cannot download itself. This page is about those.

For patching a network with no internet using the separate offline product, see
[DSS Patcher](../../web/site/docs-src/dss-patcher/overview.md).

## Offline content bundles

A connected DSS One deployment exports a bundle; you carry it across the gap; the isolated
deployment imports it.

| Kind | Carries | Valid for |
|---|---|---|
| `monthly` | The vulnerability catalogue, the CISA KEV list, CVSS and EPSS scores, the month's patch catalogue listing, and optionally the current agent release (installed as an agent update) | 45 days |
| `kev_emergency` | Only the KEV list, for when CISA adds an actively exploited vulnerability between monthly bundles | 14 days |

A bundle is a tar file with a manifest listing every file's SHA-256 and size, signed with
the exporting deployment's patch signing key. On import every file is checked against the
signed manifest before anything is applied, the signature must verify under one of the
importing workspace's **active trusted patch keys**, and an expired bundle is refused (an
old feed would let the console say "no known exploited vulnerabilities" about a list nobody
updated). No bundle is valid for more than 90 days.

### Steps

On the connected side (needs the patch-intake permission, and the patch signing key loaded):

```bash
curl -X POST -o dssone-2026-12.tar \
  -H "Authorization: Bearer $TOKEN" \
  "https://connected.example.com/api/v1/airgap/export?kind=monthly&agent=1"
```

Register the connected deployment's patch signing key as a trusted key on the isolated
side once (the same trust list that admits signed patch bundles). Then, on the isolated
side:

```bash
curl -X POST --data-binary @dssone-2026-12.tar \
  -H "Authorization: Bearer $TOKEN" \
  https://dss.isolated.example/api/v1/airgap/import
```

`GET /api/v1/airgap/status` shows the feed's freshness and every import. The console shows
a banner when the feed is older than 35 days or the bundle has expired.

## Renewing a licence offline

An owner downloads a renewal request (`GET /api/v1/license/renewal-request`), sends the file
to Dataspace Security out of band, and installs the renewal file returned
(`POST /api/v1/license/renewal`). The renewal is stored, so it survives a restart.

## Limits

Export and import are API calls today; the console shows the stale-feed banner but has no
export or import form.
