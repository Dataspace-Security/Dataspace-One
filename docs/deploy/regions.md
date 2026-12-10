# Regions: sending devices to their nearest store and relays

For a fleet spread over several countries or data centres. A workspace can define
**regions**, each with its own object store (where patch payloads are fetched from) and the
sites that belong to it. Every device then learns, in the signed settings document it
already receives, its region's object store and relays.

This is about where devices **download** from. It is not data residency for the console
and database (that is chosen when a workspace is created), and there is no region
failover.

## How a device uses it

A device's site decides its region (a region lists its sites; one region can be the
default for devices whose site is in none). A device whose site has no relay or mirror of
its own fetches from its region's relays and object store (objects addressed by their
SHA-256) before the central server. Every byte is still checked against the signed patch
ticket, so these endpoints are a route, not an authority, and the agent checks that a
relay's certificate names that relay.

## Setting a region

API only today (the console reads, no form yet). Needs the patch-deploy permission:

```bash
curl -X PUT https://dss.example.com/api/v1/distribution/regions/eu-west \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"object_store_url":"https://patches-eu.example.com/dssone","sites":["paris","dublin"],"is_default":false}'
```

`GET /api/v1/distribution/regions` lists them; `DELETE .../regions/{region}` removes one.

## Related

- [HSM.md](HSM.md), [helm.md](helm.md)
- India readiness (residency pin, retention, in-country distribution):
  [compliance/INDIA_READINESS.md](../compliance/INDIA_READINESS.md)
