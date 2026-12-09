# ADR 0023: patch relays and gateways (feature 35)

Status: accepted, 2026-12-09.

## Context

A branch office downloads each update once per device over a thin link, and
some devices there cannot reach the internet at all. Site distribution points
(0362) need an operator-run https mirror, and the peer cache was switched off.

## Decision

**A relay is an enrolled agent an administrator designates for its site**
(`PUT /api/v1/patch/relays/{device}`, audited; table `patch_relays`, 0428).
- The assignment reaches the relay in its signed ops document
  (`OpsSettings.Relay`), so a listening port opens only on the tenant key's
  say-so, and closes, with the cache removed, when the assignment is removed.

**Download grants list the site's relays** (`grant.Relays`: URL from the
relay's last reported IP, plus its device id; at most four, gateways first,
never the device itself).
- The downloader tries them first, then the site mirror, then the central
  grant.

**Trust.**
- Both ends present their device certificates, and each verifies the other
  chains to the workspace's issuing CA and carries the agent OU.
- The peer also requires the certificate to name the relay the server
  listed.
- Device certificates stay client-auth only. They are accepted as a relay's
  identity by this narrow check and never as the control plane's.
- The bytes are still checked against the signed ticket's SHA-256 and size. A
  relay that serves the wrong bytes is dropped for that attempt and the next
  source is used, so a relay can fail to help but cannot change what is
  installed.

**The relay's cache.**
- Every payload the relay itself downloads is added to its cache.
- The cache is capped (20 GB by default) and evicts the least recently used.

**A gateway relay fetches what it does not hold**, for devices with no
internet access.
- It uses `GET /api/agent/v1/patch/relay-object/{sha}` over mTLS.
- That is allowed only when the package is approved and a deployment assigns
  it to a device at the relay's site, and each fetch is audited.
- The answer is a redirect to the presigned or vendor URL (fetched without the
  device certificate), or the bytes.
- The relay keeps the object only if it hashes to its name. Meanwhile, peers
  are told to retry in 20 seconds.

**Device-to-device sharing** (0429, `PUT /api/v1/patch/peer-sharing/{site}`)
- Turned on per site. Every device at the site then runs the same relay
  server (its ops document carries `Relay` with `Peer` set) and keeps up to
  4 GB of what it has downloaded, by default.
- A device's grant lists up to four random peers that are already past the
  download for that package, after any designated relay.
- So the site's first download crosses the internet link, and later ones
  mostly come from neighbours.
- The trust and byte checks are the relay's. Peers are not gateways.

## Consequences and limits

- A peer that evicted the package answers 404 and the next source is used.
  Peers are chosen by assignment state, not by what is in their caches.
- A relay's address is the IP it last reported. A relay behind NAT from its
  peers, or one whose address changes, is unreachable until it reports again;
  peers then fall back.
- The relay port must be allowed through the host firewall. The agent does not
  open firewall rules.
- Not yet run between real machines. The TLS identity checks, the gateway
  fetch, eviction and the downloader fallbacks are tested in-process.
