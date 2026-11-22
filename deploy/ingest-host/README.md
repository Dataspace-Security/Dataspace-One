# The device-facing host

Devices enrol and report over **mutual TLS**: each presents its own client
certificate, and the tenant is known by which tenant CA signed it. That cannot go
through Cloudflare or Temps's web proxy, which end the TLS connection, so the part
of the service devices talk to runs on a host they reach directly. This directory
is that host: `-role=ingest` (the agent listener and the event pipeline), on
`https://oneagent.dataspacesecurity.com:9443`.

```
 devices ──mTLS, 9443─► this host (ingest) ──┐
                                             ├──► the same Postgres, same DLP_CA_KEK
 people ──HTTPS──► Cloudflare ► Temps (api) ─┘
```

The console on Temps keeps serving the console and API. It does not need the
listener, the certificate or an open port; it only needs to know the address to
put in install commands.

## Where to run it

On the **control plane** (contabo-healthcare), not on a worker. The control plane
reaches every Postgres member over the Temps mesh already, so there is no route
to build; a worker would only reach the members through the hub.

Its Temps proxy already holds ports 80 and 443, and something else holds 9443,
so there are two ways to give devices an address. **Prefer the first.**

### Through Temps (devices use port 443)

Temps's reverse-proxy routes can forward a hostname by TLS SNI **without ending
the TLS connection**, so each device's certificate reaches the listener intact.
Devices then connect to plain `https://oneagent.dataspacesecurity.com`: port 443,
which customers already allow outbound, and nothing new is opened on the host.

1. In `.env`, leave the port out of the URL and publish the listener on a free
   port: `DLP_AGENT_URL=https://oneagent.dataspacesecurity.com`,
   `DLP_AGENT_PORT=9444` (any free port will do).
2. In the Temps dashboard open **Settings → Load balancer → Add route**: domain
   `oneagent.dataspacesecurity.com`, type **TLS** (SNI passthrough, not HTTP),
   upstream this machine's public address, `<public-ip>:9444`. Temps refuses
   a loopback or private upstream (`127.0.0.1`, a mesh address) unless an
   administrator lists that network under Settings → Security → Trusted
   private networks; the public address needs no such change. A route can only
   be made as TLS from the dashboard; the CLI makes HTTP ones. It takes up to a
   minute to go live. The port is also reachable directly, which is no new
   exposure: it is the same mTLS listener.
3. The DNS record for `oneagent` is **DNS only** (grey cloud) at this machine's
   public address, so the connection reaches Temps's proxy and not Cloudflare's.

### Direct (devices use a port you open)

Publish on every interface (the defaults) and open the port in the host firewall:
`DLP_AGENT_URL=https://oneagent.dataspacesecurity.com:<port>`, with
`DLP_AGENT_PORT` the same. Port 9443 is taken on the control plane; use another.

No port 80 is used by the certificate in either case (DNS-01, below).

## Before you start

1. **A host with Docker**, whose public address `oneagent.dataspacesecurity.com`
   resolves to, with Cloudflare's proxy **off** (DNS only). Through Temps (above) no
   new port is opened; direct, only the listener's own port is. Customers open
   a custom port outbound when they roll the agent out; 443 needs nothing.
2. **The database must be reachable from this host.** The console's Postgres may
   sit on a private network (Temps's mesh); if so, give this host a route to it
   (VPN or the mesh) and list every member's `host:port` in `DLP_DATABASE_HOSTS`
   (comma-separated). The service keeps the connection to whichever member
   accepts writes, so a failover to another member is followed without a
   restart of anything but the connection. This is the most likely thing to
   block you. Use `sslmode=require` or stronger across any
   network you do not own. The two database passwords are written into a URL,
   so one containing `@ / : # ? %` must be percent-encoded in `.env` (see the
   comment there); a password of letters and digits needs nothing.
3. **The same `DLP_CA_KEK`** the console runs with, saved as `./secrets/ca_kek`
   (one line, no trailing newline). It is the key tenant CAs are sealed under:
   a different value makes every tenant CA unreadable and no device can enrol.
4. **The old standalone Patcher is not holding port 9443** here (it is on 8443,
   so there is no clash), and the port you publish (9444 behind Temps) is not already in use.

## Set up

```bash
cd deploy/ingest-host
cp .env.example .env            # fill it in: image tag, database, SMTP
mkdir -p secrets && chmod 700 secrets
# put the console's DLP_CA_KEK in secrets/ca_kek, chmod 600
# the certificate: a DNS-01 check through Cloudflare, so no inbound port is used.
# Put an API token (Zone > DNS > Edit, this zone only) in secrets/cloudflare.ini:
#   dns_cloudflare_api_token = <token>
chmod 600 secrets/cloudflare.ini
sudo ./issue-cert.sh oneagent.dataspacesecurity.com you@dataspacesecurity.com
docker compose up -d
docker compose logs --tail 50 ingest
```

`DSSONE_IMAGE` must be the **same image tag as the console**: both use one
database, and a version mismatch is a schema mismatch. Update both together.

The log should show the listener starting and no `agent listener certificate and
-agent-url disagree` or `-agent-url is not set` line.

## Point the console at it

On Temps, set `DLP_AGENT_URL=https://oneagent.dataspacesecurity.com:9443`, the
same value as on this host, port included (no listener variables: the listener is
not on Temps). Set the repository variable
`DSSONE_ROLE=api` so the console stops running a second, idle ingest pipeline,
and redeploy. The Enrollment page then shows an enrolment code and install
commands.

## Check it from outside

```bash
openssl s_client -connect oneagent.dataspacesecurity.com:9443 \
  -servername oneagent.dataspacesecurity.com </dev/null 2>/dev/null \
  | grep -E 'subject=|issuer=|Verification'
```

You should see the Let's Encrypt certificate and `Verification: OK`. Then enrol
a test machine with `dssone-agent install -token <code>` and look for it under
Devices.

## Running it

- **Renewal** is automatic: certbot renews at 60 days and runs `renew-hook.sh`,
  which copies the pair into `./secrets` and restarts the listener. Check with
  `sudo certbot renew --dry-run`.
- **Upgrades** are automatic when this host is the Temps control plane and the
  directory is `~/ingest-host`: on each deploy, before the console,
  `deploy/temps/deploy.sh` sets `DSSONE_IMAGE` in `.env` to the new tag,
  restarts the listener and waits for it to be healthy. If it is not, it goes
  back to the previous tag and the deploy stops before the console changes, so
  both stay on one release. The deploy also warns when this directory's
  `docker-compose.yml` differs from the repository's. On any other host, change `DSSONE_IMAGE` to the
  console's new tag and `docker compose up -d` in the same sitting.
- **More capacity or availability:** run a second host the same way and put a
  layer-4 (TCP passthrough) load balancer in front, pointing the name at it. Do
  not use a load balancer that ends TLS: it would hide the client certificate.
- **Metrics** are on `127.0.0.1:9100` (no authentication; never publish it).

## If something looks wrong

- **Devices say "certificate invalid"**: the certificate does not name the host
  in `DLP_AGENT_URL`, or the chain is incomplete (use `fullchain.pem`, which the
  hook does).
- **The container exits at start with a database error**: this host cannot reach
  Postgres, or the passwords or `sslmode` are wrong.
- **Devices connect but are all refused**: `DLP_CA_KEK` differs from the
  console's.
- **No Enrollment commands in the console**: `DLP_AGENT_URL` is empty on Temps.
