# Device enrolment on the Temps deployment

> **Recommended: run the listener on its own host.** Temps publishes web traffic
> only, so the device listener cannot be reached through it. The supported shape
> is `-role=api` on Temps and `-role=ingest` on a host devices reach directly:
> see [deploy/ingest-host/README.md](../../deploy/ingest-host/README.md). On
> Temps you then set only `DLP_AGENT_URL`. The rest of this page is for a
> platform that can publish the port itself.

Devices enrol, and then report, over a listener of their own: mutual TLS on a
separate port. It cannot share the console's address, because the console sits
behind Cloudflare and Temps's web proxy, which end the TLS connection and so
never pass a device's client certificate on. It needs a name that points
straight at the host, with Cloudflare's proxy off (DNS only), and a port that
reaches the container untouched.

This runbook is for `https://oneagent.dataspacesecurity.com`, on port 443.

**Why 443.** Devices are installed by people on their own machines, on home,
hotel and corporate networks. Outbound 443 is nearly always open; 8443 and 9443
often are not, and a user cannot open a firewall port. The port inside the
container does not have to match the public one: the server listens on 8443
inside, and the host publishes 443 to it. For a first test, before 443 is
available, `:9443` works the same way (put it in the URL and the host mapping);
nothing in the code cares which port.

## What to set

In the Temps project's environment variables (the same place as
`DLP_DATABASE_URL`):

| Variable | Value |
| --- | --- |
| `DLP_AGENT_ADDR` | `0.0.0.0:8443` |
| `DLP_AGENT_URL` | `https://oneagent.dataspacesecurity.com` (no port means 443) |
| `DLP_AGENT_CERT_PEM` | the certificate chain, as PEM text, for `oneagent.dataspacesecurity.com` |
| `DLP_AGENT_KEY_PEM` | its private key, as unencrypted PEM text |

`DLP_AGENT_CERT` and `DLP_AGENT_KEY` (file paths) work too on a host that has a
filesystem; the PEM text wins when both are set. The certificate and key are
secrets: set them as secret variables, never as repository variables or flags.

`DLP_CA_KEK` must already be set (it is, for the console): the listener refuses
to start without it, because it issues each device its certificate.

## The certificate

Devices verify the listener by name, so the certificate must name
`oneagent.dataspacesecurity.com` and be one the devices already trust. Release
agents refuse `-insecure`.

- **Publicly trusted (simplest).** Issue one with Let's Encrypt using the DNS-01
  challenge, since nothing serves port 80 or 443 on this name. Certificates last
  90 days: renew, update both variables, and redeploy.
- **Your own CA.** Sign it with a CA the endpoints trust (deployed by the same
  GPO that ships the agent). `deploy/production/agent-certs.sh csr <host>`
  makes the request.
- **Self-signed** (`agent-certs.sh self-signed <host>`) is for a pilot only.

The server checks at start that the certificate covers the name in
`DLP_AGENT_URL` and logs an ERROR if it does not, but keeps serving the console:
a wrong certificate breaks enrolment, not everyone's console.

## The port

Host port 443 on the address `oneagent` resolves to must reach the container's
8443 directly. (443 is closed on that address today, so nothing else holds it;
the old Patcher is on 8443.) How that is done depends on what Temps offers
for publishing a second, raw TCP port; if it cannot, the listener has to run on
a host that can. Test from outside:

```bash
openssl s_client -connect oneagent.dataspacesecurity.com:443 \
  -servername oneagent.dataspacesecurity.com </dev/null 2>/dev/null \
  | grep -E 'subject=|issuer=|Verification'
```

You should see the new certificate and `Verification: OK`. The old Patcher's
"offpatch internal CA" certificate means something else still answers: only one
service can hold a port, and machines enrolled to the old Patcher stop reporting
if it is the one that goes. Keep it on 8443 until they are migrated.

## Order matters

Set `DLP_AGENT_ADDR` only once the certificate variables are in place: with the
listener on and no certificate the server refuses to start, and the deploy fails.
Setting `DLP_AGENT_URL` alone is the opposite mistake: the console hands out codes
that point at nothing (the log says so). Set all four together, then deploy.

## How to tell it worked

- The server log, on start, has no `agent listener ... disagree` or `-agent-url
  is not set` line.
- A new token on the Enrollment page shows an enrolment code (`dsone1.…`) and
  three install commands, in place of "Install commands will appear here".
- A test machine runs `dssone-agent install -token <code>` and appears under
  Devices.

## If something looks wrong

- **"-agent-url is not set" in the log**: the listener is on but the console has
  no address to hand out. Set `DLP_AGENT_URL`.
- **The console says install commands will appear later**: `DLP_AGENT_URL` is
  empty, or the server could not read it. It must be `https://host[:port]` with
  no path; anything else stops the server starting, with the reason.
- **"certificate invalid" on a device**: the certificate does not name the host
  in `DLP_AGENT_URL`, or devices do not trust its CA.
- **"agent listener: ... do not form a key pair"**: the key is not the one for
  that certificate, or it is encrypted. Use an unencrypted PEM key.
