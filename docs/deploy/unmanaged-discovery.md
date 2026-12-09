# Finding machines without the agent (PRD 33)

The console's **Devices → Coverage** page counts every machine the
workspace knows of, and shows which ones have no agent: overall, and by OS,
department and location, worst-covered first.

A machine is "known" when it is enrolled, or when a discovery source names
it. A source's machine **matches** an enrolled device when their short host
names agree (lower case, domain removed): `FIN-LT-042.corp.example.com` in
the directory is the enrolled `fin-lt-042`. One machine named by several
sources counts once. Matching is recomputed on every read, so a machine that
gets the agent leaves the "no agent" list by itself.

Nothing here connects to the machines found, or installs anything on them.

## Sources

| Source | How | What it needs |
|---|---|---|
| Intune, Jamf | The MDM connection (Settings → MDM); every MDM read feeds discovery | Existing read-only MDM token |
| Entra ID | `PUT /api/v1/discovery/sources/entra` | App registration with **Device.Read.All** (application permission, admin consent) and a client secret |
| Azure VMs | `PUT /api/v1/discovery/sources/azure` | The same kind of app registration with the **Reader** role on the subscriptions (or management group) |
| AWS EC2 | `PUT /api/v1/discovery/sources/aws` | An IAM user or role key with **ec2:DescribeInstances** and **ec2:DescribeRegions** only |
| Google Cloud | `PUT /api/v1/discovery/sources/gcp` | A service account JSON key with **roles/compute.viewer** on the listed projects |
| On-premises Active Directory | `PUT /api/v1/discovery/sources/ldap` | A service account that can read computer (and, for group sync, group and user) objects; LDAPS, or LDAP with StartTLS |
| SCCM, DHCP, a CMDB (or AD without a direct connection) | `POST /api/v1/discovery/import` (Coverage page → Import) with a CSV export | Nothing: the file |

Connection bodies:

```json
{ "config": { "directory_id": "<tenant GUID>", "client_id": "<app GUID>",
              "subscriptions": ["<optional subscription GUIDs>"] },
  "secret": "<client secret>" }

{ "config": { "access_key_id": "AKIA...", "regions": ["ap-south-1"] },
  "secret": "<secret access key>" }

{ "config": { "projects": ["prod-123456"] },
  "secret": "<service account JSON key, as a string>" }
```

```json
{ "config": { "ldap_url": "ldaps://dc1.corp.example:636",
              "base_dn": "DC=corp,DC=example",
              "bind_dn": "CN=svc-dssone,OU=Service Accounts,DC=corp,DC=example",
              "ca_pem": "<optional: your internal CA, PEM>",
              "sync_groups": true, "group_prefix": "DLP-" },
  "secret": "<the service account's password>" }
```

`ldap://` is refused unless `"start_tls": true`: a simple bind sends the
password, and it never crosses the network in clear. The directory's
certificate is always verified (system roots, or `ca_pem`). Disabled computer
accounts are skipped; a computer's department is its nearest OU.

## Directory sync (groups)

With `"sync_groups": true` on an Entra ID or LDAP connection, each read also
syncs the directory's **security groups** (those starting with
`group_prefix`, when set; at most 500) and their members' addresses,
nested membership included. They appear in the policy editor's group picker
beside SCIM groups, and a policy scoped to one expands to its current members
at publish. Synced members are addresses, not console accounts: they do not
appear under Members or count as seats. Entra ID needs **Group.Read.All** and
**User.Read.All**. A group renamed in the directory keeps its id here, so
policies naming it keep working; a group the directory no longer has, or a
disconnected source's groups, are removed and expand to nobody.

Credentials are sealed with the workspace key and never returned. Hosts are
the providers' own and cannot be changed, so a saved connection cannot be
pointed anywhere else. Connected sources are read every 6 hours, and on
demand with `POST /api/v1/discovery/sources/{kind}/read`. Connecting and
disconnecting go through change approval when it is on, and are audited.
Disconnecting removes the machines only that source named.

What each source contributes: name and OS always; IP address where the
provider has one; location (Azure region, AWS region, GCP region);
department from a `Department`, `CostCenter` or `team` tag or label.

### CSV exports

The header row decides the columns. Recognised names (case, spaces,
underscores and dashes ignored):

- **machine** (one required): `hostname`, `name`, `dnshostname`, `computername`, `mac`, `macaddress`
- `os`, `operatingsystem` · `ip`, `ipaddress`, `ipv4address` · `department`, `ou`, `businessunit` · `location`, `site`, `office`, `city` · `id`, `objectguid`, `serialnumber`, `assettag`

For example, from a domain controller:

```powershell
Get-ADComputer -Filter 'Enabled -eq $true' -Properties DNSHostName,OperatingSystem,IPv4Address,Department |
  Select-Object Name,DNSHostName,OperatingSystem,IPv4Address,Department,ObjectGUID |
  Export-Csv computers.csv -NoTypeInformation
```

An import adds to what earlier imports named; tick "this file is the whole
list" (`?replace=1`) to remove machines the file does not name.

## Network discovery from a designated agent

Mark one or more enrolled machines per site as network observers:

```
PUT /api/v1/devices/{id}/network-observer   {"on": true}
```

An observer reports, every six hours, the neighbours its own operating system
already knows on the local network (the IPv4 ARP table: `/proc/net/arp`,
`arp -a`, `arp -an`), named by reverse DNS where a name answers within a
second. It is passive: nothing is sent to the neighbours, so it cannot trip an
intrusion sensor or be mistaken for a scan, and it sees only machines that
have talked on that segment recently. Neighbours that are enrolled devices
(by the address they last reported, or their name), broadcast and multicast
entries are left out; the rest join the estate from the source `network`,
keyed by MAC, and leave it after 30 days unseen.

## Acting on what is found

- **Mark deploying**: someone is putting the agent on it. It stays in "no
  agent" until it enrols, then matches by itself.
- **Dismiss**, with a reason (a printer, a machine that is not ours): it
  leaves the estate, under every source that names it.
- **Export** (`GET /api/v1/discovery/unmanaged.csv`): the machines without
  the agent, one per host, for an SCCM collection, a GPO or an Intune group.
  Cells are escaped so a spreadsheet cannot run a name as a formula.

Newly found machines without the agent raise the **"Machines without the
agent found"** notification (daily digest by default).

## Not yet built

- A live test against a real Active Directory: the LDAP read uses AD's
  matching rules (nested membership, disabled accounts) and has only been
  tested in parts here.
- Pushing the agent to a found machine from the console.

## Installing the agent over SSH (self-hosted)

A self-hosted control plane that can reach the machines can install the
agent on Linux, and on Windows through its built-in OpenSSH server (Windows
10 1809+, Server 2019+), from **Devices → Coverage → Install the agent over
SSH**.
Start the server with `-agent-push`; it is off otherwise, and a SaaS control
plane cannot reach your network anyway (use GPO, Intune, an MDM or the
install command).

1. Enter the host and press **Check host key**. Compare the fingerprint with
   `ssh-keyscan -t ed25519 <host> | ssh-keygen -lf -` or the machine's
   console, and tick that it matches. No credential is sent before this.
2. Enter an account that is root or has passwordless sudo, its password or
   private key, and a reason. The credential is used for this connection
   only and never stored, logged or audited.
3. The server makes a single-use, one-hour enrolment code, connects only if
   the host key still matches, and runs the install script through
   `sudo -n sh -s` with the script (and the code) on stdin: it picks the
   `.deb` or `.rpm` for the machine from `installers.json`, checks its
   SHA-256, installs it, and removes the settings file once enrolled. A
   failed push revokes the code.
4. On Windows the account must be a member of Administrators (OpenSSH
   elevates its session). The script, read by PowerShell from stdin, picks
   the MSI for the architecture from `installers.json`, checks its SHA-256 and
   runs `msiexec /i … TOKEN=… /quiet`. The MSI keeps `TOKEN` out of its logs;
   while msiexec runs, its command line is visible to local administrators,
   and the code is single-use and expires in an hour. Enable the server with
   `Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0` and
   `Start-Service sshd`. The Windows script has not yet been run on Windows.

Loopback, link-local (cloud metadata), multicast and unspecified addresses
are refused. Owners and admins only, with a step-up; each push is audited
with the host, account name, host key, reason and result.
