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
| On-premises AD, SCCM, DHCP, a CMDB | `POST /api/v1/discovery/import` (Coverage page → Import) with a CSV export | Nothing: the file |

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

- Reading on-premises Active Directory directly over LDAP (use the CSV export).
- Network discovery from a designated agent (ARP and ping sweep).
- Pushing the agent to a found machine from the console.
