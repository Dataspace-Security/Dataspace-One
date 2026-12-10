# Deploying the agent to a fleet

Step-by-step guides for putting the DSS ONE agent on many machines with the
tools IT already runs. Each one covers prerequisites, the silent install,
detection, upgrade through self-update, uninstall under tamper protection,
proxies, the browser extension, checking the result in the console, and
where the logs are.

| You manage machines with | Guide |
| --- | --- |
| Microsoft Intune (Windows) | [intune.md](intune.md) |
| Group Policy or Configuration Manager (SCCM / MECM), or a push from an admin workstation | [gpo-sccm.md](gpo-sccm.md) |
| Ansible (Linux): a ready role and playbook | [deploy/ansible/README.md](../../deploy/ansible/README.md) |
| Puppet, Salt, an internal apt/dnf repository, or a shell loop (Linux) | [linux.md](linux.md) |
| Jamf Pro (macOS) | [jamf.md](jamf.md) |
| Any of the above, for the browser extension specifically | [browser-extension.md](browser-extension.md) |
| Remote connect: the per-user helper and the TURN relay | [remote-connect.md](remote-connect.md) |
| Golden images and VDI pools | [golden-images-vdi.md](golden-images-vdi.md) |
| Finding machines that have no agent yet | [unmanaged-discovery.md](unmanaged-discovery.md) |
| Any of the above, behind a proxy or a PAC file | [proxy.md](proxy.md) |

Running the control plane yourself is a separate set of guides:
[helm.md](helm.md) (Kubernetes), [appliance.md](appliance.md) (one VM),
[SIZING.md](SIZING.md), [HSM.md](HSM.md) (key managers), [regions.md](regions.md),
[airgap.md](airgap.md) (no internet), and the
[upgrade](../runbooks/upgrade.md) and [point-in-time recovery](../runbooks/pitr.md)
runbooks.

For one machine at a time, the console's **Devices → Add devices** page has a
one-line installer; see [docs/AGENT.md](../AGENT.md).

## Read this first

**Not yet verified on a real fleet.** Every guide here describes what the
installers and the agent do according to their code and the tests that run
against them. The Linux packages have been installed, started under systemd,
upgraded and removed in Ubuntu 22.04/24.04, Debian 12 and Rocky 9 containers
([install-matrix.yml](../../.github/workflows/install-matrix.yml)). The MSI is
built and its tables checked on Linux; the same workflow installs and removes
it on a throwaway Windows VM (`scripts/test-msi.ps1`), a job that had not yet
had its first run when this was written. Nothing has been pushed through
Intune, Group Policy or Configuration Manager to real machines, and enrolment
has not been run against a real control plane from any package. Pilot on a handful of machines first,
and check each one in the console before widening.

**The binaries are not signed yet.** The Windows binaries and the MSI carry no
Authenticode signature until the EV code-signing certificate arrives, so
SmartScreen and some EDR products may warn or block; allow-list by hash
(`SHA256SUMS`) or path in the meantime. The macOS binaries are not signed or
notarised until the Apple Developer ID arrives. The deb and rpm packages are
not signed and there is no signed repository; publish them through your own.
See [ADR 0009](../adr/0009-build-integrity.md).

## What every route has in common

Every installer lays the files down and runs the same command,
`dssone-agent install`, which enrols the machine, registers the service,
starts it and sets up the browser extension. So the settings have the same
names everywhere:

| Setting | MSI property | `/etc/dssone/agent.env` | Meaning |
| --- | --- | --- | --- |
| Enrolment code | `TOKEN` | `TOKEN=` | `dsone1.…` from **Devices → Add devices**; carries the control plane address. Required for a first install. |
| Control plane | `SERVER` | `SERVER=` | Only with a plain `dsdlp_ent_…` token, or to override the address in a code. |
| Proxy | `PROXY` | `PROXY=` | `host:port` or a URL, `pac:<url>`, `wpad`, or `none` for a direct connection ([proxy.md](proxy.md)). |
| Extension | `EXTENSION_UPDATE_URL` | `EXTENSION_UPDATE_URL=` | `https://<console>/downloads/extension/update.xml`; `none` to write no browser policy. Remembered across upgrades. |
| Uninstall code | `UNINSTALLCODE` (removal) | `DSSONE_UNINSTALL_CODE` in the removal's environment | Only while tamper protection is on. |

For an enrolment token, use a finite **Max uses** and a short **Expires in**,
and revoke it once the rollout is done: any copy of it can enrol a machine
into your tenant, and installer tooling leaves copies in places (deployment
shares, MDM payloads) that more people can read than you would like.

### Where things are

| | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Agent | `C:\Program Files\Dataspace One\dssone-agent.exe` | `/usr/bin/dssone-agent` | `/usr/local/bin/dssone-agent` |
| Browser host | `…\dssone-browser-host.exe` beside it | `/usr/bin/dssone-browser-host` | beside the agent |
| Service | `DSSOneAgent`, shown as DSS One Agent (LocalSystem, automatic) | `dssone-agent.service` | `com.dataspace.dssone.agent` (LaunchDaemon) |
| State and identity | `C:\ProgramData\DSSONE` | `/var/lib/dssone` | `/Library/Application Support/DSSONE` |
| Agent log | see [intune.md](intune.md#troubleshooting) | `journalctl -u dssone-agent` | `agent.log` in the state directory |
| Install log | what you pass to `msiexec /l*v` | `/var/log/dssone-agent-install.log` | `/var/log/dssone-agent-install.log` |
| Browser channel | `\\.\pipe\dataspace-dlp-browser` | `/run/dssone/browser.sock` | `/var/run/dssone/browser.sock` |

`dssone-agent status` prints `device_id: …` on an enrolled machine and
`not enrolled` otherwise, on every platform. It is the check every guide's
detection and verification step comes back to.

### Upgrades: self-update through the rollout rings

Once a machine is enrolled, new agent versions can reach it without your
deployment tool. The control plane offers a version ring by ring, the same
rings policy rolls through: **pilot** (machines you pin by hand), **canary**
(~1%), **early** (~10%), **broad** (~50%), **general** (everyone). Each ring
soaks for an hour at standard or cautious speed, and the update halts itself
when the devices that took it crash, fail to update or go silent more than
the thresholds in `internal/server/agentupdate`. A halted update can be rolled
back; each agent keeps its previous binary on disk for that.

Linux and macOS copy the running binary aside and then replace it with one
rename, so a failed install leaves the service path occupied by the binary
that was already running. Windows has to move the running binary aside first,
because a running program cannot be replaced in place, and moves it back if
the new binary cannot take the path. The one case that leaves the service
path empty is that move back also failing; the previous bytes are then the
file `dssone-agent.exe.prev` beside it, and `dssone-agent doctor` does not
copy that file back. A version that starts and then dies is put back by the
next start, on every OS, after it has failed to stay up.

To make a version available, put the release binaries and their `SHA256SUMS`
(and a `VERSION` file, or the `BUILD-INFO` that `scripts/build-release.sh`
writes) in the server's `-agent-dist-dir`, then start the update from
**Publish & rollout** where your console shows it, or with
`POST /api/v1/agent-update` `{"version": "…", "speed": "standard"}` using an
API key from **Settings → API & developers**.

What self-update does not do:

- It replaces `dssone-agent` only, not `dssone-browser-host`, and not the
  installer's own record: Programs and Features or `dpkg -l` go on showing the
  version that was installed. Ship new packages through your tool from time
  to time anyway.
- A per-user install, an agent run with `-insecure`, or one not running under
  a service manager refuses offers and says why on its heartbeat.
- It does not replace a binary a package manager owns. An agent installed
  from the deb or rpm reports *updated by package manager* and is left out of
  the update's health check; upgrade it with packages. See
  [linux.md](linux.md#upgrades).

### Checking a machine in the console

Open **Devices**. A machine appears within a minute or so of its first
heartbeat, under its hostname. Open it and read **Protection on this device**:
the headline says *Protected*, *Waiting for first report*, *N coverage gaps* or
*Not protected as shown*, and the lines under it say which part is missing —
Policy version, Can it block?, Browser extension, Detection content, Last
check-in, Event delivery, Agent stability and Installation. *Browser extension*
says whether the extension has reported from that machine and, if not, what
the agent found (no force-install policy, a machine that is not managed, a
per-user install that cannot write policy).

### Tell employees what is recorded

Before rolling out, publish the employee notice from **Settings › Employee
notice** in the console. It is a plain-language page anyone can open without a
console account, at `https://<your-console-host>/notice/<workspace-slug>`, and
it is what to link from the install announcement, the intranet and the
acceptable-use policy. Once published, the block and warn messages in the
browser link to it as well ("What DSS ONE records on this device").

The page says what the agent records — policy events only: which policy
matched, the kinds of data, masked snippets, the channel and the destination —
and what it never collects: screens, keystrokes, browsing history, location or
process lists. It states how long each kind of record is kept (your retention
settings) and whom to contact, with the address and short note you add on the
settings page. Until it is published, the address shows the generic DSS ONE
notice without your organisation's name.
