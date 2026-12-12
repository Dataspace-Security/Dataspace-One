# Deploying the agent to Linux machines

The agent ships as a **deb** (Debian, Ubuntu) and an **rpm** (RHEL, Rocky,
Alma, Fedora), for amd64 and arm64. A configuration file written before the
package is installed is all it takes to enrol, so the same two steps work from
Ansible, Puppet, Salt, an internal repository, or a shell loop.

Read [README.md](README.md) first: it has the settings every route shares and
the "not yet verified on a real fleet" note. Specifically for Linux: the
packages have been installed, started under systemd as PID 1, upgraded and
removed in Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Rocky Linux 9 containers
(`scripts/test-linux-package.sh`, `scripts/test-linux-package-systemd.sh`, run
nightly by `.github/workflows/install-matrix.yml`). They have not enrolled
against a real control plane from the package, and have not run on a desktop
with SELinux enforcing. arm64 packages are built and not tested.

## What the agent does on Linux

It runs the portable polling collectors and the browser channel; in enforce
mode on a kernel with fanotify permission events it can block file access too
([ENFORCEMENT_LINUX.md](../ENFORCEMENT_LINUX.md)). Windows has the native
collectors, USB device identity and the kernel verdict channel; what each
platform covers is in [AGENT.md](../AGENT.md).

## Prerequisites

- systemd as PID 1. Without it the package installs but does not enrol: a
  container, a chroot or an image being built must not come up as a device
  (see [Golden images](#golden-images)).
- The packages, from `scripts/build-linux-packages.sh` (after
  `make release`), named `dssone-agent_<version>-1_<arch>.deb` and
  `dssone-agent-<version>-1.<arch>.rpm`. The `.rpm` and the repository
  metadata are GPG-signed only when the build had `LINUX_GPG_KEY`
  ([installer-signing.md](installer-signing.md)); the console's Add devices
  page and `/downloads/agent/installers.json` say which. Install them as files,
  from the control plane's own repository (below), or through your own signed
  internal repository (aptly, reprepro, Pulp, Satellite, Artifactory).
- The control plane serves its agent folder as a repository when the build
  wrote the metadata. With a signed build:

  ```sh
  # Debian / Ubuntu (flat repository)
  curl -fsSL https://ONE/downloads/agent/dssone-archive-keyring.gpg |
    sudo tee /usr/share/keyrings/dssone-archive-keyring.gpg >/dev/null
  echo "deb [signed-by=/usr/share/keyrings/dssone-archive-keyring.gpg] https://ONE/downloads/agent ./" |
    sudo tee /etc/apt/sources.list.d/dssone.list
  # RHEL / Rocky
  sudo tee /etc/yum.repos.d/dssone.repo <<'EOF'
  [dssone]
  name=DSS ONE agent
  baseurl=https://ONE/downloads/agent/
  gpgcheck=1
  repo_gpgcheck=1
  gpgkey=https://ONE/downloads/agent/RPM-GPG-KEY-dssone
  EOF
  ```

  Make your own signing key with `scripts/internal-gpg.sh` (docs/deploy/internal-signing.md). An unsigned build has no key to import: apt then needs `[trusted=yes]` and
  dnf `gpgcheck=0`, which you should not keep in production.
- An enrolment code from **Devices → Add devices** (`dsone1.…`) with a finite
  **Max uses** and an expiry; revoke it when the rollout is done.
- Outbound HTTPS from the machines to the control plane's agent port,
  directly or through a proxy ([Proxy](#proxy)).

## 1. Write the enrolment settings

Before installing the package, write `/etc/dssone/agent.env`, owned by root,
mode 600. The package ships a commented example at
`/usr/share/dssone-agent/agent.env.example`.

```sh
sudo install -d -m 755 /etc/dssone
sudo install -m 600 -o root -g root /dev/null /etc/dssone/agent.env
sudo tee /etc/dssone/agent.env >/dev/null <<'EOF'
TOKEN=dsone1.…
# SERVER=https://dlp.bank.example:8443     only with a plain dsdlp_ent_ token
# PROXY=proxy.corp:3128                     or "none" for a direct connection
EXTENSION_UPDATE_URL=https://one.example.com/downloads/extension/update.xml
EOF
```

The file is read as `KEY=value` data, never executed. A file anyone but root
can write is ignored, with a message saying so. Once the machine shows in the
console you can delete it: upgrades reuse the enrolled identity and never need
the token again, and leaving it leaves a token on disk.

## 2. Install the package

```sh
sudo apt install ./dssone-agent_1.4.0-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./dssone-agent-1.4.0-1.x86_64.rpm     # RHEL, Rocky, Alma
```

The package puts `dssone-agent`, `dssone-browser-host` and
`dssone-remote-helper` in `/usr/bin`, the unit in
`/usr/lib/systemd/system/dssone-agent.service`, and the remote
helper's autostart entry in `/etc/xdg/autostart/dssone-remote-helper.desktop`,
which runs it in each person's graphical session at sign-in (remote
connect's consent card and banner; it does nothing until the agent hands it a
verified session -- [remote-connect.md](remote-connect.md)). Its
post-install then:

- **finds a `TOKEN`**: runs `dssone-agent install`, which enrols, writes the
  unit to `/etc/systemd/system`, enables and starts it, and sets up the browser
  extension. The token reaches the agent in its environment, never on a
  command line `ps` could show.
- **finds no `TOKEN`**: installs the files, enables nothing, and prints how to
  enrol. `sudo dssone-agent install 'dsone1.…'` does it later.
- **finds the machine already enrolled** (an upgrade or a reinstall):
  re-registers the service against the new binary and restarts it, keeping the
  identity.

The post-install **never fails the package**, even when enrolment fails: a
failed post-install leaves dpkg half-configured and blocks every later `apt`
run. So check the result, not the package manager's exit code
(step 3). Everything it does is in `/var/log/dssone-agent-install.log`, which
never contains the token.

### With Ansible

A ready role and playbook are in [`deploy/ansible/`](../../deploy/ansible/README.md):
it writes the env file only on machines that are not enrolled yet, retries
enrolment where the package is already installed, fails a host without a
`device_id`, and is idempotent on a second run. The tasks below are the short
form of what it does.

```yaml
- name: DSS ONE enrolment settings
  ansible.builtin.copy:
    dest: /etc/dssone/agent.env
    owner: root
    group: root
    mode: "0600"
    content: |
      TOKEN={{ dssone_token }}
      EXTENSION_UPDATE_URL=https://one.example.com/downloads/extension/update.xml
  no_log: true

- name: DSS ONE agent package
  ansible.builtin.apt:
    deb: "https://repo.corp.example/dssone/dssone-agent_{{ dssone_version }}-1_amd64.deb"
  when: ansible_os_family == "Debian"

- name: DSS ONE agent package
  ansible.builtin.dnf:
    name: "https://repo.corp.example/dssone/dssone-agent-{{ dssone_version }}-1.x86_64.rpm"
    disable_gpg_check: true    # unsigned until the packages are signed
  when: ansible_os_family == "RedHat"

- name: DSS ONE agent is enrolled
  ansible.builtin.command: dssone-agent status
  register: dssone_status
  changed_when: false
  failed_when: "'device_id:' not in dssone_status.stdout"

- name: Remove the enrolment token from disk
  ansible.builtin.file:
    path: /etc/dssone/agent.env
    state: absent
```

Keep `dssone_token` in Ansible Vault. The `status` task is the detection
rule: it fails a host whose enrolment did not happen.

## 3. Verify

On the machine:

```sh
sudo dssone-agent status                 # device_id: …
systemctl status dssone-agent       # active (running)
ls -l /run/dssone/browser.sock           # srw-rw-rw- root: the browser channel is open
```

In the console, open **Devices**: the machine appears under its hostname
within a minute or so. Open it and check **Protection on this device** reads
*Protected*, or read the line that says what is missing. More in
[README.md](README.md#checking-a-machine-in-the-console).

## The browser extension

With `EXTENSION_UPDATE_URL` set, the agent writes managed policy for Chrome,
Chromium and Edge (`/etc/opt/chrome/policies/managed/dssone.json` and the
equivalents) that force-installs the extension, and registers the native
messaging host (`com.dataspace.dlp.json` under each browser's
`native-messaging-hosts`). Linux browsers honour that policy on any machine.
If another file in the same `policies/managed` directory already sets
`ExtensionInstallForcelist`, the browser uses only one of them; the install
warns, and the fix is to put our entry in your file:
`kjmlincpmmlchhfolkpeodjfbdbfedah;https://<console>/downloads/extension/update.xml`.

The browser's host runs as the signed-in user and reaches the agent on
`/run/dssone/browser.sock`, a directory the agent's unit creates
(`RuntimeDirectory=dssone`). Each connection is attributed to the user the
kernel says made it. Details: [browser-extension.md](browser-extension.md).

Packages before the browser-channel fix put the socket in
`/var/lib/dssone`, which a user cannot open, so the extension never
reached the agent. Upgrading the package fixes it; self-update alone does not,
since it does not replace `dssone-browser-host`.

## Upgrades

**Upgrade with the package.** Install the newer deb or rpm the same way (or
`apt upgrade` / `dnf upgrade` from your repository). The post-install
re-registers the service and restarts it onto the new binary; the identity is
kept, and no token or uninstall code is needed. A package upgrade does not
take the service down first: the old package's pre-remove skips upgrades.

**From an agent before the DSS One name.** Those ran as `DataspaceDLPAgent`
and kept their state in `/var/lib/dataspace-dlp`. The post-install stops,
disables and removes that unit, and the new agent moves the folder to
`/var/lib/dssone` (keeping owner and mode) before it reads any state, then
registers and starts `dssone-agent`. The device keeps its identity and is
not enrolled again. Check with `systemctl status dssone-agent` and
`dssone-agent status`.

**A package install updates itself in one click.** When an update reaches
the device (Update on the console's agent card, Update now on the device
page, or automatic agent updates), an agent installed from the deb or rpm
does not touch `/usr/bin` itself (the packaged unit's `ProtectSystem=strict`
keeps it read-only, and dpkg or rpm owns the file). It downloads the
release's .deb or .rpm for its architecture into `/var/lib/dssone/update`,
checks it against the SHA-256 in the Ed25519-signed update descriptor, and
starts the package manager as a transient systemd unit outside its own
service and sandbox:

```sh
systemd-run --unit=dssone-agent-upgrade-<version> --collect --no-block --quiet \
  --property=Type=oneshot --property=TimeoutStartSec=30min \
  --setenv=DEBIAN_FRONTEND=noninteractive -- \
  /usr/bin/sh -c '<runs the installer, writes install.log and install-result>' sh \
  /var/lib/dssone/update/install.log /var/lib/dssone/update/install-result \
  /usr/bin/apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 \
    /var/lib/dssone/update/dssone-agent_<version>-1_amd64.deb
```

(`dpkg -i` where there is no apt-get; `dnf`, `yum`, `zypper` or `rpm -U` for
the rpm.) The package's post-install restarts the service onto the new
binary, exactly as a manual `apt install ./dssone-agent_….deb` does, and the
new agent confirms itself. Watch it with `systemctl status
'dssone-agent-upgrade-*'` and `cat /var/lib/dssone/update/install.log`. If
the install fails (a held dpkg lock past five minutes, a broken dependency),
the old agent keeps running, reports *failed* with the installer's status
and the end of its log, and waits 30 minutes before trying that version
again. The unit needs no change for this: systemd-run reaches systemd over
its socket in `/run/systemd`, which `ProtectSystem=strict` leaves reachable.

Agents released before this report the offer as *managed* ("waiting for its
package manager (older agent)") and are left out of the update's health
check. Install the new package on them once by hand (or `apt upgrade` /
`dnf upgrade` from your repository); after that they update in one click.

**An agent installed by hand updates itself.** `dssone-agent install` run from
anywhere else (`/usr/local/bin`, `/opt/dssone`) writes a unit that also lists
the binary's own directory in `ReadWritePaths=`, so the swap can put the new
binary there under `ProtectSystem=strict`. Use a directory that holds only the
agent where you can: that whole directory becomes writable to the service. An
agent whose unit was written before this (a hand install that never re-ran
`install`) finds the directory read-only and reports the offer as *refused*,
with the fix: run `sudo /usr/local/bin/dssone-agent install` again (the identity
is kept), after which it updates itself.

## Uninstall

```sh
sudo apt remove dssone-agent         # or: sudo dnf remove dssone-agent
```

The pre-remove runs `dssone-agent uninstall`, which stops and disables the
service, removes the unit from `/etc/systemd/system`, and removes the browser
policy and native host it wrote. The enrolled identity in
`/var/lib/dssone` and your `/etc/dssone/agent.env` are kept, so a
reinstalled machine comes back as the same device; delete
`/var/lib/dssone` to make it enrol as a new one, and retire devices in
the console.

**With tamper protection on**, `uninstall` refuses without the device's
uninstall code, and the removal fails: the package stays installed and the
agent keeps running, as the MSI's removal does on Windows. Give the code in
the removal's environment:

```sh
sudo DSSONE_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX apt remove dssone-agent
sudo DSSONE_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX dnf remove dssone-agent
```

or run `sudo dssone-agent uninstall -code XXXX-XXXX-XXXX-XXXX` first and then
remove the package. The code is per device (`POST /api/v1/devices/{id}/uninstall-code`,
or the device's page in the console where your version shows it). For many
machines, turn tamper protection off for the tenant
(`PUT /api/v1/security/agent` `{"tamper_protection": false}`), wait a heartbeat
(within about three minutes), remove the packages, and turn it back on if machines keep
the agent. The code is passed to the agent on its command line for the
moment of removal; it is not written to the install log.

The pre-remove always asks `/usr/bin/dssone-agent`; no environment variable
changes which program answers. If that binary has already been deleted on an
enrolled machine, the package is removed anyway, and a tamper report is
queued in `/var/lib/dssone` for the console (sent if the agent is
reinstalled with the same identity) and noted in the install log.

## Proxy

The agent uses the first of:

1. `PROXY=` from `agent.env` (saved at enrolment, so it survives restarts and
   upgrades), or `DSSONE_PROXY` in the service's environment. `none` forces a
   direct connection.
2. `HTTPS_PROXY` / `HTTP_PROXY` with `NO_PROXY`, from the **service's**
   environment. A systemd service does not inherit your shell's, so set them
   in a drop-in, which survives the agent rewriting its unit:

   ```sh
   sudo systemctl edit dssone-agent
   # [Service]
   # Environment=HTTPS_PROXY=http://proxy.corp:3128
   # Environment=NO_PROXY=.corp.example
   ```

3. Nothing else: Linux has no machine-wide proxy setting the agent reads. A
   proxy auto-config file is followed when set explicitly:
   `PROXY=pac:https://wpad.corp.example/proxy.pac` (or `file:///etc/...`), or
   `PROXY=wpad` to discover it. If it cannot be fetched the agent connects
   directly, then through `HTTPS_PROXY`.

`NO_PROXY` is honoured even with an explicit proxy. Exempt the agent port from
TLS inspection; the agent uses mutual TLS. To change the proxy on enrolled
machines: `sudo dssone-agent install -proxy proxy.corp:3128` (no token
needed), then `sudo systemctl restart dssone-agent`.

## Golden images

Build the image with the package installed and **no** `agent.env`, or with the
image builder running without systemd as PID 1: either way the package does
not enrol, so clones do not all come up as one device. Enrol each clone on
first boot (`sudo dssone-agent install 'dsone1.…'` from cloud-init, or write
`agent.env` and reinstall the package). A code with unlimited **Max uses** is
meant for exactly this; keep it out of the image itself.

## Troubleshooting

| What | Where |
| --- | --- |
| Install, upgrade, removal | `/var/log/dssone-agent-install.log` (post-install and pre-remove; never the token) |
| Is it enrolled? | `sudo dssone-agent status` |
| Agent log | `journalctl -u dssone-agent` (the agent logs to standard error and journald keeps it) |
| Service | `systemctl status dssone-agent`; the unit in use is `/etc/systemd/system/dssone-agent.service` |
| Browser channel | `journalctl -u dssone-agent \| grep "browser channel"` shows `endpoint=/run/dssone/browser.sock`, or why it could not open; `ls -ld /run/dssone` should be `drwxr-xr-x root` |
| Browser extension | `chrome://policy`, `chrome://extensions`; the host's own errors go to the browser's log (start it with `--enable-logging=stderr`) |

- **"installed, not enrolled: no TOKEN"**: `agent.env` was missing when the
  package installed; write it and reinstall, or run
  `sudo dssone-agent install 'dsone1.…'`.
- **"ignoring /etc/dssone/agent.env"**: it is writable by someone other than
  root; `sudo chown root /etc/dssone/agent.env && sudo chmod 600 /etc/dssone/agent.env`.
- **"enrolment FAILED"**: the reason follows in the log; usually the code
  (used up, expired, revoked) or the network path.
- **"systemd is not running here"**: a container, chroot or image build; enrol
  on the running machine.
- **"could not open the browser channel"** in the journal, naming
  `/run/dssone`: something other than the agent created that directory, or it
  is a symlink; the agent refuses it rather than serve the browser from a
  directory another account controls. Remove it and restart the service.
