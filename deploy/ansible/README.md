# Rolling the Linux agent out with Ansible

A role (`roles/dssone_agent`) and a playbook (`site.yml`) that install the
Dataspace One agent's `.deb` or `.rpm` and enrol the machine with an
enrolment code. Debian/Ubuntu and RHEL/Rocky/Alma/Fedora hosts; Ansible 2.12
or later.

```sh
cd deploy/ansible
cp inventory.ini.example inventory.ini                       # your hosts
cp group_vars/dssone_linux.yml.example group_vars/dssone_linux.yml
$EDITOR group_vars/dssone_linux.yml                         # code, package
ansible-vault encrypt group_vars/dssone_linux.yml
ansible-playbook -i inventory.ini site.yml --ask-vault-pass
```

## Variables

| Variable | Required | Meaning |
|---|---|---|
| `dssone_enrolment_code` | yes | The code (`dsone1.…`) from **Devices > Add** in the console, or a plain `dsdlp_ent_` token with `dssone_server`. Keep it in Ansible Vault. |
| `dssone_package_src` | one of these two | On the controller: a directory with the packages from `scripts/build-linux-packages.sh` (then also set `dssone_version`), or one package file. |
| `dssone_package_url` | one of these two | A URL each host downloads the package from. A `.deb` for Debian-family hosts, a `.rpm` for RedHat-family hosts: set it per group. |
| `dssone_version` | with a package directory | The `x.y.z` the packages were built with. |
| `dssone_server` | no | Control plane address, overriding the one in the code. |
| `dssone_proxy` | no | Proxy for the agent: `host:port`, a URL, or `none`. |
| `dssone_extension_update_url` | no | The browser extension's update manifest on your console. |
| `dssone_rpm_disable_gpg_check` | no (true) | The packages are not signed yet; set false once you sign them. |
| `dssone_remove_env_after_enrol` | no (true) | Delete `/etc/dssone/agent.env` once the machine is enrolled. |

The role stops on a host before changing anything if the code or the package
source is missing, if both package sources are set, or if the host is neither
Debian- nor RedHat-family.

## What it does

1. Runs `dssone-agent status`. A machine that already reports a `device_id`
   is enrolled: the code is not written to it again.
2. On a machine that is not enrolled, writes `/etc/dssone/agent.env`
   (`TOKEN=`, and `SERVER=`, `PROXY=`, `EXTENSION_UPDATE_URL=` when set),
   owned by root, mode 0600. The package's postinstall ignores a file anyone
   else can write. The task is `no_log`, so the code never reaches Ansible's
   output.
3. Stages the package under `/var/tmp/dssone-agent` under its own versioned
   name and installs it with `apt` or `dnf`. Its postinstall enrols from the
   env file, registers the systemd unit and starts it.
4. If the package was already installed but the machine is still not
   enrolled (an earlier enrolment failed), runs `dssone-agent install`
   itself, with the code in `DLP_ENROLLMENT_TOKEN` rather than on the
   command line, where `ps` would show it.
5. Fails the host unless `dssone-agent status` reports a `device_id`. The
   package's postinstall never fails the package (a failed postinst blocks
   every later `apt` run), so this check is the one that catches a host
   whose enrolment did not happen.
6. Makes sure `dssone-agent` (the DSS One Agent unit) is enabled and running, then deletes the
   env file.

## Idempotence

A second run against an enrolled machine with the same package reports no
changes: the status check skips the env file, `apt`/`dnf` see the version is
already installed, and the env file is already gone. A new
`dssone_version` (or a new URL) stages a new file and upgrades the package;
the postinstall keeps the enrolled identity.

## Check mode

`--check` reports what would change. The enrolment and the final status check
are skipped in check mode, because neither can be simulated.

## What is not covered

- Signed packages and a signed repository: the packages are not signed yet
  (docs/deploy/linux.md). Publish them through your own signed repository if
  your policy requires it, and point `dssone_package_url` at it.
- Uninstalling. Removal needs the uninstall code when tamper protection is
  on; see docs/deploy/linux.md.
- This role has not been run against a live fleet. `deploy/ansible_test.go`
  checks that the files parse, that the required variables are asserted and
  documented, and that the code is only ever handled under `no_log`.
