# The appliance: one VM

A virtual machine that boots into a running control plane for up to about 1,000 endpoints:
the console, the agent listener and PostgreSQL in Docker Compose, with WAL archiving and a
nightly base backup already set up. Files: `deploy/appliance` (`cloud-init.yaml`,
`compose.yml`, `install.sh`). For larger fleets use the [Helm chart](helm.md).

There is no pre-built VM image (no Packer build): the appliance is cloud-init plus Compose
on a stock Ubuntu 24.04 LTS image, which is the tested base.

## Size

4 vCPU, 8 GB RAM, a 200 GB system disk, and ideally a second disk for the WAL archive (or
an S3 bucket instead). See the small row of [SIZING.md](SIZING.md).

## Install with cloud-init

Works with any platform that reads cloud-init user data: AWS, Azure, GCP, OpenStack,
VMware with a cloud-init datasource, Proxmox, or a NoCloud ISO on an on-premises
hypervisor.

1. Open `deploy/appliance/cloud-init.yaml` and set the three values marked `CHANGE ME`
   (the console's domain, the release tag, and the owner's email).
2. If the VM has no second disk, delete the `disk_setup`, `fs_setup` and `mounts` blocks,
   or use an S3 archive.
3. Boot the VM with the file as user data.

## Install on an existing VM

```bash
sudo deploy/appliance/install.sh --domain dss.bank.example --tag 2026.12.2 \
     --admin-email owner@bank.example --wal-archive s3://bucket/dssone-wal
```

The script is safe to run again: secrets it already generated are kept, so a re-run never
rotates a key out from under the database.

## What it sets up

- The console and agent listener, and PostgreSQL, in Compose.
- **Backups.** WAL archiving (to `/var/lib/dssone/wal-archive`, ideally a second disk, or
  the S3 location you give), and a nightly `pg_basebackup` timer into
  `/var/lib/dssone/basebackup`, keeping the last seven. That is everything
  [point-in-time recovery](../runbooks/pitr.md) needs.
- A pilot certificate for the agent listener. **Replace it** with a pair from your CA before
  enrolling a real fleet (`deploy/production/agent-certs.sh csr <host>`).

## Upgrading

Upgrades go through `dssonectl upgrade plan` and `apply`, which take a backup first; re-run
`install.sh` with the new `--tag` only to re-render the files and restart. See
[runbooks/upgrade.md](../runbooks/upgrade.md).
