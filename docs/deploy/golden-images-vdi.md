# Golden images, VDI pools and clones (PRD 32)

Every machine the agent protects should be exactly one device in the console:
one row, one licence seat, one history. Images, clones and virtual desktops
break that unless the agent is told what it is running on. This page covers
the four cases.

## 1. A VM cloned after the agent was enrolled

Nothing to configure. On its first start the copy notices that its identity
was enrolled on a different machine (the machine id, which includes the
hypervisor's per-VM hardware UUID, no longer matches). It then:

1. proves it holds the original's certificate, over the same mutual-TLS
   connection it always uses;
2. is given a device of its own: same tenant, group and mode as the original,
   linked to it ("Cloned from …", shown on the device for a week);
3. drops the original's queued events and signed settings, which belong to
   the original, and carries on.

The original is not touched. Limits: the licence seat check applies, a
machine id an administrator retired is refused, and one device can be cloned
at most 200 times a day. Every split is in the audit log as
`device.clone_reidentified`.

If the copy cannot reach the server at that moment it keeps protecting the
machine as the original, shows "identity copied" on the original's page, and
asks again at its next start.

## 2. Golden images

Build the template with:

```
dssone-agent install <enrolment-code> -golden-image
```

The agent is installed and its service started, but the template is **not
enrolled**. The enrolment code is kept in the data directory
(`golden-enrollment.json`, readable by the service account only) with the
template's own machine id. Then:

- each copy made from the image enrols itself on its first boot, as its own
  device;
- the template, booted again to be patched, recognises itself and stays
  unenrolled.

Use a token with enough uses for every copy and an expiry that covers the
image's life, scoped to the device group the copies belong in. A copy that
cannot enrol (server unreachable, token used up) retries every ten minutes.

Windows: sysprep the image as usual. The machine id combines MachineGuid and
the SMBIOS UUID, so copies differ even when MachineGuid was not reset. Linux:
clear `/etc/machine-id` in the image (systemd's standard practice).

`-golden-image` refuses on a machine that is already enrolled: uninstall with
`-purge` first, or every copy would carry that device's identity.

## 3. VDI pools

```
dssone-agent install <enrolment-code> -golden-image -vdi-pool "Finance-Pool" [-non-persistent]
```

A desktop in a pool takes its identity from **the pool and its machine name**
(the slot the broker assigns), not from the VM underneath. A non-persistent
desktop is a new VM every session; with the pool set, every session of
`VDI-017` is the same device, not a new one per login.

`-non-persistent` also changes how the agent treats its queue, because the
desktop's disk is discarded at logout: events are uploaded every 5 seconds
instead of every 30, and the agent makes a final upload as it stops.

Each session of a non-persistent desktop enrols again (its disk, identity
included, was reset), so the pool's token needs a high use count. Re-enrolling
the same slot does not take another licence seat.

Floating pools with random machine names get one device per name, which the
stale-instance sweep below then cleans up.

## 4. Cloud instances, and cleaning up after VDI and cloud

On Linux the agent recognises AWS, Azure, Google Cloud, Oracle, OpenStack and
other public-cloud VMs from the firmware and marks them as cloud instances.
On Windows, pass `-instance-kind cloud` at install.

VDI desktops and cloud instances that have not checked in for
`instance_stale_days` (7 by default, 0 turns it off; set it with
`PUT /api/v1/coverage/settings`) are retired automatically, every hour: their
certificates are revoked and they stop counting against the licence. Each is
audited as `device.retire_stale_instance`. Unlike a device an administrator
retired, an automatically retired slot or instance may enrol again when it
comes back, and returns to the same device row.

## What has not been tested on real infrastructure

The flows above are covered by automated tests against a real database and a
real agent API. They have not yet been run against VMware Horizon, Citrix or
Azure Virtual Desktop, or with Windows sysprep end to end.
