# Runbooks

What to do when something is wrong, or before something risky. Each runbook is written
from the code and the tests that exercise it; where a step has not yet been run in a live
incident, the runbook says so.

## When something is broken

| Symptom | Runbook |
|---|---|
| People cannot sign in to the console, or the code email never arrives | [sign-in-broken.md](sign-in-broken.md) |
| A device, or a whole fleet, stopped reporting | [agent-not-reporting.md](agent-not-reporting.md) |
| A published policy bundle is not reaching devices | [bundle-stuck-in-rollout.md](bundle-stuck-in-rollout.md) |
| SIEM forwarding is failing or falling behind | [siem-failing.md](siem-failing.md) |
| Device enrolment on the hosted (Temps) deployment | [agent-listener-temps.md](agent-listener-temps.md) |
| The control plane itself is down | [disaster-recovery.md](disaster-recovery.md) |

## Data: backups and recovery

| Task | Runbook |
|---|---|
| Take a backup, and put a workspace back | [backup-restore.md](backup-restore.md) |
| Restore the database to a moment (point-in-time recovery) | [pitr.md](pitr.md) |
| Move an appliance or air-gapped install from PostgreSQL 16 to 18 | [postgres-18-upgrade.md](postgres-18-upgrade.md) |
| Prove a backup can be restored | [restore-drill.md](restore-drill.md) |
| The disaster-recovery drill | [dr-drill.md](dr-drill.md) |

## Changes and releases

| Task | Runbook |
|---|---|
| Upgrade a self-hosted deployment, and roll back | [upgrade.md](upgrade.md) |
| Two-person release and deploy approval | [release-approval.md](release-approval.md) |
| Roll the server back past migration 0210 (audit hash version 2) | [rollback-past-audit-v2.md](rollback-past-audit-v2.md) |
| Rotate the patch signing key | [patch-key-rotation.md](patch-key-rotation.md) |

## Access

| Task | Runbook |
|---|---|
| Temporary extra permission for someone already signed in | [break-glass.md](break-glass.md) |
| How a platform operator signs in | [platform-operator.md](platform-operator.md) |

For time-boxed access a second person approves, see just-in-time access in
[features/23-identity-directory-org.md](../features/23-identity-directory-org.md).
