# Two-person release and deploy approval

No single person can ship code to customers or change the production schema
on their own (PRD 26, 31). The workflows ask GitHub for an approval; GitHub
enforces who may give it. That second half is repository configuration, done
once by a repository admin, and **until it is done the gates approve
themselves**.

## The three protected environments

| Environment | Used by | Holds |
|---|---|---|
| `release` | `release.yml`, the `approve` job before `Build and attest` | publishing a tagged release (binaries, installers, the GitHub release) |
| `production` | `deploy-temps.yml`, the `deploy` job, when no migration changed | deploying the hosted service |
| `production-migrations` | the same job, when `scripts/migration-diff.sh` found new migrations | a deploy that changes the schema |

## Enabling them (repository admin)

For each of the three: Settings > Environments > New environment (or open it),
then

1. **Required reviewers**: add at least two people (or a team) other than the
   usual release author. For `production-migrations`, include whoever owns the
   database.
2. **Prevent self-review**: on. The person who pushed the tag or the commit
   cannot approve their own run.
3. **Deployment branches and tags**: `release` -> tags `v*`; `production` and
   `production-migrations` -> branch `main` only.
4. Move the deploy secrets (`TEMPS_DEPLOY_SSH_KEY`, `TEMPS_HOST`, the signing
   secrets) from repository secrets to **environment** secrets of `production`,
   `production-migrations` and `release`, so a workflow that skips the
   environment has no credentials to use.
5. Settings > Branches > `main`: require pull request reviews (1+) and the CI
   checks, so what reaches `main` was already seen by a second person.

GitHub's API can do the same: `gh api -X PUT repos/{owner}/{repo}/environments/release`
with `reviewers` and `prevent_self_review: true`.

## What the approver reads

- A release: the `Release approval` job summary (version, channel -- a
  pre-release version such as `v1.4.0-beta.1` ships on the beta channel only --
  and who triggered it), and the `Gates` CI run it depends on.
- A deploy with migrations: the `Migration diff` job summary lists each new
  migration with its own opening comment and any drop, type change, `NOT NULL`,
  bulk update or no-transaction statement. A deploy that edits an existing
  migration fails before it reaches the approver.

The approval, the approver and the time are recorded on the run's deployment
history (Settings > Environments, or the repository's Deployments page).
