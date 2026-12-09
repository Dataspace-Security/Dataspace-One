## What and why

<!-- What this change does, and the problem it solves. -->

## How it was tested

<!-- Tests added or run; manual steps from docs/TESTING_GUIDE.md if any. -->

## Security review

Review [docs/THREAT_MODEL.md](../docs/THREAT_MODEL.md) and update it in this
pull request if the change adds or alters any of:

- [ ] an agent command, capability or sensor
- [ ] a signed document or grant type (`internal/protocol/`)
- [ ] a table (also add it to `store/isolation_test.go` if tenant-scoped)
- [ ] an integration, connector or outbound call
- [ ] a role, partner or support access path
- [ ] a file parser (also add a fuzzer)
- [ ] anything that moves data off the endpoint

- [ ] None of the above apply, or THREAT_MODEL.md is updated in this PR
