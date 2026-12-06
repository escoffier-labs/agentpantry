## Summary

- 

## Checks

- [ ] `./scripts/verify` (gofmt, build, vet, test)
- [ ] `go test -race ./...`
- [ ] `make gosec`
- [ ] `make vuln`
- [ ] No personal information, secrets, real private IP addresses, or machine-specific paths in the diff

## Security notes

Note any changes to synced secret material, cookie handling, filesystem writes,
network exposure, or release artifacts.

<!--
If an agent writes or edits this PR body on Solomon's behalf, report the exact
checks and observed results above the attribution block. Append the completed
GitHub agent attribution block from AGENTS.md as the final visible text.
-->
