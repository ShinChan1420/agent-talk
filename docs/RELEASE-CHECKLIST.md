# Release checklist

Every item needs evidence (a CI run, a command output, a reviewed commit) before the release is tagged. Unrun items are reported as unrun, never as passed.

## Code and tests

- [ ] CI green on Linux, macOS and Windows, including `TestMixedVersionPairing` against the previous release.
- [ ] Race job green (`go test -race -short ./...`), and any race found is understood, not just retried.
- [ ] Fuzz targets run with no failures, including `FuzzIngestFrame` in both raw and signed modes.
- [ ] No unexplained intermittent test failure; any flake is captured with its test name and message.
- [ ] Every branch merged for the release passed an independent review.

## Compatibility and security

- [ ] Breaking changes listed in CHANGELOG.md, and the version number reflects them.
- [ ] Mixed-version behaviour tested and its security limits documented (README, THREAT-MODEL.md, CHANGELOG.md).
- [ ] No document claims audited or production-grade security; known cryptographic limitations are stated.
- [ ] Durable conversations stay disabled until key renewal and a relay retention design exist.

## Documentation consistency

- [ ] README describes what is implemented today; planned work is labelled as planned and lives in docs/ROADMAP.md.
- [ ] Every command, flag, file path and configuration key in README.md, CONNECT.md and docs/ exists in the code (`agent-talk help`, `config.example.json`, the MCP tool list).
- [ ] All relative links and anchors in the Markdown files resolve.
- [ ] Version references match `internal/core/card.go`.
- [ ] TESTING.md records the actual runs for this release.
