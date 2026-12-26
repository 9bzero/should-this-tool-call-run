# Changelog

## 0.2.0
- Live enforcement: `proxy` mode wraps a stdio MCP server, evaluates
  `tools/call` with recent history, blocks dangerous calls before they
  reach the server, and queues review calls to JSONL (`--review
  queue|block|allow`, `--log` audit trail).
- Claude Code `hook` mode: PreToolUse stdin JSON, exit 2 blocks with a
  reason Claude sees, `--review ask` emits permissionDecision JSON.
- docs/INTEGRATIONS.md plus example MCP-client and Claude Code configs.
- Fix: MCP `params.name` is now read by normalizeCalls.
- Tests: 26, including live proxy sessions against a fake MCP server.

## 0.1.0
- Initial release: 61 rules, policy file, JSON/Markdown/SARIF, playground, synthetic benchmark.
