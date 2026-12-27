# Changelog

## 0.3.0
- `init` command: one-command setup for Claude Code (`.claude/settings.json`
  PreToolUse hook), Cursor (`.cursor/mcp.json`), and generic MCP clients
  (`.mcp.json`). Prints JSON by default; `--write` creates the file and
  refuses to overwrite without `--force`; `--policy` and a custom wrapped
  server command after `--` are supported.
- Proxy hardening: JSON-RPC batches are gated entry by entry (previously a
  batch would have been forwarded verbatim, smuggling `tools/call` past
  the policy); non-JSON client lines are dropped with a stderr note;
  queue/audit write failures and evaluation errors no longer crash or
  wave calls through (fail closed). `tools/list`, upstream errors, and
  server-initiated requests/notifications are covered by tests.
- Hook: Claude Code read-only tools (Glob, Grep, LS, NotebookRead,
  TodoWrite) and MultiEdit/NotebookEdit are mapped to engine categories,
  so ordinary read-only work is no longer blocked as an "unknown tool".
- Rules: 61 → 75. New coverage for published MCP attack shapes
  (prompt-injection and secrecy instructions in arguments, bearer tokens
  in arguments, `mcp.json` access, markdown-image exfiltration, webhook
  POST sinks, `SELECT *` on sensitive tables, dangerous SQL functions,
  untrusted package sources, Windows/PowerShell destruction, infra
  destroy, privileged containers, `file://` URLs, private-read →
  public-post sequences); `chmod 0666` is caught alongside `777`.
  `.env.example`-style templates and `*.pub` public keys are no longer
  treated as secrets.
- Real-world-shaped benchmark: 62 cases modelled on public sources
  (OWASP LLM Top 10, Invariant Labs MCP research, MCP security best
  practices, lethal-trifecta write-ups) plus 21 benign controls —
  59/62 expected decisions, 21/21 controls allowed, three named misses.
  See `benchmark/REALWORLD.md`; run `npm run benchmark:realworld`.
- CLI: unreadable check/policy files now fail with a plain message and
  exit 2 instead of a stack trace.
- Tests: 38.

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
