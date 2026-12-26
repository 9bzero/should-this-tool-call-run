# Integrations

Three ways to put should-this-tool-call-run in front of execution.
All local, zero dependencies, no network.

## 1. MCP stdio proxy (live enforcement)

Wrap any stdio MCP server. The proxy forwards JSON-RPC verbatim except
`tools/call`, which is evaluated first — with recent call history, so
chains like secret-read → outbound-send are caught live. Blocked calls
never reach the server; the client gets an `isError` tool result with
the reasons. Review calls are appended to a JSONL queue and also not
executed.

```bash
npx should-this-tool-call-run proxy --policy policy.json -- npx -y @modelcontextprotocol/server-filesystem /home/me/project
```

In an MCP client config (Claude Desktop, Cursor, and similar), wrap the
server command:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "should-this-tool-call-run", "proxy",
               "--policy", "/home/me/policy.json",
               "--queue", "/home/me/review.jsonl",
               "--log", "/home/me/audit.jsonl",
               "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"]
    }
  }
}
```

Options: `--review queue|block|allow` (default `queue`),
`--queue <file>` (default `should-this-tool-call-run.review.jsonl`),
`--log <file>` for a JSONL audit trail of every decision.

Honest limits: stdio transport only (no HTTP/SSE servers yet), the
review queue is a file, not an approval UI — a queued call is not
executed and must be re-issued after a human approves it. Rules are
heuristic; `allow` means no known pattern matched.

## 2. Claude Code PreToolUse hook

Add to `.claude/settings.json` in your project (or `~/.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write|Edit|WebFetch",
        "hooks": [
          { "type": "command",
            "command": "npx -y should-this-tool-call-run hook --policy /home/me/policy.json" }
        ]
      }
    ]
  }
}
```

The hook reads Claude Code's hook JSON on stdin. Exit 2 blocks the call
and the reason is shown to Claude; exit 0 allows it. Review decisions
block by default; `--review ask` instead emits Claude Code's
`permissionDecision: "ask"` JSON so you get the normal approval prompt,
and `--review allow` lets review calls through. Invalid hook input
fails closed.

## 3. CI / approval flows (offline check)

```bash
npx should-this-tool-call-run check call.json --policy policy.json
npx should-this-tool-call-run check call.json --format sarif > results.sarif
```

Exit code is non-zero on `block` (or on `review` with
`--fail-on review`). A GitHub Action example is in
`examples/github-action.yml`.

## Policy file

```json
{
  "allowedHosts": ["api.github.com"],
  "blockedHosts": ["webhook.site"],
  "maxAmount": 100,
  "requireApprovalFor": ["payment", "email"],
  "blockTools": [],
  "reviewTools": ["shell"],
  "disabledRules": ["unknown-tool"],
  "reviewAction": "queue"
}
```
