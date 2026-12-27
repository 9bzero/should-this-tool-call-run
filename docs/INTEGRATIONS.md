# Integrations

Five ways to put should-this-tool-call-run in front of execution.
All local, zero dependencies, no network of its own.

## 0. One-command setup (`init`)

```bash
npx should-this-tool-call-run init claude-code|cursor|mcp|mcp-http [--write] [--force] [--policy policy.json] [-- <mcp server command...>]
```

Without `--write` it prints the config as JSON (notes go to stderr, so
stdout stays pipeable). With `--write` it creates the conventional
project file — `.claude/settings.json`, `.cursor/mcp.json`, or
`.mcp.json` — and refuses to overwrite an existing file unless
`--force` is given. For `cursor`/`mcp`, anything after `--` becomes the
wrapped server command; the default wraps the filesystem MCP server as
a placeholder you replace with your real server.

## 1. Static MCP config audit (`mcp-config`)

Before a client ever starts a server, check the config that declares it.
Nothing is executed; every server in `mcpServers` (or `servers`) is
evaluated from its command, args, env names, URL, and headers, and gets
an `allow / review / block` verdict with its declared capability scope.

```bash
npx should-this-tool-call-run mcp-config .mcp.json
npx should-this-tool-call-run mcp-config ~/.cursor/mcp.json --format markdown --fail-on review
npx should-this-tool-call-run init mcp -- node my-mcp-server.js > .mcp.json
npx should-this-tool-call-run mcp-config .mcp.json
```

It flags fetch-and-run runners and unpinned packages/images, discloses
credential names in env (values are never echoed; placeholders such as
`<your-token>` and `${VAR}` are recognized), catches API keys inside
URLs and broad read/write flags, and treats loopback /
`host.docker.internal` endpoints as the intended local-server design
(disclosed, not SSRF-blocked) while still blocking cloud metadata
endpoints. `check` given a config file routes here automatically.

## 2. MCP stdio proxy (live enforcement)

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
      "args": ["-y", "should-this-tool-call-run@0.5.0", "proxy",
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
`--log <file>` for a JSONL audit trail of every decision,
`--approval-port <port>` to hold review calls for a human decision on
a loopback approval page instead of only queueing them (see §3),
`--approval-timeout <seconds>` (default 120; expiry denies).

Everything that is not `tools/call` is forwarded verbatim — `initialize`,
`tools/list`, notifications, string/numeric ids, upstream JSON-RPC
errors, and server-initiated requests (sampling, roots, elicitation).
JSON-RPC batches are gated entry by entry rather than forwarded whole,
and a non-JSON line from the client is dropped with a stderr note
instead of corrupting the server's stream.

Honest limits: without `--approval-port` the review queue is a file —
a queued call is not executed and must be re-issued after a human
approves it. Rules are heuristic; `allow` means no known pattern
matched.

## 3. MCP HTTP/SSE proxy + approval page (live enforcement)

For streamable-HTTP MCP servers, run the proxy in front of the server
and point your client at the proxy:

```bash
npx should-this-tool-call-run http-proxy --upstream http://127.0.0.1:3000/mcp --policy policy.json
npx should-this-tool-call-run init mcp-http -- http://127.0.0.1:3000/mcp   # client config for 127.0.0.1:8787
```

JSON-RPC POSTs (single message or batch) are gated entry by entry with
the same policy and per-session sequence history as the stdio proxy.
Blocked calls return an `isError` result and never reach the server.
Everything else streams through untouched: JSON and
`text/event-stream` (SSE) responses with interleaved server
notifications, the GET server-initiated stream, session DELETE,
`mcp-session-id` and authorization headers, and upstream HTTP errors.
An unreachable upstream returns a 502 JSON-RPC error per forwarded id;
a non-JSON POST body is rejected with 400 rather than forwarded.

Review-level calls wait on the approval page printed at startup
(`http://127.0.0.1:8787/__stcr/approvals?token=…`): pending calls with
their arguments and findings, Approve / Deny buttons, and a countdown
— no answer within `--approval-timeout` seconds (default 120) denies
the call. The page is loopback-only and every route requires the
per-process token, so other local processes and websites you visit
cannot approve on your behalf; the stdio proxy serves the same page
with `--approval-port <port>`.

Options: `--port` (default 8787), `--host` (default `127.0.0.1`;
binding beyond loopback prints a warning — anyone who can reach the
port can call your MCP server through it, though the approval page
itself stays loopback-only), `--review approve|queue|block|allow`
(default `approve`; `queue` holds review calls immediately like the
stdio proxy), `--queue`, `--log`, `--policy` as above.

Honest limits: streamable HTTP only — the legacy HTTP+SSE transport
with separate `/sse` + `/messages` endpoints is not supported. A batch
mixing forwarded and locally blocked entries buffers and merges that
one upstream reply instead of streaming it. Server-initiated messages
on the GET stream pass through ungated (`tools/call` only travels
client → server, the gated direction). No rate limits or redaction.

## 4. Claude Code PreToolUse hook

Add to `.claude/settings.json` in your project (or `~/.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch",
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

## 5. CI / approval flows (offline check)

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
