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
`--approval-timeout <seconds>` (default 120; expiry denies),
`--rate-limit <calls>/<window-seconds>` and `--rate-limit-per-tool <n>`
(opt-in sliding-window limits, see §3), `--no-redact` (secrets are
redacted from the queue/audit/approval copies by default; the
forwarded call is never altered).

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
stdio proxy), `--queue`, `--log`, `--policy` as above,
`--rate-limit` / `--rate-limit-per-tool` / `--no-redact` as above.

### Legacy HTTP+SSE transport (`--legacy-sse`)

For 2024-11-05 servers with separate `/sse` + `/messages` endpoints,
point `--upstream` at the server base (or its full `/sse` URL) and add
`--legacy-sse`; point the client at the proxy's `/sse`:

```bash
npx should-this-tool-call-run http-proxy --upstream http://127.0.0.1:3000 --legacy-sse --policy policy.json
```

The proxy opens the upstream stream, rewrites the `endpoint` event to
point at itself (keeping the session id), gates every POSTed
`tools/call` with the same policy/approval/rate-limit/redaction, and
forwards allowed calls to the real upstream endpoint. Blocked,
denied, and rate-limited calls are answered as `message` events on
the client's SSE stream; everything else on the stream (server
notifications and requests) relays verbatim. A POST naming no live
session is refused with 404 rather than forwarded. The POST itself is
answered 202 immediately — gating and any approval wait happen off
the POST, in per-session order — so a denied call's answer arrives on
the stream, not in the POST response.

### Rate limits and redaction (both proxies)

Rate limits are **off by default** so existing setups are unchanged.
Opt in per proxy process (all sessions through one proxy share the
limits, so rotating a session id does not evade them):

```bash
npx should-this-tool-call-run proxy --rate-limit 120/60 --rate-limit-per-tool 30 -- node my-mcp-server.js
STCR_RATE_LIMIT=120/60 STCR_RATE_LIMIT_PER_TOOL=30 npx should-this-tool-call-run http-proxy --upstream http://127.0.0.1:3000/mcp
```

or in the policy file (CLI beats env beats policy):

```json
{ "rateLimit": { "windowSeconds": 60, "maxCalls": 120, "perToolMax": 30,
                 "perTool": { "shell": 10, "read_file": null } } }
```

`maxCalls` caps all tools together, `perToolMax` caps each tool, and
`perTool` overrides per tool (`null` = no per-tool cap, `0` = block
the tool entirely). Only calls that would execute or wait for
approval consume the window; an excess call is answered locally with
a JSON-RPC error (`-32029`, with `retryAfterMs`) and audit-logged as
`rate-limited` — it never reaches the server. A malformed limit fails
at startup instead of silently meaning unlimited.

Redaction is **on by default**: credential values (known token
shapes, `Authorization` headers, sensitive field names like
`apiKey`/`password`/`access_token`, URL credentials and query
parameters, PEM blocks, JWTs) are masked as `[redacted]` in the audit
log, the review queue, and the approval page payload. The forwarded
call carries the client's arguments unmodified — redaction only shapes
the copies a human or a log file sees. Placeholders (`<your-token>`,
`${VAR}`) are left alone. Opt out with `--no-redact` or
`"redact": false` in the policy if you really want raw arguments in
your logs.

Honest limits: a batch mixing forwarded and locally blocked entries
buffers and merges that one upstream reply instead of streaming it.
Server-initiated messages pass through ungated in both transports
(`tools/call` only travels client → server, the gated direction).
Rate limits are per proxy process, not shared across replicas, and
redaction is pattern-based — a novel secret format under an innocent
field name can still reach a log.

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
  "reviewAction": "queue",
  "rateLimit": { "windowSeconds": 60, "maxCalls": 120, "perToolMax": 30,
                 "perTool": { "shell": 10 } },
  "redact": true
}
```
