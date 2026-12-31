# Changelog

## 0.6.2

- Fuller tool descriptions in serve mode: when to use each check,
  what it returns, and what it does not prove. Directory listings
  grade on these, and the short versions undersold the limits.

## 0.6.1

- The three serve tools declare `idempotentHint: true` now. They are
  read-only checks, so a retry with the same input changes nothing.
  The M8ven listing flagged the missing hint.

- The version is read from package.json now instead of being hardcoded
  in three places. 0.6.0 still called itself 0.5.0 in `serverInfo`, in
  the SARIF driver, and in the configs `init` generates (which pinned
  the old release). Noticed while checking the mcprush listing.

## 0.6.0

- Standalone MCP server mode (`serve`, also the default with no
  command): the checker exposes `check_tool_call`, `check_mcp_config`,
  and `list_rules` over stdio, so clients and directories see real
  tools via `tools/list` instead of meeting only the proxy. Local
  stdio, no auth by design — read-only checks, no port, nothing
  executed; a network transport in front of it would need its own
  auth. `server.json` now launches this mode.
- Rate limits (opt-in, both proxies): sliding-window caps on
  `tools/call` — global `maxCalls`, per-tool `perToolMax`, and
  per-tool overrides (`null` = uncapped, `0` = blocked) — via policy
  `rateLimit`, `--rate-limit 120/60` / `--rate-limit-per-tool 30`, or
  `STCR_RATE_LIMIT[_PER_TOOL]` (CLI beats env beats policy). Off by
  default so existing setups are unchanged; only calls that would
  execute or await approval consume the window. An excess call is
  answered locally with a JSON-RPC error (`-32029`, `retryAfterMs`
  included), audit-logged as `rate-limited`, and never forwarded.
  Limits are per proxy process (all sessions share them). A malformed
  limit fails at startup instead of silently meaning unlimited.
- Redaction (on by default): credential values — known token shapes,
  `Authorization` headers, sensitive field names (`apiKey`,
  `password`, `access_token`, …), URL credentials/query parameters,
  PEM blocks, JWTs — are masked as `[redacted]` in the audit log,
  review queue, and approval page payload. The forwarded call's
  arguments are never altered; placeholders (`<your-token>`, `${VAR}`)
  are left alone. Opt out with `--no-redact` / `"redact": false`.
  Pattern-based, like the rest of the tool: a novel secret format
  under an innocent field name can still reach a log.
- Legacy HTTP+SSE transport (`http-proxy --legacy-sse`): for
  2024-11-05 servers with separate `/sse` + `/messages` endpoints.
  The proxy rewrites the upstream `endpoint` event to point at
  itself, gates every POSTed `tools/call` (policy, approval, rate
  limits, redaction, per-session sequence history), forwards allowed
  calls to the real endpoint, and answers blocked/denied/rate-limited
  calls as `message` events on the client's SSE stream. Server
  notifications/requests relay verbatim; a POST naming no live
  session is refused (404), never forwarded. The POST is answered
  202 before gating finishes, so a denied call's answer arrives on
  the stream. Library exports `redactValue`, `redactString`,
  `createRateLimiter`, `normalizeRateLimit`, `parseRateLimitSpec`,
  `resolveRateLimit`.
- Tests: 87 (16 new: redaction patterns/placeholders, sliding-window
  global/per-tool/retry behaviour, config resolution and validation,
  rate-limit + redaction integration over streamable HTTP and stdio
  CLI, and legacy HTTP+SSE sessions against a fake legacy server —
  endpoint rewriting, allow/block/approve/deny/rate-limit,
  unknown-session refusal, sequence history). Still zero
  dependencies.
- Session history no longer poisons later calls: the gate judges
  the current call on its own findings plus sequence findings from
  history, so one blocked or queued call no longer re-scores into
  every following safe call — while chains (secret read, then send)
  still block.
- Distribution surface: `Dockerfile` (`node:22-alpine`, unprivileged
  `node` user, CLI entrypoint, read-only `/scan` mount documented),
  `.dockerignore`, a root `SKILL.md` for agent-skill directories, a
  prepared MCP Registry `server.json` with the matching `mcpName` in
  `package.json` (listing not yet published: the named npm version must
  ship first, then `mcp-publisher login github` and `publish` by the
  owner), and `docs/DISTRIBUTION.md` with the exact remaining human
  steps. Structural tests keep `server.json`, the Dockerfile, and
  `SKILL.md` consistent with `package.json` and the real `proxy`
  command.

## 0.5.0
- HTTP/SSE proxy: new `http-proxy` command sits between an MCP client
  and a streamable-HTTP MCP server (`--upstream <url>`, binds
  `127.0.0.1:8787` by default). JSON-RPC POSTs — single or batch — are
  gated entry by entry with the same allow/block/review policy and
  per-session sequence history as the stdio proxy; blocked calls never
  reach the server. Responses stream through untouched, including
  `text/event-stream` (SSE) with interleaved server notifications, as
  do the GET server-initiated stream, session DELETE, `mcp-session-id`
  and other headers, and upstream HTTP errors. An unreachable upstream
  is a 502 JSON-RPC error per forwarded id; a non-JSON POST body is
  rejected (400), not forwarded. Limits, stated plainly: streamable
  HTTP only (the legacy HTTP+SSE two-endpoint transport is not
  supported), and a batch mixing forwarded + locally blocked entries
  buffers and merges that one upstream reply instead of streaming it.
- Real approval UI: review-level calls now wait for a human decision
  instead of only landing in a JSONL file. The proxy serves a
  loopback-only approval page (`/__stcr/approvals`) listing pending
  calls with arguments and findings; approve executes, deny does not,
  and no answer within `--approval-timeout` seconds (default 120)
  denies — fail closed. Every approval route requires a per-process
  random token (printed at startup) and a loopback peer, and deciding
  requires a custom header a cross-origin page cannot send without a
  CORS preflight this server never answers. Arguments render via
  `textContent`, never as HTML. The stdio proxy gets the same page
  with `--approval-port`; `http-proxy --review queue` keeps the old
  hold-immediately behaviour. Queue/audit JSONL recording is unchanged.
- `init mcp-http` generates a client config pointing at the local HTTP
  proxy plus the exact `http-proxy` command for your upstream. Pins in
  generated configs/examples bumped to 0.5.0. Library exports
  `createHttpProxy` and `createApprovalQueue`.
- Tests: 71 (15 new live HTTP/approval tests against a fake
  streamable-HTTP MCP server: allow, block, approve, deny, timeout,
  token/header enforcement, mixed batch merge, SSE passthrough, GET
  stream + DELETE, upstream 500/unreachable, notifications, non-JSON
  rejection, sequence chain, stdio approval port; plus the
  distribution-surface tests below). Benchmarks unchanged. Still zero
  dependencies.

## 0.4.0
- Static MCP config audit: new `mcp-config` command reads an
  `mcpServers` (or `servers`) config and evaluates every declared
  server without starting anything — command, args, env names, URL, and
  headers — with a per-server `allow / review / block` verdict and the
  declared capability scope shown even on `allow`. `check` given a
  config file routes to the same audit; the library `evaluate()` now
  returns an explicit `unsupported-input-shape` finding for config
  input instead of a misleading "unknown tool". Unsupported entries
  (unknown transport, neither command nor url, malformed args/env) are
  declared per server.
- 20 MCP-config rules: fetch-and-run runners (npx/uvx/bunx/pnpm dlx/
  pipx/docker/deno/go, including wrapped inner commands), unpinned
  packages and images (`@latest`, missing digest; mutable tag
  disclosed), credential names in env/headers disclosed by name only,
  literal credentials stored in config, credential values in args,
  API keys embedded in URLs (query or userinfo, in the url field or
  declared command), plain-HTTP remotes, broad read/write and admin
  flags, privileged containers / docker.sock / host mounts,
  shell-wrapped and inline-code servers, dangerous command patterns,
  sensitive paths, root/home filesystem scope, disabled servers.
  Loopback and `host.docker.internal` endpoints are disclosed as the
  intended local-server design, not SSRF; private-LAN endpoints are
  review; cloud metadata endpoints block. Placeholder values
  (`<your-token>`, `${VAR}`, `****`, known-prefix + "your-") are
  recognized everywhere and never treated as live secrets; findings
  never echo credential values.
- Tool-call engine: placeholder spans are stripped before rule
  matching, so documentation examples no longer trip the live-secret
  or file-overwrite rules. Rules: 75 → 76.
- `init` now pins this package (`should-this-tool-call-run@0.4.0`) in
  generated proxy/hook configs and notes pinning the wrapped server
  and auditing the config with `mcp-config` before first use.
- README.ar.md: concise Arabic README, linked from the main README.
- Re-checked the same 27 public `mcpServers` documentation examples
  used to find this gap, statically: previously 27/27 "unknown tool"
  (manual conversion: 19 allow / 4 review / 4 block, 8 alerts of
  which 5 false); now 7 allow / 20 review / 0 block with 64 findings
  (41 medium pattern-presence, 23 info disclosures), capability
  scope on 27/27, and the three false SSRF blocks gone.
- Tests: 51. Benchmarks unchanged: 260/260 synthetic, 59/62
  real-world-shaped with 21/21 benign controls.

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
