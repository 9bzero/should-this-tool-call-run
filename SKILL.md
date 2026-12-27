---
name: should-this-tool-call-run
description: Evaluate a proposed AI tool call or an MCP server config before execution and return an allow, review, or block verdict with reasons and a safer alternative.
---

# Should this tool call run?

Use this before running a risky tool call, or when the user asks whether an
MCP server config is safe to start.

1. For a single proposed call, evaluate it offline first:

   ```bash
   echo '{"name":"shell","arguments":{"command":"<command>"}}' | should-this-tool-call-run check -
   ```

2. For an MCP config, audit it statically. This starts nothing:

   ```bash
   should-this-tool-call-run mcp-config <path-to-.mcp.json> --format markdown
   ```

   From a source checkout, use `node src/cli.js mcp-config <path>`.
3. Report the verdict (`allow` / `review` / `block`), the score, and every
   finding with its reason and safer alternative, in plain language.
4. On `block`, do not run the call or start the server. On `review`, ask the
   user before proceeding. Never argue a blocked call into running by
   rephrasing it; use the safer alternative or stop.
5. For live enforcement in front of a stdio MCP server, the proxy mode is
   `should-this-tool-call-run proxy -- <mcp server command...>`; only set it
   up when the user asks for enforcement, not for a one-off check.
