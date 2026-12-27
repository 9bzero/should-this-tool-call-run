# Distribution

How `should-this-tool-call-run` is packaged, and which listings are prepared versus still
waiting on a human step. Nothing below claims a listing or image exists
until the step that creates it has actually been run.

## Docker

The image is defined by the `Dockerfile` in this repository root: a
`node:22-alpine` base, only `package.json`, `README.md`, `LICENSE`, `src/`,
and `benchmark/` copied in, running as the unprivileged `node` user with
the CLI as the entrypoint. It is **not published to any registry yet**;
build it from source:

```bash
docker build -t should-this-tool-call-run .
docker run --rm should-this-tool-call-run --help
```

Mount the directory you want checked read-only at `/scan`:

```bash
docker run --rm -v "$PWD:/scan:ro" should-this-tool-call-run mcp-config /scan/.mcp.json
```

The container needs no network and no credentials for a scan, and the
read-only mount means the tool cannot modify what it checks. To publish
the image later (optional, human step): log in to a registry such as
GHCR as the repository owner, then
`docker build -t ghcr.io/9bzero/should-this-tool-call-run:0.5.0 .` and
`docker push ghcr.io/9bzero/should-this-tool-call-run:0.5.0`.

## MCP Registry

This tool runs as a live MCP stdio proxy, so it is the one member of the
trilogy that belongs in the official MCP Registry. `server.json` in this
repository root follows the registry schema
(`https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`)
and `package.json` carries the matching `mcpName`
(`io.github.9bzero/should-this-tool-call-run`). The listing is prepared but
**not yet published**. Remaining human steps, in order:

1. Publish the npm package version named in `server.json` first. The
   registry reads the published package and checks that its `mcpName`
   matches the `name` in `server.json`; a version that exists only on
   GitHub fails that check.
2. Install the official publisher CLI (`mcp-publisher`) and run
   `mcp-publisher validate` in this repository.
3. Run `mcp-publisher login github` and complete the GitHub device login
   as the repository owner. The `io.github.9bzero/*` namespace requires
   that identity.
4. Run `mcp-publisher publish`, then confirm the entry is visible:
   `curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.9bzero/should-this-tool-call-run"`

Note what the listing does: a client installing from the registry runs
`npx -y should-this-tool-call-run proxy -- <downstream command...>`, so the
installer still supplies the downstream MCP server command. This tool is a
firewall in front of a server, not a server with its own tools.

## Skills marketplaces

This repository ships a `SKILL.md` at its root, so agent-skill directories
that index public GitHub repositories can pick it up. Prepared in-repo;
the listing itself is a human step:

- **skills.sh** has no submission form: the first install registers the
  repository. Run `npx skills add 9bzero/should-this-tool-call-run` once from a scratch
  directory, then check `https://skills.sh/9bzero/should-this-tool-call-run`.
- **agentskill.sh**: submit the repository URL at
  `https://agentskill.sh/submit` (Analyze & Import) and wait for its
  security scan to finish.

Installing the skill only teaches an agent to run this scanner; it does
not grant the scanner any permissions, and the scan itself stays local.
