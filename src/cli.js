#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { evaluate, toMarkdown, toSarif, RULES } from './core.js';
import { VERSION } from './version.js';

const [cmd, ...rest] = process.argv.slice(2);
const opt = (args, n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
const fail = (message) => { console.error(`should-this-tool-call-run: ${message}`); process.exit(2); };
const loadPolicy = (args) => {
  const file = opt(args, '--policy');
  let policy = {};
  if (file) {
    try { policy = JSON.parse(fs.readFileSync(file, 'utf8')); }
    catch (err) { fail(`could not read policy file ${file}: ${err.message}`); }
  }
  const review = opt(args, '--review');
  if (review) policy.reviewAction = review;
  if (args.includes('--no-redact')) policy.redact = false;
  return policy;
};
// Rate limits: policy file < STCR_RATE_LIMIT[_PER_TOOL] env < CLI flags.
// Resolved (and validated) here so a malformed limit fails at startup
// with a plain message instead of silently meaning unlimited.
const loadRateLimit = async (args, policy) => {
  const { resolveRateLimit } = await import('./rate-limit.js');
  try {
    return resolveRateLimit(policy, {
      spec: opt(args, '--rate-limit'),
      perToolMax: opt(args, '--rate-limit-per-tool'),
    });
  } catch (err) { fail(err.message); }
};
const USAGE = `Usage:
  should-this-tool-call-run check [file|-] [--policy policy.json] [--format json|markdown|sarif] [--fail-on block|review|never]
  should-this-tool-call-run mcp-config [file|-] [--policy policy.json] [--format json|markdown|sarif] [--fail-on block|review|never]  (static check of an mcpServers config; starts nothing)
  should-this-tool-call-run proxy [--policy policy.json] [--review queue|block|allow] [--queue review.jsonl] [--log audit.jsonl] [--approval-port 8788] [--approval-timeout 120] [--rate-limit 120/60] [--rate-limit-per-tool 30] [--no-redact] -- <mcp server command...>
  should-this-tool-call-run http-proxy --upstream http://127.0.0.1:3000/mcp [--legacy-sse] [--port 8787] [--host 127.0.0.1] [--policy policy.json] [--review approve|queue|block|allow] [--approval-timeout 120] [--queue review.jsonl] [--log audit.jsonl] [--rate-limit 120/60] [--rate-limit-per-tool 30] [--no-redact]
  should-this-tool-call-run hook [--policy policy.json] [--review block|ask|allow]
  should-this-tool-call-run init claude-code|cursor|mcp|mcp-http [--write] [--force] [--policy policy.json] [-- <mcp server command...>]
  should-this-tool-call-run serve [--policy policy.json]  (standalone MCP server over stdio: check_tool_call, check_mcp_config, list_rules; also the default with no command)
  should-this-tool-call-run rules|benchmark [--realworld]`;

// No command (how MCP clients and directories launch the package) or an
// explicit `serve`: standalone MCP server over stdio. Local only, no
// auth by design — see src/mcp-server.js for why that is safe here and
// where it would stop being safe.
if (!cmd || cmd === 'serve') {
  const { runMcpServer } = await import('./mcp-server.js');
  runMcpServer();
  await new Promise((resolve) => process.stdin.once('end', resolve));
  process.exit(0);
} else if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
  console.log(USAGE);
  process.exit(0);
} else if (cmd === 'rules') {
  const { MCP_CONFIG_RULES } = await import('./mcp-config.js');
  console.log(RULES.map(r => `${r.id}\t${r.sev}\t${r.title}`).join('\n'));
  console.log(MCP_CONFIG_RULES.map(r => `${r.id}\t${r.sev}\t${r.title} (mcp-config)`).join('\n'));
  process.exit(0);
}
if (cmd === 'benchmark') {
  if (rest.includes('--realworld') || rest.includes('realworld')) {
    const { runRealworld } = await import('../benchmark/realworld.js');
    await runRealworld();
  } else {
    const { run } = await import('../benchmark/run.js');
    await run();
  }
  process.exit(0);
}

if (cmd === 'init') {
  const sep = rest.indexOf('--');
  const own = sep >= 0 ? rest.slice(0, sep) : rest;
  const server = sep >= 0 ? rest.slice(sep + 1) : undefined;
  const target = own.find(a => !a.startsWith('--') && a !== opt(own, '--policy'));
  const { generateInit, INIT_TARGETS } = await import('./init.js');
  if (!target || !INIT_TARGETS.includes(target)) fail(`init needs a target: ${INIT_TARGETS.join('|')}\n${USAGE}`);
  if (server !== undefined && !server.length) fail('init: no server command after --');
  const { path: relPath, config, notes } = generateInit(target, { policy: opt(own, '--policy'), server });
  const text = JSON.stringify(config, null, 2) + '\n';
  if (!own.includes('--write')) {
    process.stdout.write(text);
    console.error(`# Save as ${relPath} (or re-run with --write).`);
    for (const note of notes) console.error(`# ${note}`);
    process.exit(0);
  }
  const dest = path.resolve(relPath);
  if (fs.existsSync(dest) && !own.includes('--force')) {
    fail(`${relPath} already exists; refusing to overwrite without --force (merge the printed config by hand, or re-run with --force)`);
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, text);
  console.log(`Wrote ${relPath}`);
  for (const note of notes) console.log(`- ${note}`);
  process.exit(0);
}

if (cmd === 'proxy') {
  const sep = rest.indexOf('--');
  const own = sep >= 0 ? rest.slice(0, sep) : rest;
  const serverCmd = sep >= 0 ? rest.slice(sep + 1) : [];
  if (!serverCmd.length) { console.error(USAGE); process.exit(2); }
  const { runProxy } = await import('./proxy.js');
  const approvalPort = opt(own, '--approval-port');
  const policy = loadPolicy(own);
  process.exit(await runProxy({
    command: serverCmd[0], args: serverCmd.slice(1), policy,
    queueFile: opt(own, '--queue', 'should-this-tool-call-run.review.jsonl'),
    logFile: opt(own, '--log'),
    approvalPort: approvalPort === undefined ? undefined : Number(approvalPort),
    approvalTimeoutMs: Number(opt(own, '--approval-timeout', '120')) * 1000,
    rateLimit: await loadRateLimit(own, policy),
  }));
}

if (cmd === 'http-proxy') {
  const upstream = opt(rest, '--upstream');
  if (!upstream) { console.error('http-proxy needs --upstream <url of your MCP server>\n' + USAGE); process.exit(2); }
  const policy = loadPolicy(rest);
  // approve (default): review calls wait on the loopback approval page.
  // queue: held immediately like the stdio proxy, no page wait.
  const review = policy.reviewAction ?? 'approve';
  if (!['approve', 'queue', 'block', 'allow'].includes(review)) fail(`--review must be approve|queue|block|allow, got ${review}`);
  if (review === 'approve' || review === 'queue') delete policy.reviewAction;
  const { createHttpProxy } = await import('./http-proxy.js');
  const rateLimit = await loadRateLimit(rest, policy);
  const legacySse = rest.includes('--legacy-sse');
  let proxy;
  try {
    proxy = createHttpProxy({
      upstream, policy, approvalUi: review === 'approve',
      approvalTimeoutMs: Number(opt(rest, '--approval-timeout', '120')) * 1000,
      queueFile: opt(rest, '--queue', 'should-this-tool-call-run.review.jsonl'),
      logFile: opt(rest, '--log'),
      legacySse, rateLimit,
    });
  } catch (err) { fail(`bad --upstream ${upstream}: ${err.message}`); }
  const host = opt(rest, '--host', '127.0.0.1');
  const address = await proxy.listen(Number(opt(rest, '--port', '8787')), host)
    .catch(err => fail(`could not listen on ${host}:${opt(rest, '--port', '8787')}: ${err.message}`));
  console.error(`should-this-tool-call-run http-proxy: http://${host}:${address.port} -> ${upstream} (review: ${review}${legacySse ? ', legacy HTTP+SSE at /sse' : ''}${rateLimit ? `, rate limit ${rateLimit.maxCalls ?? 'per-tool'}/${Math.round(rateLimit.windowMs / 1000)}s` : ''})`);
  if (review === 'approve') console.error(`should-this-tool-call-run http-proxy: approval UI at http://127.0.0.1:${address.port}${proxy.approvalPath}`);
  if (host !== '127.0.0.1' && host !== '::1' && host !== 'localhost') {
    console.error('should-this-tool-call-run http-proxy: WARNING bound beyond loopback — anyone who can reach this port can call your MCP server through it. The approval page itself stays loopback-only.');
  }
  await new Promise((resolve) => {
    process.once('SIGINT', resolve);
    process.once('SIGTERM', resolve);
  });
  await proxy.close();
  process.exit(0);
}

if (cmd === 'hook') {
  const { runHook } = await import('./hook.js');
  const verdict = runHook(fs.readFileSync(0, 'utf8'), loadPolicy(rest));
  if (verdict.stdout) console.log(verdict.stdout);
  if (verdict.stderr) console.error(verdict.stderr);
  process.exit(verdict.exitCode);
}

if (cmd !== 'check' && cmd !== 'mcp-config') { console.log(USAGE); process.exit(cmd ? 2 : 0); }
const consumed = new Set(['--policy', '--format', '--fail-on'].flatMap(n => { const v = opt(rest, n); return v ? [n, v] : [n]; }));
const file = rest.find(a => !a.startsWith('--') && !consumed.has(a));
let raw;
try { raw = !file || file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(file, 'utf8'); }
catch (err) { fail(`could not read ${file}: ${err.message}`); }
let input; try { input = JSON.parse(raw); } catch { input = raw; }
const policy = loadPolicy(rest);
const fmt = opt(rest, '--format', 'json');
// An mcpServers config is not a tool call: route it to the static config
// checker (explicit `mcp-config`, or `check` given a config file) instead
// of reporting a misleading "unknown tool".
const { evaluateMcpConfig, isMcpConfigShape, mcpConfigToMarkdown } = await import('./mcp-config.js');
if (cmd === 'mcp-config' || isMcpConfigShape(input)) {
  const r = evaluateMcpConfig(input, policy);
  console.log(fmt === 'markdown' ? mcpConfigToMarkdown(r) : JSON.stringify(fmt === 'sarif' ? toSarif(r, VERSION) : r, null, 2));
  const failOn = opt(rest, '--fail-on', 'block');
  process.exit(failOn === 'never' ? 0 : failOn === 'review' && r.decision !== 'allow' ? 1 : r.decision === 'block' ? 1 : 0);
}
const r = evaluate(input, policy);
console.log(fmt === 'markdown' ? toMarkdown(r) : JSON.stringify(fmt === 'sarif' ? toSarif(r, VERSION) : r, null, 2));
const failOn = opt(rest, '--fail-on', 'block');
process.exit(failOn === 'never' ? 0 : failOn === 'review' && r.decision !== 'allow' ? 1 : r.decision === 'block' ? 1 : 0);
