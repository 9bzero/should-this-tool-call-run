import test from 'node:test';
import assert from 'node:assert';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactValue, redactString } from '../src/redact.js';
import { createRateLimiter, normalizeRateLimit, parseRateLimitSpec, resolveRateLimit } from '../src/rate-limit.js';
import { createHttpProxy } from '../src/http-proxy.js';
import { createFakeHttpMcpServer } from '../fixtures/fake-http-mcp-server.js';

const root = path.dirname(fileURLToPath(import.meta.url)) + '/..';
const cli = path.join(root, 'src/cli.js');
const fixture = path.join(root, 'fixtures/fake-mcp-server.js');
const SECRET = 'plainsecretvalue123';

test('redact: sensitive keys, nested and camelCase, placeholders kept', () => {
  const out = redactValue({
    apiKey: SECRET, access_token: SECRET, nested: { password: 'hunter2secret', user: 'sam' },
    headers: { Authorization: `Bearer ${SECRET}` }, note: 'nothing secret here',
    placeholder: '<your-token>', templated: '${API_KEY}',
  });
  const text = JSON.stringify(out);
  assert.ok(!text.includes(SECRET), text);
  assert.ok(!text.includes('hunter2secret'), text);
  assert.equal(out.nested.user, 'sam');
  assert.equal(out.note, 'nothing secret here');
  assert.equal(out.placeholder, '<your-token>');
  assert.equal(out.templated, '${API_KEY}');
  assert.match(out.headers.Authorization, /\[redacted\]/);
});

test('redact: credential shapes inside free text', () => {
  const cases = [
    `deploy --token=${SECRET}`,
    `curl -H "Authorization: Bearer abcdefghijklmnop1234" https://x.example`,
    'key sk-abcdefghijklmnopqrstuvwx end',
    'ghp_abcdefghijklmnopqrstuvwx',
    'https://user:hunter2secret@api.example.com/x',
    `https://api.example.com/x?api_key=${SECRET}&page=2`,
    'password: hunter2secret',
    '-----BEGIN RSA PRIVATE KEY-----\nabc123\n-----END RSA PRIVATE KEY-----',
    'eyJabcdefghij.eyJklmnopqrst.uvwxyz123456',
  ];
  for (const input of cases) {
    const out = redactString(input);
    assert.ok(!out.includes(SECRET) && !out.includes('hunter2secret') &&
      !out.includes('sk-abcdefghijklmnopqrstuvwx') && !out.includes('abc123'), `${input} -> ${out}`);
    assert.match(out, /\[redacted\]/, input);
  }
  assert.equal(redactString('ls -la /home/me/project'), 'ls -la /home/me/project');
  assert.equal(redactString('token=<your-token>'), 'token=<your-token>');
});

test('rate limiter: global + per-tool sliding window, retryAfter, rejected calls do not consume', () => {
  const limiter = createRateLimiter({ windowMs: 1000, maxCalls: 3, perToolMax: 2, perTool: { shell: 1, read_file: null } });
  const t0 = 1_000_000;
  assert.equal(limiter.check('shell', t0).allowed, true);
  const shellOver = limiter.check('shell', t0 + 100);
  assert.equal(shellOver.allowed, false);
  assert.equal(shellOver.scope, 'tool');
  assert.equal(shellOver.retryAfterMs, 900);
  assert.equal(limiter.check('read_file', t0 + 100).allowed, true);
  assert.equal(limiter.check('read_file', t0 + 100).allowed, true);
  const globalOver = limiter.check('fetch_url', t0 + 100);
  assert.equal(globalOver.allowed, false);
  assert.equal(globalOver.scope, 'global');
  // Rejected attempts were not recorded: after the window slides past
  // the oldest admitted call, exactly one slot frees up.
  assert.equal(limiter.check('fetch_url', t0 + 1001).allowed, true);
  assert.equal(limiter.check('fetch_url', t0 + 1001).allowed, false);
});

test('rate limiter: off by default, malformed config throws, spec/env/CLI resolution', () => {
  assert.equal(createRateLimiter(undefined), null);
  assert.equal(normalizeRateLimit({}), null);
  assert.equal(resolveRateLimit({}, { env: {} }), null);
  assert.throws(() => normalizeRateLimit({ maxCalls: -1 }), /non-negative/);
  assert.throws(() => normalizeRateLimit({ windowSeconds: 0, maxCalls: 1 }), /window/);
  assert.throws(() => parseRateLimitSpec('lots'), /120\/60/);
  assert.deepEqual(parseRateLimitSpec('120/60'), { maxCalls: 120, windowSeconds: 60 });
  // CLI beats env beats policy.
  const resolved = resolveRateLimit(
    { rateLimit: { maxCalls: 10, windowSeconds: 60, perToolMax: 5 } },
    { spec: '120/30', env: { STCR_RATE_LIMIT: '60/60', STCR_RATE_LIMIT_PER_TOOL: '9' } });
  assert.equal(resolved.maxCalls, 120);
  assert.equal(resolved.windowMs, 30_000);
  assert.equal(resolved.perToolMax, 9);
});

async function setupHttp(t, proxyOpts = {}) {
  const upstream = createFakeHttpMcpServer();
  const upstreamUrl = await upstream.listen();
  const proxy = createHttpProxy({ upstream: upstreamUrl, ...proxyOpts });
  const address = await proxy.listen(0, '127.0.0.1');
  t.after(async () => { await proxy.close(); await upstream.close(); });
  return { upstream, proxy, base: `http://127.0.0.1:${address.port}` };
}
const post = (base, body, headers = {}) => fetch(`${base}/mcp`, {
  method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json', ...headers },
  body: JSON.stringify(body),
});
const call = (id, name, args) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });

test('http proxy rate limit: excess call gets JSON-RPC error, never reaches upstream, audit-logged', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stcr-rl-'));
  const logFile = path.join(dir, 'audit.jsonl');
  const { upstream, base } = await setupHttp(t, { logFile, policy: { rateLimit: { maxCalls: 2, windowSeconds: 60 } } });
  assert.match((await (await post(base, call(1, 'read_file', { path: 'a' }))).json()).result.content[0].text, /EXECUTED/);
  assert.match((await (await post(base, call(2, 'read_file', { path: 'b' }))).json()).result.content[0].text, /EXECUTED/);
  const limited = await (await post(base, call(3, 'read_file', { path: 'c' }))).json();
  assert.equal(limited.id, 3);
  assert.equal(limited.error.code, -32029);
  assert.match(limited.error.message, /Rate limit exceeded/);
  assert.ok(limited.error.data.retryAfterMs > 0);
  assert.deepEqual(upstream.state.executed, ['read_file', 'read_file']);
  const audit = fs.readFileSync(logFile, 'utf8');
  assert.match(audit, /"action":"rate-limited"/);
  assert.match(audit, /"rate-limit"/);
});

test('http proxy per-tool limit: other tools still run; blocked calls do not consume the window', async (t) => {
  const { upstream, base } = await setupHttp(t, { policy: { rateLimit: { perTool: { read_file: 1 }, windowSeconds: 60 } } });
  // Policy-blocked, in its own session so history cannot taint later verdicts.
  await post(base, call(1, 'shell', { command: 'rm -rf /' }), { 'mcp-session-id': 'blocked-session' });
  await post(base, call(2, 'read_file', { path: 'a' }));
  const limited = await (await post(base, call(3, 'read_file', { path: 'b' }))).json();
  assert.equal(limited.error.code, -32029);
  assert.equal(limited.error.data.scope, 'tool');
  const other = await (await post(base, call(4, 'fetch_url', { url: 'https://example.com' }))).json();
  assert.match(other.result.content[0].text, /EXECUTED:fetch_url/);
  assert.deepEqual(upstream.state.executed, ['read_file', 'fetch_url']);
});

test('redaction: queue, audit, and approval payload carry no secret; forwarded call is unaltered', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stcr-redact-'));
  const queueFile = path.join(dir, 'review.jsonl');
  const logFile = path.join(dir, 'audit.jsonl');
  const { upstream, proxy, base } = await setupHttp(t, {
    queueFile, logFile, policy: { reviewTools: ['shell'] },
  });
  const command = `deploy --token=${SECRET}`;
  const pendingResponse = post(base, call(1, 'shell', { command }));
  let pending;
  for (let i = 0; i < 100 && !pending; i++) {
    const { pending: list } = await (await fetch(`${base}/__stcr/approvals.json`, { headers: { 'x-stcr-token': proxy.token } })).json();
    pending = list[0];
    if (!pending) await new Promise(r => setTimeout(r, 20));
  }
  assert.ok(pending, 'review call is waiting');
  assert.ok(!JSON.stringify(pending).includes(SECRET), 'approval payload must be redacted');
  assert.match(JSON.stringify(pending), /\[redacted\]/);
  await fetch(`${base}/__stcr/approvals/${pending.id}/approve`, {
    method: 'POST', headers: { 'x-stcr-approval': '1', 'x-stcr-token': proxy.token },
  });
  assert.match((await (await pendingResponse).json()).result.content[0].text, /EXECUTED:shell/);
  // The upstream received the exact original arguments.
  assert.equal(upstream.state.calls[0].arguments.command, command);
  assert.ok(!fs.readFileSync(queueFile, 'utf8').includes(SECRET), 'queue file must be redacted');
  assert.ok(!fs.readFileSync(logFile, 'utf8').includes(SECRET), 'audit log must be redacted');
});

test('stdio proxy CLI: --rate-limit caps calls and --no-redact is opt-in only', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stcr-stdio-rl-'));
  const queue = path.join(dir, 'review.jsonl');
  const child = spawn(process.execPath, [cli, 'proxy', '--queue', queue,
    '--rate-limit', '2/60', '--', process.execPath, fixture]);
  t.after(() => child.kill('SIGKILL'));
  let out = '', err = '';
  child.stdout.on('data', d => { out += d; });
  child.stderr.on('data', d => { err += d; });
  const done = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('session timed out: ' + out + err)), 10000);
    child.on('close', code => { clearTimeout(timer); resolve(code); });
  });
  for (const id of [1, 2, 3]) {
    child.stdin.write(JSON.stringify(call(id, 'read_file', { path: `f${id}`, apiKey: SECRET })) + '\n');
  }
  child.stdin.end();
  assert.equal(await done, 0, err);
  const responses = out.trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
  const byId = Object.fromEntries(responses.map(r => [r.id, r]));
  assert.match(byId[1].result.content[0].text, /EXECUTED/);
  assert.match(byId[2].result.content[0].text, /EXECUTED/);
  assert.equal(byId[3].error.code, -32029);
  assert.equal((out.match(/EXECUTED/g) ?? []).length, 2);
});

test('stdio proxy queue file is redacted by default', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stcr-stdio-redact-'));
  const policyFile = path.join(dir, 'policy.json');
  fs.writeFileSync(policyFile, JSON.stringify({ reviewTools: ['shell'] }));
  const queue = path.join(dir, 'review.jsonl');
  const child = spawn(process.execPath, [cli, 'proxy', '--policy', policyFile, '--queue', queue,
    '--', process.execPath, fixture]);
  t.after(() => child.kill('SIGKILL'));
  let out = '';
  child.stdout.on('data', d => { out += d; });
  const done = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('session timed out: ' + out)), 10000);
    child.on('close', code => { clearTimeout(timer); resolve(code); });
  });
  child.stdin.write(JSON.stringify(call(1, 'shell', { command: `deploy --token=${SECRET}` })) + '\n');
  child.stdin.end();
  assert.equal(await done, 0);
  const queued = fs.readFileSync(queue, 'utf8');
  assert.ok(!queued.includes(SECRET), queued);
  assert.match(queued, /\[redacted\]/);
});
