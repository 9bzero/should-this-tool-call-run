import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { handleMessage, SERVER_TOOLS } from '../src/mcp-server.js';
import { readFileSync } from 'node:fs';

test('initialize negotiates protocol and names the server', () => {
  const res = handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } });
  assert.equal(res.result.protocolVersion, '2025-03-26');
  assert.equal(res.result.serverInfo.name, 'should-this-tool-call-run');
  // 0.6.0 shipped calling itself 0.5.0 here; keep it tied to package.json.
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(res.result.serverInfo.version, pkg.version);
  assert.deepEqual(res.result.capabilities, { tools: {} });
});

test('tools/list exposes the three read-only checks', () => {
  const res = handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.deepEqual(res.result.tools.map((t) => t.name), ['check_tool_call', 'check_mcp_config', 'list_rules']);
  for (const tool of SERVER_TOOLS) {
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.idempotentHint, true);
    assert.equal(tool.inputSchema.type, 'object');
  }
});

test('check_tool_call blocks a destructive call, executes nothing', () => {
  const res = handleMessage({
    jsonrpc: '2.0', id: 3, method: 'tools/call',
    params: { name: 'check_tool_call', arguments: { call: { name: 'shell', arguments: { command: 'rm -rf /' } } } },
  });
  assert.equal(res.result.isError, false);
  assert.equal(res.result.structuredContent.decision, 'block');
});

test('check_mcp_config and list_rules answer from the same logic as the CLI', () => {
  const cfg = handleMessage({
    jsonrpc: '2.0', id: 4, method: 'tools/call',
    params: { name: 'check_mcp_config', arguments: { config: { mcpServers: { fs: { command: 'npx', args: ['-y', 'server-filesystem', '.'] } } } } },
  });
  assert.equal(cfg.result.structuredContent.kind, 'mcp-config');
  const rules = handleMessage({
    jsonrpc: '2.0', id: 5, method: 'tools/call',
    params: { name: 'list_rules', arguments: { kind: 'mcp-config' } },
  });
  assert.ok(rules.result.structuredContent.mcpConfigRules.length > 0);
  assert.equal(rules.result.structuredContent.toolCallRules, undefined);
});

test('bad tool and unknown method fail in-band, notifications stay silent', () => {
  const bad = handleMessage({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'nope', arguments: {} } });
  assert.equal(bad.result.isError, true);
  const unknown = handleMessage({ jsonrpc: '2.0', id: 7, method: 'resources/list' });
  assert.equal(unknown.error.code, -32601);
  assert.equal(handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
});

test('the CLI with no command speaks MCP over stdio', async () => {
  const child = spawn(process.execPath, ['src/cli.js'], { stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stdin.end([
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
    JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    '',
  ].join('\n'));
  const code = await new Promise((resolve) => child.once('close', resolve));
  assert.equal(code, 0);
  const lines = out.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, 2);
  assert.equal(lines[1].result.tools.length, 3);
});
