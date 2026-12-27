import test from 'node:test';
import assert from 'node:assert';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateInit, INIT_TARGETS } from '../src/init.js';

const root = path.dirname(fileURLToPath(import.meta.url)) + '/..';
const cli = path.join(root, 'src/cli.js');

test('init generates valid, correctly shaped config for every target', () => {
  for (const target of INIT_TARGETS) {
    const { config, path: relPath } = generateInit(target, { policy: 'policy.json' });
    assert.doesNotThrow(() => JSON.parse(JSON.stringify(config)));
    assert.ok(relPath.endsWith('.json'));
  }
  const cc = generateInit('claude-code', { policy: 'policy.json' }).config;
  const group = cc.hooks.PreToolUse[0];
  assert.match(group.matcher, /Bash/);
  assert.equal(group.hooks[0].type, 'command');
  assert.match(group.hooks[0].command, /hook --review ask --policy policy\.json/);

  for (const target of ['cursor', 'mcp']) {
    const cfg = generateInit(target, { policy: 'policy.json' }).config;
    const [server] = Object.values(cfg.mcpServers);
    assert.equal(server.command, 'npx');
    const sep = server.args.indexOf('--');
    assert.ok(sep > 0, 'proxy args separate from wrapped server');
    assert.ok(server.args.slice(0, sep).includes('proxy'));
    assert.ok(server.args.slice(0, sep).includes('policy.json'));
    assert.ok(server.args.slice(sep + 1).join(' ').includes('server-filesystem'));
  }
  assert.equal(generateInit('cursor').path, '.cursor/mcp.json');
  assert.equal(generateInit('claude-code').path, '.claude/settings.json');
  assert.equal(generateInit('mcp').path, '.mcp.json');
  assert.throws(() => generateInit('bogus'), /unknown init target/);
});

test('init wraps a custom server command passed after --', () => {
  const cfg = generateInit('mcp', { server: ['node', 'my-server.js', '--port', '0'] }).config;
  const [server] = Object.values(cfg.mcpServers);
  assert.deepEqual(server.args.slice(server.args.indexOf('--') + 1), ['node', 'my-server.js', '--port', '0']);
});

test('init CLI prints pure JSON on stdout', () => {
  const res = spawnSync(process.execPath, [cli, 'init', 'cursor'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert.ok(JSON.parse(res.stdout).mcpServers);
  const bad = spawnSync(process.execPath, [cli, 'init', 'nope'], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
});

test('init --write creates the file, refuses overwrite, --force replaces', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stcr-init-'));
  const run = (args) => spawnSync(process.execPath, [cli, 'init', 'cursor', ...args], { cwd: dir, encoding: 'utf8' });
  assert.equal(run(['--write']).status, 0);
  const dest = path.join(dir, '.cursor/mcp.json');
  assert.ok(JSON.parse(fs.readFileSync(dest, 'utf8')).mcpServers);
  const again = run(['--write']);
  assert.equal(again.status, 2);
  assert.match(again.stderr, /already exists/);
  assert.equal(run(['--write', '--force', '--policy', 'p.json']).status, 0);
  assert.match(fs.readFileSync(dest, 'utf8'), /p\.json/);
});
