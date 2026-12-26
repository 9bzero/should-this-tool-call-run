#!/usr/bin/env node
import fs from 'node:fs';
import { evaluate, toMarkdown, toSarif, RULES } from './core.js';

const [cmd, ...rest] = process.argv.slice(2);
const opt = (args, n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
const loadPolicy = (args) => {
  const file = opt(args, '--policy');
  const policy = file ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
  const review = opt(args, '--review');
  if (review) policy.reviewAction = review;
  return policy;
};
const USAGE = `Usage:
  should-this-tool-call-run check [file|-] [--policy policy.json] [--format json|markdown|sarif] [--fail-on block|review|never]
  should-this-tool-call-run proxy [--policy policy.json] [--review queue|block|allow] [--queue review.jsonl] [--log audit.jsonl] -- <mcp server command...>
  should-this-tool-call-run hook [--policy policy.json] [--review block|ask|allow]
  should-this-tool-call-run rules|benchmark`;

if (cmd === 'rules') { console.log(RULES.map(r => `${r.id}\t${r.sev}\t${r.title}`).join('\n')); process.exit(0); }
if (cmd === 'benchmark') { const { run } = await import('../benchmark/run.js'); await run(); process.exit(0); }

if (cmd === 'proxy') {
  const sep = rest.indexOf('--');
  const own = sep >= 0 ? rest.slice(0, sep) : rest;
  const serverCmd = sep >= 0 ? rest.slice(sep + 1) : [];
  if (!serverCmd.length) { console.error(USAGE); process.exit(2); }
  const { runProxy } = await import('./proxy.js');
  process.exit(await runProxy({
    command: serverCmd[0], args: serverCmd.slice(1), policy: loadPolicy(own),
    queueFile: opt(own, '--queue', 'should-this-tool-call-run.review.jsonl'),
    logFile: opt(own, '--log'),
  }));
}

if (cmd === 'hook') {
  const { runHook } = await import('./hook.js');
  const verdict = runHook(fs.readFileSync(0, 'utf8'), loadPolicy(rest));
  if (verdict.stdout) console.log(verdict.stdout);
  if (verdict.stderr) console.error(verdict.stderr);
  process.exit(verdict.exitCode);
}

if (cmd !== 'check') { console.log(USAGE); process.exit(cmd ? 2 : 0); }
const consumed = new Set(['--policy', '--format', '--fail-on'].flatMap(n => { const v = opt(rest, n); return v ? [n, v] : [n]; }));
const file = rest.find(a => !a.startsWith('--') && !consumed.has(a));
const raw = !file || file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(file, 'utf8');
let input; try { input = JSON.parse(raw); } catch { input = raw; }
const r = evaluate(input, loadPolicy(rest));
const fmt = opt(rest, '--format', 'json');
console.log(fmt === 'markdown' ? toMarkdown(r) : JSON.stringify(fmt === 'sarif' ? toSarif(r) : r, null, 2));
const fail = opt(rest, '--fail-on', 'block');
process.exit(fail === 'never' ? 0 : fail === 'review' && r.decision !== 'allow' ? 1 : r.decision === 'block' ? 1 : 0);
