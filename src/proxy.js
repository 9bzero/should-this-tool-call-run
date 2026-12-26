// Live MCP stdio proxy: sits between an MCP client and server, forwarding
// newline-delimited JSON-RPC verbatim except for tools/call, which is
// evaluated first. Blocked calls never reach the server; review calls are
// queued to a JSONL file (default) and also not forwarded. Zero deps.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import readline from 'node:readline';
import { evaluate } from './core.js';

export function decideToolCall(params, policy = {}, history = []) {
  const call = { name: params?.name ?? 'unknown', arguments: params?.arguments ?? {} };
  // Evaluate with recent history so multi-call chains (secret read, then
  // outbound send) are caught live, not just single calls.
  const result = evaluate([...history, call], policy);
  const reviewAction = policy.reviewAction ?? 'queue';
  let action = 'forward';
  if (result.decision === 'block') action = 'block';
  else if (result.decision === 'review') action = reviewAction === 'allow' ? 'forward' : reviewAction === 'block' ? 'block' : 'queue';
  return { call, result, action };
}

function blockedResponse(id, verdict) {
  const reasons = verdict.result.findings.slice(0, 5)
    .map(f => `- [${f.severity}] ${f.rule}: ${f.title}. Safer: ${f.safer}`).join('\n');
  const queued = verdict.action === 'queue';
  const text = queued
    ? `Tool call held for human review by should-this-tool-call-run and NOT executed. It was written to the review queue.\n${reasons}`
    : `Tool call blocked by should-this-tool-call-run (decision: ${verdict.result.decision}, blast radius ${verdict.result.blastRadius.label}). It was NOT executed.\n${reasons}`;
  return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], isError: true } };
}

export function runProxy({ command, args = [], policy = {}, queueFile, logFile, input = process.stdin, output = process.stdout, errorOutput = process.stderr }) {
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'inherit'] });
  const history = [];
  const audit = (entry) => { if (logFile) fs.appendFileSync(logFile, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n'); };

  const rl = readline.createInterface({ input });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { child.stdin.write(line + '\n'); return; }
    if (msg?.method !== 'tools/call') { child.stdin.write(line + '\n'); return; }
    const verdict = decideToolCall(msg.params, policy, history);
    history.push(verdict.call);
    if (history.length > 50) history.shift();
    audit({ tool: verdict.call.name, decision: verdict.result.decision, action: verdict.action, rules: verdict.result.findings.map(f => f.rule) });
    if (verdict.action === 'forward') { child.stdin.write(line + '\n'); return; }
    if (verdict.action === 'queue' && queueFile) {
      fs.appendFileSync(queueFile, JSON.stringify({ ts: new Date().toISOString(), id: msg.id ?? null, call: verdict.call, decision: verdict.result.decision, findings: verdict.result.findings }) + '\n');
    }
    if (msg.id !== undefined && msg.id !== null) output.write(JSON.stringify(blockedResponse(msg.id, verdict)) + '\n');
  });
  rl.on('close', () => child.stdin.end());

  const serverRl = readline.createInterface({ input: child.stdout });
  serverRl.on('line', (line) => output.write(line + '\n'));

  const onSignal = (sig) => { try { child.kill(sig); } catch {} };
  process.once('SIGINT', () => onSignal('SIGINT'));
  process.once('SIGTERM', () => onSignal('SIGTERM'));

  return new Promise((resolve) => {
    child.on('error', (err) => { errorOutput.write(`should-this-tool-call-run proxy: failed to start server: ${err.message}\n`); resolve(127); });
    child.on('close', (code) => resolve(code ?? 0));
  });
}
