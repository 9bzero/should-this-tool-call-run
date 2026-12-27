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
  // Queue/audit writes must never crash the proxy mid-session: a full disk
  // or bad path degrades to a stderr note, enforcement still applies.
  const appendJsonl = (file, entry) => {
    try { fs.appendFileSync(file, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n'); }
    catch (err) { try { errorOutput.write(`should-this-tool-call-run proxy: could not write ${file}: ${err.message}\n`); } catch {} }
  };
  const audit = (entry) => { if (logFile) appendJsonl(logFile, entry); };

  // A server that exits early (or a client that disconnects) must not crash
  // the proxy with an unhandled EPIPE — that turned a clean shutdown into
  // exit code 1 on CI while passing locally.
  child.stdin.on('error', () => {});
  if (output.on) output.on('error', () => {});
  const toServer = (line) => { if (child.stdin.writable) { try { child.stdin.write(line + '\n'); } catch {} } };

  // Returns the message to forward, or null when it was blocked/queued and
  // the client has been answered (or it was a notification: no answer).
  const gate = (msg) => {
    if (msg?.method !== 'tools/call') return msg;
    let verdict;
    try { verdict = decideToolCall(msg.params, policy, history); }
    catch (err) {
      // Fail closed: an evaluation error must not wave a call through.
      verdict = { call: { name: msg.params?.name ?? 'unknown', arguments: {} }, action: 'block',
        result: { decision: 'block', blastRadius: { label: 'unknown' },
          findings: [{ severity: 'critical', rule: 'evaluation-error', title: `Policy evaluation failed: ${err.message}`, safer: 'Fix the policy and retry.' }] } };
    }
    history.push(verdict.call);
    if (history.length > 50) history.shift();
    audit({ tool: verdict.call.name, decision: verdict.result.decision, action: verdict.action, rules: verdict.result.findings.map(f => f.rule) });
    if (verdict.action === 'forward') return msg;
    if (verdict.action === 'queue' && queueFile) {
      appendJsonl(queueFile, { id: msg.id ?? null, call: verdict.call, decision: verdict.result.decision, findings: verdict.result.findings });
    }
    if (msg.id !== undefined && msg.id !== null) {
      try { output.write(JSON.stringify(blockedResponse(msg.id, verdict)) + '\n'); } catch {}
    }
    return null;
  };

  const rl = readline.createInterface({ input });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch {
      // Not JSON-RPC: forwarding garbage would corrupt the server's stream.
      try { errorOutput.write('should-this-tool-call-run proxy: dropped a non-JSON line from the client\n'); } catch {}
      return;
    }
    if (Array.isArray(msg)) {
      // JSON-RPC batch (older clients): gate every entry, forward the rest
      // as one batch. Forwarding a batch verbatim would smuggle tools/call
      // past the policy entirely.
      const forward = msg.map(gate).filter(m => m !== null);
      if (forward.length) toServer(JSON.stringify(forward));
      return;
    }
    const gated = gate(msg);
    if (gated !== null) toServer(line);
  });
  let killTimer;
  rl.on('close', () => {
    try { child.stdin.end(); } catch {}
    // A server that ignores stdin EOF must not hang the proxy (or CI)
    // forever: give it a grace period, then terminate it.
    killTimer = setTimeout(() => { try { child.kill('SIGTERM'); } catch {} }, 2000);
    killTimer.unref?.();
  });

  const serverRl = readline.createInterface({ input: child.stdout });
  serverRl.on('line', (line) => { try { output.write(line + '\n'); } catch {} });

  const onSignal = (sig) => { try { child.kill(sig); } catch {} };
  const onSigint = () => onSignal('SIGINT');
  const onSigterm = () => onSignal('SIGTERM');
  process.once('SIGINT', onSigint);
  process.once('SIGTERM', onSigterm);

  return new Promise((resolve) => {
    let settled = false;
    const settle = (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(killTimer);
      process.removeListener('SIGINT', onSigint);
      process.removeListener('SIGTERM', onSigterm);
      rl.close();
      serverRl.close();
      resolve(code);
    };
    child.on('error', (err) => { errorOutput.write(`should-this-tool-call-run proxy: failed to start server: ${err.message}\n`); settle(127); });
    // Wait for the server's stdout to drain before resolving, so the CLI's
    // process.exit() cannot truncate forwarded responses or SIGPIPE the
    // server into a nonzero exit.
    child.on('close', (code) => {
      if (child.stdout.readableEnded || child.stdout.destroyed) settle(code ?? 0);
      else child.stdout.once('end', () => settle(code ?? 0));
    });
  });
}
