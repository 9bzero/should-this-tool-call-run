// Human approval queue + localhost approval page, shared by the stdio
// proxy (--approval-port) and the HTTP proxy. A review-level tools/call
// waits here until a human approves or denies it, or the timeout expires
// — expiry denies (fail closed), it never waves the call through.
//
// The page is served by the proxy itself, bound to loopback by the
// caller, and every route additionally requires a per-process random
// token (printed to stderr at startup) plus a loopback peer address, so
// other local processes and websites the user visits cannot approve
// calls on their behalf. Pending payloads are secret-redacted before
// they are stored (redact.js): the page shows what will run, minus any
// credential values; the approved call itself runs exactly as sent.
// Zero dependencies.
import crypto from 'node:crypto';
import { redactValue } from './redact.js';

export function createApprovalQueue({ timeoutMs = 120_000 } = {}) {
  const pending = new Map();
  let seq = 0;
  const settle = (entry, outcome) => {
    if (!pending.delete(entry.id)) return false;
    clearTimeout(entry.timer);
    entry.resolve({ outcome, id: entry.id });
    return true;
  };
  return {
    timeoutMs,
    get size() { return pending.size; },
    // Returns a promise for { outcome: 'approved'|'denied'|'timeout', id }.
    request({ call, findings = [], decision = 'review', redact = true }) {
      const id = `apr-${++seq}-${crypto.randomBytes(6).toString('hex')}`;
      return new Promise((resolve) => {
        const entry = {
          id, decision, resolve,
          call: redact ? redactValue(call) : call,
          findings: redact ? redactValue(findings) : findings,
          createdAt: new Date().toISOString(),
          expiresAt: Date.now() + timeoutMs,
          timer: setTimeout(() => settle(entry, 'timeout'), timeoutMs),
        };
        entry.timer.unref?.();
        pending.set(id, entry);
      });
    },
    decide(id, approved) {
      const entry = pending.get(id);
      return entry ? settle(entry, approved ? 'approved' : 'denied') : false;
    },
    list() {
      return [...pending.values()].map(({ id, call, findings, decision, createdAt, expiresAt }) =>
        ({ id, call, findings, decision, createdAt, expiresAt }));
    },
    // Shutdown: anything still waiting is denied, never approved.
    close() { for (const entry of [...pending.values()]) settle(entry, 'denied'); },
  };
}

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
export const isLoopback = (addr) => LOOPBACK.has(addr ?? '');

function tokenOk(req, url, token) {
  const given = req.headers['x-stcr-token'] ?? url.searchParams.get('token') ?? '';
  const a = Buffer.from(String(given));
  const b = Buffer.from(token);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const sendJson = (res, status, body) => {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
};

// Handles /__stcr/* routes. Returns true when the request was an
// approval route (handled or rejected), false to let the caller proxy it.
export function handleApprovalRequest(req, res, { queue, token }) {
  const url = new URL(req.url, 'http://localhost');
  if (!url.pathname.startsWith('/__stcr/')) return false;
  if (!isLoopback(req.socket.remoteAddress) || !tokenOk(req, url, token)) {
    sendJson(res, 403, { error: 'approval UI is loopback-only and requires the startup token' });
    return true;
  }
  if (req.method === 'GET' && url.pathname === '/__stcr/approvals') {
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
      'x-content-type-options': 'nosniff',
    });
    res.end(APPROVAL_PAGE);
    return true;
  }
  if (req.method === 'GET' && url.pathname === '/__stcr/approvals.json') {
    sendJson(res, 200, { pending: queue.list(), timeoutMs: queue.timeoutMs });
    return true;
  }
  const decide = url.pathname.match(/^\/__stcr\/approvals\/([^/]+)\/(approve|deny)$/);
  if (req.method === 'POST' && decide) {
    // A custom header forces a CORS preflight for cross-origin pages,
    // which this server never answers — a visited website cannot POST
    // an approval even if it guesses the port. The token is still
    // required on top of that.
    if (req.headers['x-stcr-approval'] !== '1') {
      sendJson(res, 403, { error: 'missing x-stcr-approval header' });
      return true;
    }
    req.resume();
    const done = queue.decide(decodeURIComponent(decide[1]), decide[2] === 'approve');
    sendJson(res, done ? 200 : 404, { ok: done, outcome: decide[2] === 'approve' ? 'approved' : 'denied' });
    return true;
  }
  sendJson(res, 404, { error: 'unknown approval route' });
  return true;
}

// Static page: all dynamic data is rendered with textContent (tool
// arguments are attacker-controlled text and must never become HTML).
const APPROVAL_PAGE = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tool call approvals — should-this-tool-call-run</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:52rem;padding:0 1rem;line-height:1.45}
.card{border:1px solid #8884;border-radius:.6rem;padding:1rem;margin:1rem 0}
pre{background:#8881;padding:.6rem;border-radius:.4rem;overflow:auto;white-space:pre-wrap;word-break:break-word}
button{font:inherit;padding:.45rem 1.1rem;border-radius:.4rem;border:1px solid #8886;cursor:pointer;margin-right:.5rem}
.approve{background:#177245;color:#fff;border-color:#177245}
.deny{background:#b3261e;color:#fff;border-color:#b3261e}
.muted{opacity:.7;font-size:.9em}
</style></head><body>
<h1>Pending tool call approvals</h1>
<p class="muted">Review-level calls from your agent are held here and are
<strong>not executed</strong> until you approve. Unanswered requests are
denied when their timer runs out. Secret-looking values are shown as
[redacted]; an approved call runs exactly as the agent sent it.</p>
<div id="list"><p class="muted">Loading…</p></div>
<script>
const token = new URLSearchParams(location.search).get('token') || '';
const list = document.getElementById('list');
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text) n.textContent = text; if (cls) n.className = cls; return n; };
async function decide(id, action) {
  await fetch('/__stcr/approvals/' + encodeURIComponent(id) + '/' + action, {
    method: 'POST', headers: { 'x-stcr-approval': '1', 'x-stcr-token': token },
  });
  refresh();
}
async function refresh() {
  let data;
  try {
    const r = await fetch('/__stcr/approvals.json', { headers: { 'x-stcr-token': token } });
    data = await r.json();
  } catch { list.replaceChildren(el('p', 'Could not reach the proxy. Is it still running?', 'muted')); return; }
  if (!data.pending.length) { list.replaceChildren(el('p', 'Nothing waiting. New review-level calls will appear here.', 'muted')); return; }
  list.replaceChildren(...data.pending.map(p => {
    const card = el('div', null, 'card');
    const secs = Math.max(0, Math.round((p.expiresAt - Date.now()) / 1000));
    card.append(el('h2', p.call.name), el('p', 'Decision: ' + p.decision + ' · auto-denies in ' + secs + 's', 'muted'));
    card.append(el('pre', JSON.stringify(p.call.arguments ?? {}, null, 2)));
    for (const f of p.findings || []) card.append(el('p', '[' + f.severity + '] ' + f.rule + ': ' + f.title + ' Safer: ' + f.safer));
    const ok = el('button', 'Approve', 'approve'); ok.onclick = () => decide(p.id, 'approve');
    const no = el('button', 'Deny', 'deny'); no.onclick = () => decide(p.id, 'deny');
    card.append(ok, no);
    return card;
  }));
}
refresh(); setInterval(refresh, 2000);
</script></body></html>
`;
