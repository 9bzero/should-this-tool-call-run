// Live MCP HTTP proxy: sits between an MCP client and a streamable-HTTP
// MCP server. POST bodies are JSON-RPC (single message or batch);
// tools/call is evaluated before forwarding, with the same
// allow/block/review policy as the stdio proxy. Review calls wait for a
// human decision on the loopback approval page (approval.js) and are
// denied on timeout. Responses stream through untouched — including
// text/event-stream (SSE) — whenever nothing was held back locally, so
// server notifications interleaved with a response keep flowing. The
// GET SSE stream (server-initiated messages) and DELETE (session
// termination) are forwarded verbatim: tools/call only ever travels
// client -> server, which is the direction this proxy gates.
//
// Honest limits: JSON-RPC POST only (a non-JSON body is rejected, not
// forwarded); when a batch mixes forwarded and locally blocked entries
// the upstream reply is buffered and merged, so that one response does
// not stream; the legacy HTTP+SSE transport (separate /sse + /messages
// endpoints, 2024-11-05) is not supported. Zero dependencies.
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { safeDecide, blockedResponse } from './proxy.js';
import { createApprovalQueue, handleApprovalRequest } from './approval.js';

const HOP_HEADERS = new Set(['host', 'connection', 'content-length', 'transfer-encoding',
  'keep-alive', 'te', 'trailer', 'upgrade', 'proxy-authorization', 'proxy-authenticate',
  // Dropped so an upstream reply we must buffer/merge arrives uncompressed.
  'accept-encoding', 'content-encoding']);

const forwardHeaders = (headers) => Object.fromEntries(
  Object.entries(headers).filter(([k]) => !HOP_HEADERS.has(k.toLowerCase())));

function parseSseMessages(text) {
  const messages = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    const data = block.split(/\r?\n/).filter(l => l.startsWith('data:'))
      .map(l => l.slice(5).trimStart()).join('\n');
    if (!data) continue;
    try { messages.push(JSON.parse(data)); } catch { /* keep-alive/comment */ }
  }
  return messages;
}

export function createHttpProxy({
  upstream, policy = {}, queueFile, logFile,
  approvalUi = true, approvalTimeoutMs = 120_000,
  maxBodyBytes = 10 * 1024 * 1024,
} = {}) {
  const upstreamUrl = new URL(upstream);
  const approvals = createApprovalQueue({ timeoutMs: approvalTimeoutMs });
  const token = crypto.randomBytes(24).toString('hex');
  // Sequence history per MCP session (mcp-session-id), so one client's
  // secret-read does not incriminate another's send. Capped.
  const histories = new Map();
  const historyFor = (req) => {
    const key = req.headers['mcp-session-id'] ?? 'default';
    if (!histories.has(key)) {
      if (histories.size >= 100) histories.delete(histories.keys().next().value);
      histories.set(key, []);
    }
    return histories.get(key);
  };
  const appendJsonl = (file, entry) => {
    try { fs.appendFileSync(file, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n'); }
    catch { /* audit/queue writes must never break enforcement */ }
  };
  const audit = (entry) => { if (logFile) appendJsonl(logFile, entry); };

  const upstreamRequest = (req, body) => new Promise((resolve, reject) => {
    const lib = upstreamUrl.protocol === 'https:' ? https : http;
    const headers = { ...forwardHeaders(req.headers) };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = Buffer.byteLength(body);
    }
    const upReq = lib.request(upstreamUrl, { method: req.method, headers }, resolve);
    upReq.on('error', reject);
    req.on('close', () => upReq.destroy());
    if (body !== undefined) upReq.end(body); else upReq.end();
  });

  const sendJson = (res, status, body, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify(body));
  };
  const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });

  // Gate one message. Returns { forward } or { response } (response may
  // be undefined for a dropped notification).
  async function gate(msg, history) {
    if (msg?.method !== 'tools/call') return { forward: msg };
    const verdict = safeDecide(msg.params, policy, history);
    history.push(verdict.call);
    if (history.length > 50) history.shift();
    if (verdict.action === 'queue' && queueFile) {
      appendJsonl(queueFile, { id: msg.id ?? null, call: verdict.call, decision: verdict.result.decision, findings: verdict.result.findings });
    }
    let action = verdict.action, outcome;
    if (action === 'queue' && approvalUi) {
      ({ outcome } = await approvals.request({ call: verdict.call, findings: verdict.result.findings, decision: verdict.result.decision }));
      action = outcome === 'approved' ? 'forward' : 'block';
    }
    audit({ tool: verdict.call.name, decision: verdict.result.decision, action, outcome, rules: verdict.result.findings.map(f => f.rule) });
    if (action === 'forward') return { forward: msg };
    const hasId = msg.id !== undefined && msg.id !== null;
    return { response: hasId ? blockedResponse(msg.id, verdict, outcome) : undefined };
  }

  async function handlePost(req, res) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxBodyBytes) { sendJson(res, 413, rpcError(null, -32600, 'request body too large')); req.destroy(); return; }
      chunks.push(chunk);
    }
    let parsed;
    try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { sendJson(res, 400, rpcError(null, -32700, 'parse error: MCP HTTP proxy accepts JSON-RPC bodies only')); return; }
    const isBatch = Array.isArray(parsed);
    const messages = isBatch ? parsed : [parsed];
    if (!messages.length) { sendJson(res, 400, rpcError(null, -32600, 'empty batch')); return; }

    const history = historyFor(req);
    const forward = [], local = new Map(); // index -> response
    for (const [i, msg] of messages.entries()) {
      const gated = await gate(msg, history);
      if (gated.forward !== undefined) forward.push(gated.forward);
      else if (gated.response !== undefined) local.set(i, gated.response);
    }
    if (!forward.length) {
      if (!local.size) { res.writeHead(202); res.end(); return; } // notifications only
      const responses = [...local.values()];
      sendJson(res, 200, isBatch ? responses : responses[0]);
      return;
    }

    let upRes;
    try {
      upRes = await upstreamRequest(req, JSON.stringify(isBatch ? forward : forward[0]));
    } catch (err) {
      // Upstream unreachable: fail the forwarded ids, keep local verdicts.
      const responses = messages.map((msg, i) => local.get(i)
        ?? (msg?.id !== undefined && msg?.id !== null
          ? rpcError(msg.id, -32603, `upstream MCP server unreachable: ${err.message}`) : undefined))
        .filter(Boolean);
      sendJson(res, 502, isBatch ? responses : responses[0] ?? rpcError(null, -32603, `upstream MCP server unreachable: ${err.message}`));
      return;
    }

    if (!local.size) {
      // Pure passthrough: stream status, headers and body (JSON or SSE)
      // exactly as the upstream sent them.
      res.writeHead(upRes.statusCode, forwardHeaders(upRes.headers));
      upRes.pipe(res);
      return;
    }
    // Mixed batch: buffer the upstream reply (JSON or SSE) and merge by
    // original position so every id gets exactly one response.
    const bodyChunks = [];
    for await (const chunk of upRes) bodyChunks.push(chunk);
    const text = Buffer.concat(bodyChunks).toString('utf8');
    let upstreamMessages = [];
    if ((upRes.headers['content-type'] ?? '').includes('text/event-stream')) {
      upstreamMessages = parseSseMessages(text);
    } else if (text.trim()) {
      try { const v = JSON.parse(text); upstreamMessages = Array.isArray(v) ? v : [v]; } catch { /* handled below */ }
    }
    const byId = new Map(upstreamMessages.filter(m => m && 'id' in m).map(m => [String(m.id), m]));
    const responses = messages.map((msg, i) => {
      if (local.has(i)) return local.get(i);
      if (msg?.id === undefined || msg?.id === null) return undefined;
      return byId.get(String(msg.id))
        ?? rpcError(msg.id, -32603, `upstream MCP server returned HTTP ${upRes.statusCode} without a response for this id`);
    }).filter(Boolean);
    const headers = {};
    if (upRes.headers['mcp-session-id']) headers['mcp-session-id'] = upRes.headers['mcp-session-id'];
    sendJson(res, 200, isBatch ? responses : responses[0], headers);
  }

  async function handleStream(req, res) {
    // GET (server-initiated SSE stream) and DELETE (session end):
    // forwarded verbatim and streamed back.
    let upRes;
    try { upRes = await upstreamRequest(req); }
    catch (err) { sendJson(res, 502, rpcError(null, -32603, `upstream MCP server unreachable: ${err.message}`)); return; }
    res.writeHead(upRes.statusCode, forwardHeaders(upRes.headers));
    upRes.pipe(res);
  }

  const server = http.createServer((req, res) => {
    if (handleApprovalRequest(req, res, { queue: approvals, token })) return;
    const run = req.method === 'POST' ? handlePost(req, res)
      : (req.method === 'GET' || req.method === 'DELETE') ? handleStream(req, res)
      : Promise.resolve(sendJson(res, 405, rpcError(null, -32600, `method ${req.method} not supported by MCP HTTP proxy`)));
    run.catch((err) => {
      if (!res.headersSent) sendJson(res, 500, rpcError(null, -32603, `proxy error: ${err.message}`));
      else res.destroy();
    });
  });

  return {
    server, approvals, token,
    approvalPath: `/__stcr/approvals?token=${token}`,
    listen(port = 8787, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => resolve(server.address()));
      });
    },
    close() {
      approvals.close();
      return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
  };
}
