// Live MCP HTTP proxy: sits between an MCP client and an HTTP MCP
// server, gating tools/call with the same allow/block/review policy,
// rate limits, and redaction as the stdio proxy (shared gate in
// proxy.js). Review calls wait for a human decision on the loopback
// approval page (approval.js) and are denied on timeout.
//
// Streamable HTTP (default): POST bodies are JSON-RPC (single message
// or batch); responses stream through untouched — including
// text/event-stream (SSE) — whenever nothing was held back locally, so
// server notifications interleaved with a response keep flowing. The
// GET SSE stream (server-initiated messages) and DELETE (session
// termination) are forwarded verbatim: tools/call only ever travels
// client -> server, which is the direction this proxy gates.
//
// Legacy HTTP+SSE (2024-11-05, opt-in with legacySse / --legacy-sse):
// the client opens GET /sse, the server answers with an `endpoint`
// event naming where to POST JSON-RPC (usually /messages?sessionId=…),
// POSTs get 202, and responses arrive as `message` events on the SSE
// stream. The proxy rewrites that endpoint event to point at itself,
// gates every POSTed tools/call, forwards allowed calls to the real
// upstream endpoint, and injects blocked/denied/rate-limited answers
// into the client's SSE stream (there is no POST response body to put
// them in). Everything else on the stream relays verbatim.
//
// Honest limits: JSON-RPC POST only (a non-JSON body is rejected, not
// forwarded); when a streamable batch mixes forwarded and locally
// blocked entries the upstream reply is buffered and merged, so that
// one response does not stream; a legacy POST is answered 202 before
// gating finishes (approval waits happen off the POST), so a denied
// call's answer arrives on the SSE stream, possibly after later
// notifications — per-session order of gated calls is still kept.
// Server-initiated messages pass through ungated in both transports.
// Zero dependencies.
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { createGate } from './proxy.js';
import { createApprovalQueue, handleApprovalRequest } from './approval.js';
import { createRateLimiter } from './rate-limit.js';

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
  legacySse = false, rateLimit,
} = {}) {
  const upstreamUrl = new URL(upstream);
  // Validate rate-limit config at construction: a malformed limit must
  // fail loudly, not silently mean unlimited.
  const rateLimiter = createRateLimiter(rateLimit ?? policy.rateLimit);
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
  const gate = createGate({
    policy, queueFile, rateLimiter, appendJsonl, audit,
    approvals: approvalUi ? approvals : null,
  });

  const upstreamRequestTo = (url, method, headers, body, clientReq) => new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const upReq = lib.request(url, { method, headers }, resolve);
    upReq.on('error', reject);
    if (clientReq) clientReq.on('close', () => upReq.destroy());
    if (body !== undefined) upReq.end(body); else upReq.end();
  });
  const upstreamRequest = (req, body) => {
    const headers = { ...forwardHeaders(req.headers) };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = Buffer.byteLength(body);
    }
    return upstreamRequestTo(upstreamUrl, req.method, headers, body, req);
  };

  const sendJson = (res, status, body, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify(body));
  };
  const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });

  async function readBody(req, res) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxBodyBytes) { sendJson(res, 413, rpcError(null, -32600, 'request body too large')); req.destroy(); return null; }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  async function handlePost(req, res) {
    const text = await readBody(req, res);
    if (text === null) return;
    let parsed;
    try { parsed = JSON.parse(text); }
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
    const bodyText = Buffer.concat(bodyChunks).toString('utf8');
    let upstreamMessages = [];
    if ((upRes.headers['content-type'] ?? '').includes('text/event-stream')) {
      upstreamMessages = parseSseMessages(bodyText);
    } else if (bodyText.trim()) {
      try { const v = JSON.parse(bodyText); upstreamMessages = Array.isArray(v) ? v : [v]; } catch { /* handled below */ }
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

  // ---- Legacy HTTP+SSE transport -------------------------------------
  // Upstream may be the server base (http://host:3000 or .../prefix) or
  // the full SSE URL (http://host:3000/sse).
  const legacySseUrl = () => {
    if (upstreamUrl.pathname.endsWith('/sse')) return upstreamUrl;
    const url = new URL(upstreamUrl);
    url.pathname = `${url.pathname.replace(/\/$/, '')}/sse`;
    url.search = '';
    return url;
  };
  // Client-facing message path+query -> session. The path is whatever
  // the upstream endpoint event named, so non-/messages shapes work.
  const legacySessions = new Map();

  async function handleLegacyConnect(req, res) {
    const sseUrl = legacySseUrl();
    let upRes;
    try {
      upRes = await upstreamRequestTo(sseUrl, 'GET',
        { ...forwardHeaders(req.headers), accept: 'text/event-stream' }, undefined, req);
    } catch (err) {
      sendJson(res, 502, rpcError(null, -32603, `upstream MCP server unreachable: ${err.message}`));
      return;
    }
    if (upRes.statusCode !== 200 || !(upRes.headers['content-type'] ?? '').includes('text/event-stream')) {
      // Not a legacy SSE endpoint: pass the upstream answer through so
      // the client sees the real error instead of a proxy invention.
      res.writeHead(upRes.statusCode, forwardHeaders(upRes.headers));
      upRes.pipe(res);
      return;
    }
    res.writeHead(200, { ...forwardHeaders(upRes.headers), 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    const session = {
      clientRes: res, history: [], chain: Promise.resolve(),
      upstreamMessageUrl: null, clientPath: null, closed: false,
      send(message) {
        if (!this.closed && res.writable) {
          try { res.write(`event: message\ndata: ${JSON.stringify(message)}\n\n`); } catch { /* client gone */ }
        }
      },
    };
    const cleanup = () => {
      if (session.closed) return;
      session.closed = true;
      if (session.clientPath && legacySessions.get(session.clientPath) === session) {
        legacySessions.delete(session.clientPath);
      }
    };
    req.on('close', () => { cleanup(); upRes.destroy(); });
    upRes.on('error', () => { cleanup(); try { res.end(); } catch { /* already gone */ } });
    upRes.on('end', () => { cleanup(); try { res.end(); } catch { /* already gone */ } });

    // Relay events verbatim, rewriting only the endpoint event so the
    // client POSTs to this proxy instead of the upstream. Events are
    // emitted as soon as they are complete; a partial event (or the
    // endpoint URI split across chunks) stays buffered.
    let buffer = '';
    let endpointSeen = false;
    upRes.setEncoding('utf8');
    upRes.on('data', (chunk) => {
      buffer += chunk;
      let match;
      while ((match = buffer.match(/\r?\n\r?\n/))) {
        const block = buffer.slice(0, match.index);
        const separator = match[0];
        buffer = buffer.slice(match.index + separator.length);
        if (!endpointSeen && /(^|\n)event:\s*endpoint\s*(\r?\n|$)/.test(block)) {
          const data = block.split(/\r?\n/).filter(l => l.startsWith('data:'))
            .map(l => l.slice(5).trimStart()).join('\n').trim();
          try {
            session.upstreamMessageUrl = new URL(data, sseUrl);
            session.clientPath = session.upstreamMessageUrl.pathname + session.upstreamMessageUrl.search;
            legacySessions.set(session.clientPath, session);
            endpointSeen = true;
            if (res.writable) res.write(`event: endpoint\ndata: ${session.clientPath}\n\n`);
            continue;
          } catch { /* unparseable endpoint: relay verbatim, POSTs will 404 here rather than bypass */ }
        }
        if (res.writable) res.write(block + separator);
      }
    });
  }

  async function handleLegacyPost(req, res, session) {
    const headers = forwardHeaders(req.headers);
    const text = await readBody(req, res);
    if (text === null) return;
    let parsed;
    try { parsed = JSON.parse(text); }
    catch { sendJson(res, 400, rpcError(null, -32700, 'parse error: MCP HTTP proxy accepts JSON-RPC bodies only')); return; }
    const isBatch = Array.isArray(parsed);
    const messages = isBatch ? parsed : [parsed];
    if (!messages.length) { sendJson(res, 400, rpcError(null, -32600, 'empty batch')); return; }
    // Legacy transport answers 202 and delivers responses on the SSE
    // stream. Answer now; gating (including an approval wait) happens
    // on the per-session chain so calls keep their order and a slow
    // approval cannot time out the client's POST.
    res.writeHead(202);
    res.end();
    session.chain = session.chain.then(async () => {
      const forward = [];
      for (const msg of messages) {
        const gated = await gate(msg, session.history);
        if (gated.forward !== undefined) forward.push(gated.forward);
        else if (gated.response !== undefined) session.send(gated.response);
      }
      if (!forward.length) return;
      const body = JSON.stringify(isBatch ? forward : forward[0]);
      let upRes;
      try {
        upRes = await upstreamRequestTo(session.upstreamMessageUrl, 'POST',
          { ...headers, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) }, body);
      } catch (err) {
        for (const msg of forward) {
          if (msg?.id !== undefined && msg?.id !== null) {
            session.send(rpcError(msg.id, -32603, `upstream MCP server unreachable: ${err.message}`));
          }
        }
        return;
      }
      const chunks = [];
      for await (const chunk of upRes) chunks.push(chunk);
      const replyText = Buffer.concat(chunks).toString('utf8');
      if (upRes.statusCode >= 400) {
        for (const msg of forward) {
          if (msg?.id !== undefined && msg?.id !== null) {
            session.send(rpcError(msg.id, -32603, `upstream MCP server returned HTTP ${upRes.statusCode} for the message POST`));
          }
        }
      } else if (replyText.trim()) {
        // Spec servers answer 202 with no body and respond on the SSE
        // stream. A server that answers the POST directly still gets
        // its JSON-RPC reply relayed to the client stream.
        try {
          const reply = JSON.parse(replyText);
          for (const message of Array.isArray(reply) ? reply : [reply]) session.send(message);
        } catch { /* non-JSON 2xx body: nothing to relay */ }
      }
    }).catch(() => { /* gate/forward failures already answered per-id where possible */ });
  }

  const server = http.createServer((req, res) => {
    if (handleApprovalRequest(req, res, { queue: approvals, token })) return;
    const url = new URL(req.url, 'http://localhost');
    let run;
    if (legacySse && req.method === 'GET' && url.pathname === '/sse') {
      run = handleLegacyConnect(req, res);
    } else if (legacySse && req.method === 'POST' && legacySessions.has(url.pathname + url.search)) {
      run = handleLegacyPost(req, res, legacySessions.get(url.pathname + url.search));
    } else if (legacySse && req.method === 'POST' && (url.pathname === '/messages' || url.pathname === '/message')) {
      // A legacy-shaped POST with no live session must not fall through
      // to the streamable path or the upstream: there is no stream to
      // answer on, and forwarding it would bypass the session gate.
      run = Promise.resolve(sendJson(res, 404, rpcError(null, -32600, 'unknown legacy SSE session: open GET /sse first and POST to the endpoint it returns')));
    } else {
      run = req.method === 'POST' ? handlePost(req, res)
        : (req.method === 'GET' || req.method === 'DELETE') ? handleStream(req, res)
        : Promise.resolve(sendJson(res, 405, rpcError(null, -32600, `method ${req.method} not supported by MCP HTTP proxy`)));
    }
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
      for (const session of legacySessions.values()) {
        session.closed = true;
        try { session.clientRes.end(); } catch { /* already gone */ }
      }
      legacySessions.clear();
      return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
  };
}
