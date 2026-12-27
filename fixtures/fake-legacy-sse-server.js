// Minimal fake legacy HTTP+SSE MCP server (2024-11-05 transport) for
// http-proxy tests: GET /sse opens the stream and sends an endpoint
// event naming /messages?sessionId=…, POSTs there get 202 and their
// JSON-RPC responses arrive as message events on the stream. Executed
// tools/call names and arguments are recorded so tests can prove what
// reached the server (and that forwarding was not altered).
import http from 'node:http';
import crypto from 'node:crypto';

export function createFakeLegacySseServer() {
  const state = { executed: [], calls: [], posts: 0, connects: 0 };
  const sessions = new Map(); // sessionId -> res
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && url.pathname === '/sse') {
      state.connects++;
      const sessionId = crypto.randomBytes(8).toString('hex');
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      sessions.set(sessionId, res);
      req.on('close', () => sessions.delete(sessionId));
      res.write(`event: endpoint\ndata: /messages?sessionId=${sessionId}\n\n`);
      res.write('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"hello from legacy server"}}\n\n');
      return;
    }
    if (req.method === 'POST' && url.pathname === '/messages') {
      state.posts++;
      const stream = sessions.get(url.searchParams.get('sessionId'));
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      if (!stream) { res.writeHead(404); res.end(); return; }
      let msg;
      try { msg = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch { res.writeHead(400); res.end(); return; }
      res.writeHead(202);
      res.end();
      for (const m of Array.isArray(msg) ? msg : [msg]) {
        if (!m || m.id === undefined || m.id === null) continue;
        let result;
        if (m.method === 'tools/call') {
          state.executed.push(m.params.name);
          state.calls.push({ name: m.params.name, arguments: m.params.arguments });
          result = { content: [{ type: 'text', text: `EXECUTED:${m.params.name}` }], isError: false };
        } else if (m.method === 'tools/list') {
          result = { tools: [{ name: 'read_file', inputSchema: { type: 'object' } }] };
        } else {
          result = { ok: true, method: m.method };
        }
        stream.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: m.id, result })}\n\n`);
      }
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return {
    server, state,
    listen: () => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`))),
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(() => resolve()); }),
  };
}
