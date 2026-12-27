// Minimal fake streamable-HTTP MCP server for http-proxy tests: echoes
// requests back with an EXECUTED marker so tests can prove whether a
// call reached it, speaks SSE when the client accepts it, and exposes
// counters. Special methods: test/server-error (HTTP 500), GET returns
// one server-initiated SSE event.
import http from 'node:http';

export function createFakeHttpMcpServer() {
  const state = { executed: [], calls: [], posts: 0, gets: 0, deletes: 0 };
  const handle = (msg) => {
    if (!msg || typeof msg !== 'object' || msg.id === undefined || msg.id === null) return null;
    if (msg.method === 'tools/call') {
      state.executed.push(msg.params.name);
      state.calls.push({ name: msg.params.name, arguments: msg.params.arguments });
      return { jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: `EXECUTED:${msg.params.name}` }], isError: false } };
    }
    if (msg.method === 'tools/list') {
      return { jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'read_file', inputSchema: { type: 'object' } }] } };
    }
    return { jsonrpc: '2.0', id: msg.id, result: { ok: true, method: msg.method } };
  };
  const server = http.createServer(async (req, res) => {
    if (req.method === 'GET') {
      state.gets++;
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      res.write('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"hello from server"}}\n\n');
      res.end();
      return;
    }
    if (req.method === 'DELETE') { state.deletes++; res.writeHead(204); res.end(); return; }
    if (req.method !== 'POST') { res.writeHead(405); res.end(); return; }
    state.posts++;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    let msg;
    try { msg = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { res.writeHead(400, { 'content-type': 'application/json' }); res.end('{"error":"bad json"}'); return; }
    const messages = Array.isArray(msg) ? msg : [msg];
    if (messages.some(m => m?.method === 'test/server-error')) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'fake upstream failure' }));
      return;
    }
    const responses = messages.map(handle).filter(Boolean);
    if (!responses.length) { res.writeHead(202); res.end(); return; }
    const headers = {};
    if (messages.some(m => m?.method === 'initialize')) headers['mcp-session-id'] = 'fake-session-1';
    if ((req.headers.accept ?? '').includes('text/event-stream')) {
      res.writeHead(200, { 'content-type': 'text/event-stream', ...headers });
      res.write('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n\n');
      for (const r of responses) res.write(`event: message\ndata: ${JSON.stringify(r)}\n\n`);
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify(Array.isArray(msg) ? responses : responses[0]));
  });
  return {
    server, state,
    listen: () => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}/mcp`))),
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(() => resolve()); }),
  };
}
