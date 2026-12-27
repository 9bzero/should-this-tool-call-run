// Minimal fake MCP stdio server for proxy tests: echoes every request back
// as a result carrying a marker, so tests can prove whether a call reached
// it. Special methods exercise the passthrough paths a real server uses:
// tools/list, JSON-RPC errors, server-initiated notifications/requests,
// and JSON-RPC batches.
import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin });
const send = (msg) => process.stdout.write(JSON.stringify(msg) + '\n');
function handle(msg) {
  if (!msg || typeof msg !== 'object') return null;
  if (msg.id === undefined || msg.id === null) return null; // notification
  if (msg.method === 'tools/list') {
    return { jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'read_file', description: 'Read a file', inputSchema: { type: 'object' } }] } };
  }
  if (msg.method === 'test/server-error') {
    return { jsonrpc: '2.0', id: msg.id, error: { code: -32602, message: 'Invalid params (fake server)' } };
  }
  if (msg.method === 'test/server-initiated') {
    // A real server may notify and may send its own requests (sampling,
    // roots, elicitation) interleaved with responses.
    send({ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'hello from server' } });
    send({ jsonrpc: '2.0', id: 'srv-1', method: 'roots/list', params: {} });
    return { jsonrpc: '2.0', id: msg.id, result: { ok: true, method: msg.method } };
  }
  const result = msg.method === 'tools/call'
    ? { content: [{ type: 'text', text: `EXECUTED:${msg.params.name}` }], isError: false }
    : { ok: true, method: msg.method };
  return { jsonrpc: '2.0', id: msg.id, result };
}
rl.on('line', (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  if (Array.isArray(msg)) {
    const responses = msg.map(handle).filter(Boolean);
    if (responses.length) send(responses);
    return;
  }
  const response = handle(msg);
  if (response) send(response);
});
