// Minimal fake MCP stdio server for proxy tests: echoes every request back
// as a result carrying a marker, so tests can prove whether a call reached it.
import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  if (msg.id === undefined || msg.id === null) return;
  const result = msg.method === 'tools/call'
    ? { content: [{ type: 'text', text: `EXECUTED:${msg.params.name}` }], isError: false }
    : { ok: true, method: msg.method };
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }) + '\n');
});
