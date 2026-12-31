// Standalone MCP server mode: the checker itself as three read-only
// tools, so a client (or a directory probing the package) can see what
// is on offer via tools/list instead of only meeting the proxy, which
// forwards another server's tools and lists none of its own.
//
// Transport is stdio, newline-delimited JSON-RPC, and there is no auth
// on purpose: the process only exists because the local client spawned
// it, it opens no port, and every tool is a pure check over the input
// it is handed — nothing is executed, fetched, or written. That is a
// deliberate local-only shape, not a security guarantee by itself: do
// not wrap this in a network transport without adding your own auth.
import readline from 'node:readline';
import { evaluate, RULES } from './core.js';
import { evaluateMcpConfig, MCP_CONFIG_RULES } from './mcp-config.js';
import { VERSION } from './version.js';

export const SERVER_TOOLS = [
  {
    name: 'check_tool_call',
    title: 'Check a tool call',
    description:
      'Use before executing a tool call you are not sure about: shell commands, file writes, network requests, payments. Evaluates one call or a sequence and returns allow, review, or block, the findings behind the verdict with severities, and a safer rewrite where one exists. Catches destructive commands, secret exfiltration, prompt-injection text and Arabic/BiDi tricks in arguments. Read-only: nothing is executed, fetched, or written. Not a sandbox and not proof a call is safe; a clean verdict means no known bad pattern matched.',
    inputSchema: {
      type: 'object',
      properties: {
        call: {
          description:
            'The tool call to check: { name, arguments }, an MCP tools/call params object, an OpenAI/Anthropic tool-call shape, or an array of those for sequence checks.',
        },
        policy: {
          type: 'object',
          description: 'Optional policy overrides (blockedHosts, allowedHosts, maxAmount, disabledRules, …), same shape as the CLI policy file.',
        },
      },
      required: ['call'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'check_mcp_config',
    title: 'Check an MCP config',
    description:
      'Use when adding a new MCP server or reviewing an existing mcpServers config before trusting it. Statically audits each declared server: the command it would run, capability scope, embedded credentials, and network reach, with per-server findings and severities. Read-only: no server is started and nothing is executed. It reads the config you pass in; it does not fetch or inspect the servers themselves.',
    inputSchema: {
      type: 'object',
      properties: {
        config: {
          type: 'object',
          description: 'The parsed config object, { mcpServers: { … } } or { servers: { … } }.',
        },
        policy: { type: 'object', description: 'Optional policy overrides, same shape as the CLI policy file.' },
      },
      required: ['config'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'list_rules',
    title: 'List the rules',
    description:
      'Use to see exactly what the checker can and cannot catch before relying on it. Returns every tool-call and MCP-config rule with its id, severity, and what it matches, so a verdict from check_tool_call or check_mcp_config can be traced back to a named rule. Read-only and side-effect free.',
    inputSchema: {
      type: 'object',
      properties: {
        kind: {
          type: 'string',
          enum: ['tool-call', 'mcp-config', 'all'],
          description: 'Which rule set to return. Defaults to all.',
        },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

function callTool(name, args = {}) {
  if (name === 'check_tool_call') {
    if (args.call === undefined) throw new Error('check_tool_call needs a "call" argument');
    return evaluate(args.call, args.policy ?? {});
  }
  if (name === 'check_mcp_config') {
    if (args.config === undefined) throw new Error('check_mcp_config needs a "config" argument');
    return evaluateMcpConfig(args.config, args.policy ?? {});
  }
  if (name === 'list_rules') {
    const kind = args.kind ?? 'all';
    const pick = (rules) => rules.map((r) => ({ id: r.id, severity: r.sev, title: r.title }));
    return {
      ...(kind !== 'mcp-config' ? { toolCallRules: pick(RULES) } : {}),
      ...(kind !== 'tool-call' ? { mcpConfigRules: pick(MCP_CONFIG_RULES) } : {}),
    };
  }
  throw new Error(`unknown tool: ${name}`);
}

// One JSON-RPC message in, one response object (or null for
// notifications) out. Exported so tests can drive it without a process.
export function handleMessage(msg, { version = VERSION } = {}) {
  const reply = (result) => ({ jsonrpc: '2.0', id: msg.id, result });
  const fail = (code, message) => ({ jsonrpc: '2.0', id: msg.id ?? null, error: { code, message } });
  if (!msg || typeof msg !== 'object' || typeof msg.method !== 'string') {
    return fail(-32600, 'invalid request');
  }
  if (msg.id === undefined) return null; // notification, e.g. notifications/initialized
  switch (msg.method) {
    case 'initialize': {
      const asked = msg.params?.protocolVersion;
      return reply({
        protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
        capabilities: { tools: {} },
        serverInfo: { name: 'should-this-tool-call-run', title: 'Should this tool call run?', version },
        instructions:
          'Read-only policy checks for AI tool calls and MCP configs. Local stdio only, no auth by design: this process exists because your client spawned it and it executes nothing.',
      });
    }
    case 'ping':
      return reply({});
    case 'tools/list':
      return reply({ tools: SERVER_TOOLS });
    case 'tools/call': {
      try {
        const result = callTool(msg.params?.name, msg.params?.arguments ?? {});
        return reply({
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
          isError: false,
        });
      } catch (err) {
        return reply({
          content: [{ type: 'text', text: String(err?.message ?? err) }],
          isError: true,
        });
      }
    }
    default:
      return fail(-32601, `method not found: ${msg.method}`);
  }
}

export function runMcpServer({ input = process.stdin, output = process.stdout, version } = {}) {
  // A client that goes away mid-answer is normal, not a crash.
  output.on?.('error', () => {});
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) + '\n');
      return;
    }
    const res = handleMessage(msg, { version });
    if (res) output.write(JSON.stringify(res) + '\n');
  });
  return rl;
}
