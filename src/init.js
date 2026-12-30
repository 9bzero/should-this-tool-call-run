// `init` command: emit ready-to-use configuration for the three supported
// integrations, so setup is one command instead of copy-pasting from docs.
// Printing is the default; --write creates the conventional project file
// and refuses to overwrite an existing one unless --force is given.

import { VERSION } from './version.js';

const PIN = `should-this-tool-call-run@${VERSION}`;
const DEFAULT_SERVER = ['npx', '-y', '@modelcontextprotocol/server-filesystem', '.'];
export const INIT_TARGETS = ['claude-code', 'cursor', 'mcp', 'mcp-http'];

function proxyArgs({ policy, server }) {
  const args = ['-y', PIN, 'proxy'];
  if (policy) args.push('--policy', policy);
  args.push('--queue', 'should-this-tool-call-run.review.jsonl', '--log', 'should-this-tool-call-run.audit.jsonl');
  args.push('--', ...server);
  return args;
}

export function generateInit(target, { policy, server = DEFAULT_SERVER } = {}) {
  if (target === 'claude-code') {
    const command = `npx -y ${PIN} hook --review ask` + (policy ? ` --policy ${policy}` : '');
    return {
      path: '.claude/settings.json',
      config: {
        hooks: {
          PreToolUse: [
            {
              matcher: 'Bash|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch',
              hooks: [{ type: 'command', command }],
            },
          ],
        },
      },
      notes: [
        'Review-level calls will prompt you (permissionDecision "ask"); block-level calls are stopped with the reason shown to Claude.',
        'Merge the "hooks" block into your existing settings if the file already has other settings.',
      ],
    };
  }
  if (target === 'cursor' || target === 'mcp') {
    const name = target === 'cursor' ? 'filesystem-gated' : 'example-server-gated';
    return {
      path: target === 'cursor' ? '.cursor/mcp.json' : '.mcp.json',
      config: {
        mcpServers: {
          [name]: { command: 'npx', args: proxyArgs({ policy, server }) },
        },
      },
      notes: [
        `The wrapped server command is: ${server.join(' ')} — replace it with your real MCP server (or pass it after -- when running init), and pin its exact version/digest.`,
        'Audit any mcpServers config before first use: npx should-this-tool-call-run mcp-config .mcp.json (static; starts nothing).',
        'Blocked tools/call requests return an isError result with reasons; review-level calls are queued to should-this-tool-call-run.review.jsonl and not executed.',
        target === 'cursor'
          ? 'Restart Cursor (or toggle the server in Customize > MCPs) after writing the file.'
          : 'Point your MCP client at this file, or copy the mcpServers entry into its existing config.',
      ],
    };
  }
  if (target === 'mcp-http') {
    // The client talks to the local HTTP proxy; the proxy talks to the
    // real streamable-HTTP server and gates tools/call on the way.
    const upstream = server ? server.join(' ') : 'http://127.0.0.1:3000/mcp';
    return {
      path: '.mcp.json',
      config: {
        mcpServers: {
          'example-http-gated': { type: 'http', url: 'http://127.0.0.1:8787/mcp' },
        },
      },
      notes: [
        `Start the proxy first: npx -y ${PIN} http-proxy --upstream ${upstream}${policy ? ` --policy ${policy}` : ''}`,
        'Review-level calls wait on the loopback approval page the proxy prints at startup (denied on timeout); blocked calls never reach the server.',
        'Replace the upstream URL with your real MCP server; keep the client pointed at 127.0.0.1:8787 so every call passes the gate.',
      ],
    };
  }
  throw new Error(`unknown init target "${target}" (expected ${INIT_TARGETS.join('|')})`);
}
