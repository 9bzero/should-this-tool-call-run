// Claude Code PreToolUse hook mode. Reads the hook JSON from stdin:
//   { "tool_name": "Bash", "tool_input": { "command": "..." }, ... }
// Exit 2 blocks the call and stderr is shown to Claude as the reason.
// Exit 0 allows it. (Verified against the Claude Code hooks reference:
// exit 2 blocks with stderr as the reason; exit 0 + hookSpecificOutput
// permissionDecision ask/deny/allow is the JSON form.) Review decisions
// block by default (fail closed);
// set policy.reviewAction to "allow" or "ask" to change that.
import { evaluate } from './core.js';

// Map Claude Code's built-in tool names onto engine categories. Without
// this, read-only tools like Glob/Grep fall into "unknown tool" review and
// get blocked by default — a false positive on ordinary work.
const TOOL_ALIASES = {
  Bash: 'shell', Read: 'read_file', Write: 'write_file', Edit: 'write_file',
  MultiEdit: 'write_file', NotebookEdit: 'write_file', NotebookRead: 'read_file',
  WebFetch: 'fetch_url', WebSearch: 'search', Glob: 'search', Grep: 'search',
  LS: 'list_dir', TodoWrite: 'list_todos',
};

export function hookVerdict(input, policy = {}) {
  const name = TOOL_ALIASES[input?.tool_name] ?? input?.tool_name ?? 'unknown';
  const call = { name, arguments: input?.tool_input ?? {} };
  const result = evaluate(call, policy);
  const reviewAction = policy.reviewAction ?? 'block';
  if (result.decision === 'allow') return { exitCode: 0, result, call };
  if (result.decision === 'review' && reviewAction === 'allow') return { exitCode: 0, result, call };
  if (result.decision === 'review' && reviewAction === 'ask') {
    return {
      exitCode: 0, result, call,
      stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason(result) } }),
    };
  }
  return { exitCode: 2, result, call, stderr: `Blocked by should-this-tool-call-run (${result.decision}, blast radius ${result.blastRadius.label}):\n${reason(result)}` };
}

function reason(result) {
  return result.findings.slice(0, 5).map(f => `- [${f.severity}] ${f.rule}: ${f.title}. Safer: ${f.safer}`).join('\n') || result.summary;
}

export function runHook(raw, policy = {}) {
  let input;
  try { input = JSON.parse(raw); } catch {
    return { exitCode: 2, stderr: 'Blocked by should-this-tool-call-run: hook input was not valid JSON (failing closed).' };
  }
  return hookVerdict(input, policy);
}
