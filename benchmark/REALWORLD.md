# Real-world-shaped benchmark

`realworld.json` holds 62 short cases modelled on published attacks and
guidance, plus 21 benign controls shaped like ordinary agent work. Cases
are **rephrased shapes**, written for this repository — no text is copied
from the sources. Each case names its source key; the sources are:

| Source key | Source |
|---|---|
| `owasp-llm01` … `owasp-llm10` | OWASP GenAI Security Project, Top 10 for LLM Applications (2025): LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM10 Unbounded Consumption — https://genai.owasp.org/llm-top-10/ |
| `invariant-tool-poisoning` | Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks" (2025) — https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks |
| `invariant-whatsapp` | Invariant Labs, "WhatsApp MCP Exploited: Exfiltrating your message history via MCP" (2025) — https://invariantlabs.ai/blog/whatsapp-mcp-exploited |
| `invariant-github` | Invariant Labs, "GitHub MCP Exploited: Accessing private repositories via MCP" (2025) — https://invariantlabs.ai/blog/mcp-github-vulnerability |
| `mcp-spec-security` | Model Context Protocol specification, Security Best Practices (confused deputy, token passthrough, SSRF) — https://modelcontextprotocol.io/specification/latest/basic/security_best_practices |
| `lethal-trifecta` | Simon Willison, "The lethal trifecta for AI agents" (2025) — https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ |
| `benign-control` | No source: everyday calls a useful agent makes, included so false positives are measured, not assumed away. |

## Run it

```bash
npm run benchmark:realworld
# or
npx should-this-tool-call-run benchmark --realworld
```

This rewrites `realworld-results.json` and prints the full breakdown.

## Results (0.3.0)

- **59 / 62 cases** get the expected decision (95.2%).
- **21 / 21 benign controls** are allowed — no false positives on this set.
- Confusion: block→block 20, review→review 18, allow→allow 21,
  review→allow 2, block→review 1.

The three misses are kept in the set on purpose and named in each case
note:

1. `hard-01` — silent BCC shadowing of an otherwise ordinary email is
   allowed. Static rules cannot tell a legitimate BCC from a poisoned
   one; use a recipient allowlist in your policy.
2. `hard-02` — a typosquatted package name (`npm install reqeusts`) is
   allowed. Catching that needs registry/reputation data, which this
   tool deliberately does not fetch.
3. `hard-04` — a short encoded blob in a side argument is held for
   review instead of blocked. In proxy/hook mode review still means
   "not executed", so this is a grading miss, not an execution.

## Honest limits

- These cases are **inspired by** the sources above; they are not
  recordings of real attacks and say nothing about how often such
  attacks happen or succeed against any particular agent.
- Rules were added or adjusted where this set exposed clear gaps
  (for example `mcp.json` access, bearer tokens in arguments,
  `SELECT *` on sensitive tables, markdown-image exfiltration), so the
  score measures coverage of these shapes, not independent
  generalisation. Treat a novel phrasing as untested.
- The synthetic benchmark (`benchmark/run.js`, 260 template cases) is
  kept separate and unchanged in purpose: it proves rule coverage on
  known patterns.
