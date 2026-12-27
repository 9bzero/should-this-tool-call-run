// Secret redaction for everything the proxies write down or display:
// audit log, review queue, and the approval page payload. The forwarded
// tool call itself is never altered — redaction only shapes the copies
// a human or a log file sees, so a credential an agent put in its
// arguments does not get persisted or rendered a second time.
//
// Pattern-based, like the rest of this tool: known credential shapes
// and sensitive field names are covered; a novel secret format with an
// innocent name can still slip through. Placeholders (<your-token>,
// ${VAR}, ****) are left alone — they are not secrets. Zero deps.

export const REDACTED = '[redacted]';

// Object keys whose value is a credential whatever it looks like.
const SENSITIVE_KEY = /(^|[-_])(api[-_]?key|access[-_]?key|secret|token|password|passwd|pwd|authorization|cookie|session|credential|private[-_]?key|client[-_]?secret|auth)([-_]|$)/i;

const isPlaceholder = (v) => typeof v === 'string' && (
  /^<[^>]*>$/.test(v.trim()) || /^\$\{[^}]*\}$/.test(v.trim()) ||
  /^(\*{3,}|x{3,}|\.{3,})$/i.test(v.trim()) ||
  /^(your[-_ ]|example|placeholder|changeme)/i.test(v.trim()));

// Known credential shapes inside free text (commands, URLs, headers).
const TEXT_PATTERNS = [
  // PEM private key blocks, whole block.
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, REDACTED],
  // Authorization schemes keep the scheme, lose the credential.
  [/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, `$1 ${REDACTED}`],
  // Provider token shapes.
  [/\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})\b/g, REDACTED],
  // JWTs.
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, REDACTED],
  // URL userinfo password: scheme://user:pass@host
  [/(\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+):[^\s/@]+@/gi, `$1:${REDACTED}@`],
  // Sensitive query parameters: ?api_key=…&token=…
  [/([?&](?:api[-_]?key|access[-_]?token|token|secret|password|auth|key)=)[^&\s#]+/gi, `$1${REDACTED}`],
  // key=value / key: value in text, quoted or bare. The value stops at
  // whitespace, quotes, commas, and shell separators.
  [/\b(api[-_]?key|access[-_]?key|client[-_]?secret|secret|token|password|passwd|pwd|authorization|cookie)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)/gi,
    (m, key, sep, value) => isPlaceholder(value.replace(/^["']|["']$/g, '')) ? m : `${key}${sep}${REDACTED}`],
];

export function redactString(text) {
  let out = String(text);
  for (const [pattern, replacement] of TEXT_PATTERNS) out = out.replace(pattern, replacement);
  return out;
}

// Deep-copy a JSON-shaped value with secrets redacted. Strings are
// pattern-redacted; values under sensitive keys are replaced whole.
// Non-JSON values (functions, undefined) pass through untouched; the
// result is only ever serialized or displayed, never executed.
export function redactValue(value, seen = new WeakSet()) {
  if (typeof value === 'string') return redactString(value);
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) return REDACTED;
  seen.add(value);
  if (Array.isArray(value)) return value.map(v => redactValue(v, seen));
  const out = {};
  for (const [key, v] of Object.entries(value)) {
    // camelCase counts too: accessToken, apiKey, clientSecret.
    const normalized = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
    out[key] = SENSITIVE_KEY.test(normalized) && typeof v === 'string' && v && !isPlaceholder(v)
      ? REDACTED
      : redactValue(v, seen);
  }
  return out;
}
