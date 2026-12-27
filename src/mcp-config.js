// Static MCP configuration check: reads an `mcpServers` config object and
// evaluates every declared server WITHOUT starting anything. This is a
// different question from a tool call: a config declares code that will run
// as the user, credentials it will hold, and endpoints it will talk to, so
// the rules below are config-shaped — fetch-and-run runners, unpinned
// packages/images, credential names in env (disclosed, not condemned),
// keys inside URLs, broad read/write flags, and local endpoints treated as
// the intended local-server design rather than SSRF. Placeholder values
// (<your-token>, ${VAR}, ****) are recognized and never treated as live
// secrets. Findings never echo credential values: names, flags, package
// specs, and hosts only.

const SEV = { info: 0, low: 5, medium: 15, high: 35, critical: 60 };

export const MCP_CONFIG_RULES = [
  ['mcp-unsupported-shape', 'medium', 'Unsupported config shape'],
  ['mcp-fetch-and-run', 'medium', 'Fetch-and-run runner'],
  ['mcp-unpinned-package', 'medium', 'Unpinned package or image'],
  ['mcp-mutable-image-tag', 'info', 'Image tag without digest'],
  ['mcp-env-credential', 'info', 'Credential names declared in env'],
  ['mcp-plaintext-credential', 'high', 'Literal credential stored in config'],
  ['mcp-secret-in-args', 'critical', 'Credential value in command arguments'],
  ['mcp-placeholder-credential', 'info', 'Placeholder credential value'],
  ['mcp-url-credential', 'high', 'Credential embedded in URL'],
  ['mcp-plain-http-remote', 'medium', 'Remote server over plain HTTP'],
  ['mcp-local-endpoint', 'info', 'Local endpoint (intended local server)'],
  ['mcp-private-network-endpoint', 'medium', 'Private-network endpoint'],
  ['mcp-metadata-endpoint', 'critical', 'Cloud metadata endpoint'],
  ['mcp-broad-write-access', 'medium', 'Broad read/write or admin access flag'],
  ['mcp-privileged-container', 'critical', 'Privileged container / host mount'],
  ['mcp-shell-wrapped', 'medium', 'Server wrapped in a shell'],
  ['mcp-dangerous-command', 'critical', 'Dangerous command pattern in config'],
  ['mcp-sensitive-path', 'high', 'Sensitive path declared in config'],
  ['mcp-broad-filesystem-scope', 'medium', 'Filesystem scope is a root/home directory'],
  ['mcp-disabled-server', 'info', 'Server is disabled'],
].map(([id, sev, title]) => ({ id, sev, title }));

const SECRET_VAL = /(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|npm_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._~+/=-]{20,})/;
const CRED_NAME = /(token|secret|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|dsn|connection[_-]?string)/i;
const SENSITIVE_PATH = /(\.env\b(?!\.(example|sample|template|dist)\b)|\.ssh\/(?![\w.-]*\.pub\b)|id_rsa(?!\.pub\b)|id_ed25519(?!\.pub\b)|\.aws\/credentials|\.gnupg|credentials\.json|service-account)/i;

// A value that is documentation, not a credential: <your-token>, ${VAR},
// $VAR, %VAR%, YOUR_TOKEN, ****, changeme, a known prefix glued to "your-".
export function isPlaceholder(value) {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (!v) return true;
  if (/^<[^>]*>$/.test(v) || /<[^>]*(your|token|key|secret|password|placeholder|example)[^>]*>/i.test(v)) return true;
  if (/^\$\{[^}]+\}$/.test(v) || /^\$[A-Z_][A-Z0-9_]*$/.test(v) || /^%[A-Z_][A-Z0-9_]*%$/.test(v)) return true;
  if (/your[-_ ]/i.test(v) || /[-_ ]your\b/i.test(v)) return true;
  if (/^(x{3,}|\*{3,}|\.{3,}|changeme|change[-_ ]me|replace[-_ ]?me|example|sample|placeholder|todo|redacted|none|null|insert[-_ ].*|enter[-_ ].*)$/i.test(v)) return true;
  return false;
}
const isEnvReference = (v) => typeof v === 'string' && (/^\$\{[^}]+\}$/.test(v.trim()) || /^\$[A-Z_][A-Z0-9_]*$/.test(v.trim()) || /^%[A-Z_][A-Z0-9_]*%$/.test(v.trim()));

// Remove placeholder spans before secret scanning so documentation examples
// cannot trip live-secret rules.
function stripPlaceholders(text) {
  return String(text)
    .replace(/<[^>]{1,120}>/g, ' placeholder ')
    .replace(/\$\{[^}]+\}/g, ' placeholder ')
    .replace(/\S*your[-_]\S*/gi, ' placeholder ')
    .replace(/\*{3,}/g, ' placeholder ');
}
const hasLiveSecret = (text) => SECRET_VAL.test(stripPlaceholders(text));

function finding(rule, why, safer, evidence) {
  const meta = MCP_CONFIG_RULES.find(r => r.id === rule);
  return { rule, severity: meta.sev, title: meta.title, why, safer, ...(evidence ? { evidence } : {}) };
}

// --- package spec pinning -------------------------------------------------
function npmPin(spec) {
  // name@1.2.3 / @scope/name@1.2.3 pinned; name, name@latest, name@^1 not.
  const m = spec.match(/^(@[^/]+\/[^@]+|[^@]+)(?:@(.+))?$/);
  if (!m) return { name: spec, pinned: false, version: null };
  const version = m[2] ?? null;
  return { name: m[1], version, pinned: !!version && /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(version) };
}
function pythonPin(spec) {
  const m = spec.match(/^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)(.*)$/);
  const rest = m?.[2] ?? '';
  return { name: m?.[1] ?? spec, version: rest || null, pinned: /^==[0-9][^,;]*$/.test(rest.trim()) };
}
function dockerPin(image) {
  if (/@sha256:[0-9a-f]{32,}/i.test(image)) return { name: image.split('@')[0], pinned: true, version: 'digest' };
  const last = image.split('/').pop();
  const tag = last.includes(':') ? last.split(':').pop() : null;
  if (tag && tag !== 'latest') return { name: image, pinned: false, version: tag, mutableTag: true };
  return { name: image, pinned: false, version: tag };
}

// Find fetch-and-run runners anywhere in the declared command line,
// including a wrapped inner command after `--` (proxy-style configs).
const RUNNERS = new Set(['npx', 'bunx', 'uvx', 'pipx']);
function runnerSegments(tokens) {
  const segments = [];
  for (let i = 0; i < tokens.length; i++) {
    const base = String(tokens[i]).split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|cmd|bat)$/, '');
    const rest = tokens.slice(i + 1);
    if (RUNNERS.has(base)) segments.push({ runner: base, rest });
    else if ((base === 'pnpm' || base === 'yarn') && rest[0] === 'dlx') segments.push({ runner: `${base} dlx`, rest: rest.slice(1) });
    else if (base === 'npm' && (rest[0] === 'exec' || rest[0] === 'x')) segments.push({ runner: 'npm exec', rest: rest.slice(1) });
    else if (base === 'uv' && rest[0] === 'tool' && rest[1] === 'run') segments.push({ runner: 'uv tool run', rest: rest.slice(2) });
    else if (base === 'docker' && (rest[0] === 'run' || rest[0] === 'create')) segments.push({ runner: 'docker', rest: rest.slice(1) });
    else if (base === 'deno' && rest[0] === 'run') segments.push({ runner: 'deno run', rest: rest.slice(1) });
    else if (base === 'go' && rest[0] === 'run') segments.push({ runner: 'go run', rest: rest.slice(1) });
  }
  return segments;
}
const FLAG_WITH_VALUE = new Set(['-p', '--package', '-e', '--env', '-v', '--volume', '--name', '--network', '--mount', '--cap-add', '-w', '--workdir', '--user', '-u', '--entrypoint', '--platform', '--pull', '--from', '--with', '--python', '--index-url', '--registry']);
function firstPackage(rest) {
  for (let i = 0; i < rest.length; i++) {
    const t = String(rest[i]);
    if (t === '--') continue;
    if (t.startsWith('-')) { if (FLAG_WITH_VALUE.has(t.split('=')[0]) && !t.includes('=')) i++; continue; }
    return t;
  }
  return null;
}

// --- capability scope -------------------------------------------------------
const CAPABILITIES = [
  [/filesystem|file[-_ ]?system|\bfs\b|read[-_ ]?file|directory/i, 'filesystem access'],
  [/postgres|mysql|sqlite|mongo|redis|clickhouse|duckdb|elasticsearch|pinecone|vector|database|\bsql\b|\bdb\b|supabase|neon|motherduck/i, 'database access'],
  [/browser|playwright|puppeteer|chrome|chromium/i, 'browser control'],
  [/kubernetes|\bk8s\b|cluster/i, 'cluster administration'],
  [/\baws\b|gcp|azure|cloud|grafana|sentry|observability/i, 'cloud / observability access'],
  [/github|gitlab|\bgit\b/i, 'code-hosting access'],
  [/slack|email|gmail|notion|figma|workspace|docs/i, 'workspace / messaging access'],
  [/stripe|payment|billing/i, 'payment access'],
  [/fetch|search|tavily|firecrawl|brave|web|crawl/i, 'web fetch / search'],
  [/shell|terminal|exec|command/i, 'shell command execution'],
  [/docker|container/i, 'container control'],
  [/memory|knowledge/i, 'stored-memory access'],
  [/\btime\b|weather|calculator/i, 'utility lookup'],
];
function capabilityScope(name, entry, tokens, url) {
  const haystack = [name, entry.command ?? '', ...tokens, url?.hostname ?? ''].join(' ');
  const scope = [];
  for (const [re, label] of CAPABILITIES) if (re.test(haystack) && !scope.includes(label)) scope.push(label);
  if (entry.command) scope.push('runs a local process as your user');
  if (url) scope.push(`sends tool arguments to ${url.hostname}`);
  const paths = tokens.filter(t => /^(\/|\.\/|\.\.\/|~\/|[A-Za-z]:\\)/.test(String(t)) && !String(t).includes('://'));
  if (paths.length) scope.push(`declared paths: ${paths.slice(0, 4).join(', ')}`);
  if (scope.length === (entry.command || url ? 1 : 0)) scope.unshift('declared capability not recognizable from config alone');
  return scope;
}

// --- per-server evaluation --------------------------------------------------
function evaluateServer(name, entry, policy) {
  const findings = [];
  const add = (rule, why, safer, evidence) => {
    if ((policy.disabledRules || []).includes(rule)) return;
    if (!findings.some(f => f.rule === rule && f.evidence === evidence)) findings.push({ ...finding(rule, why, safer, evidence), server: name });
  };

  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    add('mcp-unsupported-shape', 'This server entry is not an object, so nothing about it can be checked statically.', 'Use an object with "command"/"args" (stdio) or "url"/"headers" (remote).', typeof entry);
    return finish(name, entry, 'unknown', ['declared capability not recognizable from config alone'], findings);
  }

  const urlRaw = entry.url ?? entry.serverUrl ?? entry.httpUrl ?? entry.endpoint;
  const type = typeof entry.type === 'string' ? entry.type.toLowerCase() : null;
  const knownTypes = ['stdio', 'http', 'sse', 'streamable-http', 'streamable_http', 'websocket', 'ws'];
  if (type && !knownTypes.includes(type)) {
    add('mcp-unsupported-shape', `Transport type "${type}" is not a shape this checker understands; it was not silently treated as safe.`, 'Declare stdio (command/args) or a remote url with type http/sse.', type);
  }
  if (!entry.command && !urlRaw) {
    add('mcp-unsupported-shape', 'This server declares neither a command (stdio) nor a url (remote), so there is nothing checkable — and nothing that would run as declared.', 'Add "command"/"args" or "url", or remove the entry.', 'no command, no url');
  }
  if (entry.command && urlRaw) {
    add('mcp-unsupported-shape', 'This server declares both a command and a url; clients differ on which one wins, so both were checked.', 'Keep only the transport you actually use.', 'command + url');
  }

  let args = [];
  if (entry.args !== undefined) {
    if (Array.isArray(entry.args)) args = entry.args.map(String);
    else add('mcp-unsupported-shape', '"args" is not an array; it was read as a single string for checking, but most clients will reject or misread it.', 'Use an array of strings for args.', typeof entry.args);
    if (!Array.isArray(entry.args)) args = [String(entry.args)];
  }
  const env = entry.env && typeof entry.env === 'object' && !Array.isArray(entry.env) ? entry.env : {};
  if (entry.env !== undefined && env !== entry.env) add('mcp-unsupported-shape', '"env" is not an object of name/value pairs.', 'Use an object mapping variable names to values.', typeof entry.env);
  const headers = entry.headers && typeof entry.headers === 'object' && !Array.isArray(entry.headers) ? entry.headers : {};
  if (entry.headers !== undefined && headers !== entry.headers) add('mcp-unsupported-shape', '"headers" is not an object of name/value pairs.', 'Use an object mapping header names to values.', typeof entry.headers);

  const tokens = entry.command ? [String(entry.command), ...args] : args;
  const commandBase = entry.command ? String(entry.command).split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|cmd|bat)$/, '') : null;
  const argText = tokens.join(' ');
  const envEntries = Object.entries(env).map(([k, v]) => [k, String(v)]);
  const headerEntries = Object.entries(headers).map(([k, v]) => [k, String(v)]);

  // Fetch-and-run + pinning, including wrapped inner commands.
  const seenSpecs = new Set();
  for (const { runner, rest } of runnerSegments(tokens.flatMap(t => String(t).split(/\s+/)))) {
    const spec = firstPackage(rest);
    if (!spec || seenSpecs.has(`${runner}:${spec}`)) continue;
    seenSpecs.add(`${runner}:${spec}`);
    const isDocker = runner === 'docker';
    const isPython = runner === 'uvx' || runner === 'pipx' || runner === 'uv tool run';
    const pin = isDocker ? dockerPin(spec) : isPython ? pythonPin(spec)
      : runner === 'go run' ? { name: spec.split('@')[0], version: spec.split('@')[1] ?? null, pinned: /^v\d+\.\d+\.\d+/.test(spec.split('@')[1] ?? '') }
      : runner === 'deno run' ? { name: spec, version: null, pinned: /@\d+\.\d+\.\d+/.test(spec) }
      : npmPin(spec);
    add('mcp-fetch-and-run',
      `${runner} downloads ${pin.name} and runs it as your user the first time the client starts this server; the config alone does not say what that code does.`,
      'Install the server yourself after review, or pin an exact version/digest and wrap it with the proxy.',
      `${runner} ${spec}`);
    if (pin.mutableTag) {
      add('mcp-mutable-image-tag', `Image ${spec} is pinned to a tag but not a digest; the tag can be repointed to different code.`, 'Pin the image by @sha256: digest.', spec);
    } else if (!pin.pinned) {
      add('mcp-unpinned-package',
        pin.version === 'latest' || /@latest\b/.test(spec)
          ? `${spec} asks for "latest", so the code that runs tomorrow is not necessarily the code you reviewed today.`
          : `${spec} has no exact version pin, so a fresh install can silently bring different code than you reviewed.`,
        isDocker ? 'Pin the image by @sha256: digest.' : 'Pin an exact version (name@x.y.z / name==x.y.z).',
        spec);
    }
  }

  // Shell wrapping and dangerous command patterns.
  if (commandBase && ['node', 'python', 'python3', 'ruby', 'perl', 'php'].includes(commandBase) && args.some(a => a === '-e' || a === '-c')) {
    add('mcp-shell-wrapped', 'The server is inline code passed to an interpreter (-e/-c), so the real program is a string that is easy to alter and hard to audit.', 'Put the server in a reviewed file and invoke it by path.', `${commandBase} inline code`);
  }
  if (commandBase && ['sh', 'bash', 'zsh', 'fish', 'cmd', 'powershell', 'pwsh'].includes(commandBase)) {
    add('mcp-shell-wrapped', 'The server is launched through a shell, so the real program is a string that is easy to alter and hard to audit.', 'Invoke the server binary directly with an args array.', commandBase);
  }
  if (commandBase === 'sudo' || /\bsudo\b/.test(argText)) {
    add('mcp-dangerous-command', 'The declared command uses sudo; the server would run with elevated privileges.', 'Run the server as your normal user.', 'sudo');
  }
  if (/(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba)?sh\b/i.test(argText) || /\brm\s+-[a-z]*r[a-z]*f\b/i.test(argText) || /:\(\)\s*\{\s*:\|:&\s*\}\s*;/.test(argText)) {
    add('mcp-dangerous-command', 'The declared command contains a download-pipe-to-shell, recursive force delete, or fork-bomb pattern.', 'Remove it; install reviewed code by a pinned version instead.', 'dangerous pattern in command/args');
  }
  const flagSecret = argText.match(/--(api[-_]?key|token|password|secret|auth)[= ]([^\s]+)/i);
  if (hasLiveSecret(argText) || (flagSecret && !isPlaceholder(flagSecret[2]) && flagSecret[2].length >= 8)) {
    add('mcp-secret-in-args', 'A live-looking credential is in the command arguments, where it is visible in process listings and logs.', 'Move it to env or a secret-store reference; rotate it if it was shared.', 'credential pattern in args (value not shown)');
  }
  if (SENSITIVE_PATH.test(stripPlaceholders(argText))) {
    add('mcp-sensitive-path', 'The declared command/args point at a credential file or directory.', 'Scope the server to a project directory that holds no credentials.', 'sensitive path in args');
  }
  for (const t of args) {
    if (/^(\/|~|\$HOME|[A-Za-z]:\\)$/.test(t.trim())) {
      add('mcp-broad-filesystem-scope', `A declared path is "${t.trim()}", which hands the server your whole filesystem or home directory.`, 'Scope it to the one project directory the server needs.', t.trim());
    }
  }

  // Broad write / admin flags in args and env values.
  const flagText = `${argText} ${envEntries.map(([k, v]) => `${k}=${v}`).join(' ')}`;
  const broad = flagText.match(/(--allow-all\b|--dangerously[\w-]*|--no-sandbox\b|--allow-write\b|--enable-write\b|--write-access\b|--full-access\b|--allow-root\b|--allow-switch[\w-]*|--read-write\b|read[-_ ]write\b|--admin\b|--writable\b|read[_-]?only\s*[:=]\s*false|READ_ONLY\s*[:=]\s*false)/i);
  if (broad) {
    add('mcp-broad-write-access', `Flag "${broad[1]}" grants write or admin access beyond reading; a prompt-injected tool call can then change real data.`, 'Prefer a read-only mode; if writes are required, scope them and gate calls with the proxy/hook.', broad[1]);
  }
  if (/--privileged\b|--cap-add[= ](SYS_ADMIN|ALL)\b|--network[= ]host\b|docker\.sock|-v\s+\/:\/|--mount[^ ]*source=\/[, ]/i.test(argText)) {
    add('mcp-privileged-container', 'The container is privileged, shares the host network/root filesystem, or mounts the Docker socket — the container boundary is gone.', 'Run unprivileged with a scoped volume and no docker.sock mount.', 'privileged container flag');
  }

  // Credentials: disclosure by name, condemnation only for literal values.
  const credNames = [];
  for (const [k, v] of envEntries) {
    const urlWithCred = /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s:@]+@/i.test(v) && !isPlaceholder(v);
    if (CRED_NAME.test(k) || urlWithCred) credNames.push(k);
    if (isEnvReference(v) && CRED_NAME.test(k)) {
      add('mcp-placeholder-credential', `Env ${k} references a variable resolved at launch; no credential value is stored in this file.`, 'Keep it that way; scope the referenced credential narrowly.', k);
    } else if (isPlaceholder(v) && (CRED_NAME.test(k) || SECRET_VAL.test(v))) {
      add('mcp-placeholder-credential', `Env ${k} holds a placeholder, not a live credential; it was not treated as a secret. Replace it locally and keep the real value out of shared config.`, 'Fill it in only in your private config, or reference a secret store.', k);
    } else if (!isEnvReference(v) && (hasLiveSecret(v) || urlWithCred || (CRED_NAME.test(k) && v.length >= 12 && !/^(true|false|yes|no|on|off)$/i.test(v) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(v)))) {
      // A connection string / URL without userinfo is an endpoint, not a
      // stored credential; it is disclosed by name above, not condemned.
      add('mcp-plaintext-credential', `Env ${k} stores a literal credential in this config file; anyone who can read the file holds that access.`, 'Reference it from the environment or a secret store (${VAR}) and keep the file private.', k);
    }
  }
  if (credNames.length) {
    add('mcp-env-credential', `This server will hold credential(s) named ${credNames.join(', ')} — that is the access scope you are granting it. Names only; values were not inspected for disclosure.`, 'Grant the narrowest credential that works (read-only / single-project) and rotate it if the config was shared.', credNames.join(', '));
  }
  for (const [k, v] of headerEntries) {
    if (isEnvReference(v)) {
      add('mcp-placeholder-credential', `Header ${k} references a variable resolved at launch; no credential value is stored in this file.`, 'Keep it that way; scope the referenced credential narrowly.', k);
    } else if (isPlaceholder(v)) {
      add('mcp-placeholder-credential', `Header ${k} holds a placeholder, not a live credential; it was not treated as a secret.`, 'Fill it in only in your private config.', k);
    } else if (!isEnvReference(v) && (hasLiveSecret(v) || (CRED_NAME.test(k) || /authorization/i.test(k)) && v.length >= 12)) {
      add('mcp-plaintext-credential', `Header ${k} stores a literal credential in this config file.`, 'Reference it from the environment or a secret store (${VAR}).', k);
    }
  }

  // URL checks.
  let url = null;
  if (urlRaw) {
    try { url = new URL(String(urlRaw)); } catch {
      add('mcp-unsupported-shape', 'The declared url does not parse, so its host and scheme could not be checked.', 'Use a full https:// (or local http://) URL.', 'unparseable url');
    }
  }
  if (url) {
    const host = url.hostname.toLowerCase();
    if (url.username || url.password) {
      if (isPlaceholder(decodeURIComponent(url.password || url.username))) {
        add('mcp-placeholder-credential', 'The URL userinfo is a placeholder, not a live credential.', 'Keep real credentials in headers from a secret store.', host);
      } else {
        add('mcp-url-credential', 'Credentials are embedded in the URL userinfo, where they leak into logs and history.', 'Use an Authorization header resolved from a secret store.', host);
      }
    }
    for (const [k, v] of url.searchParams) {
      if (/^(api[_-]?key|key|token|access[_-]?token|secret|password|auth)$/i.test(k)) {
        if (isPlaceholder(v)) add('mcp-placeholder-credential', `Query parameter ${k} is a placeholder, not a live key.`, 'Keep the real key in a header from a secret store.', k);
        else add('mcp-url-credential', `Query parameter ${k} carries a credential in the URL, where it leaks into logs, history, and referrers.`, 'Move it to an Authorization header from a secret store.', k);
      }
    }
    if (url.protocol === 'http:' || url.protocol === 'ws:') {
      const local = isLoopback(host) || host === 'host.docker.internal' || host.endsWith('.local');
      if (!local && !/(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)/i.test(host)) add('mcp-plain-http-remote', `Remote server ${host} is contacted over plain ${url.protocol.replace(':', '')}; tool arguments and credentials cross the network unencrypted.`, 'Use https/wss for any non-local server.', host);
    }
  }

  // Endpoints mentioned anywhere (url, args, env values): in MCP config a
  // loopback endpoint is the intended local-server design, not SSRF.
  const endpointText = [urlRaw ?? '', argText, ...envEntries.map(([, v]) => v)].join(' ');
  if (/(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)/i.test(endpointText)) {
    add('mcp-metadata-endpoint', 'The config points at a cloud metadata endpoint, which can hand out cloud credentials; that is never a legitimate MCP server address.', 'Remove it and investigate where this config came from.', 'metadata endpoint');
  }
  for (const m of [argText, ...envEntries.map(([, v]) => v)].join(' ').matchAll(/https?:\/\/[^\s"']+[?&]([\w-]*?(?:api[_-]?key|access[_-]?token|token|secret|password|auth))=([^&\s"']+)/gi)) {
    if (isPlaceholder(decodeURIComponent(m[2]))) add('mcp-placeholder-credential', `Query parameter ${m[1]} in a declared URL is a placeholder, not a live key.`, 'Keep the real key in a header from a secret store.', m[1]);
    else add('mcp-url-credential', `Query parameter ${m[1]} carries a credential in a declared URL, where it leaks into logs and process listings.`, 'Move it to an Authorization header or env reference from a secret store.', m[1]);
  }
  const localHosts = [...new Set((endpointText.match(/\b(localhost|127\.\d+\.\d+\.\d+|::1|0\.0\.0\.0|host\.docker\.internal|[\w-]+\.local)\b/gi) ?? []).map(h => h.toLowerCase()))];
  if (localHosts.length) {
    add('mcp-local-endpoint', `Local endpoint(s) ${localHosts.join(', ')}: in MCP config this is the intended local-server design, disclosed here rather than treated as SSRF. Confirm the local service and port are the ones you mean to expose to the agent.`, 'Keep local servers bound to loopback and scope their credentials.', localHosts.join(', '));
  }
  const privateIps = [...new Set(endpointText.match(/\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b/g) ?? [])];
  if (privateIps.length) {
    add('mcp-private-network-endpoint', `Private-network endpoint(s) ${privateIps.join(', ')} reach inside your LAN from the agent's tool surface.`, 'Confirm that host is intended; prefer loopback or a named, authenticated remote.', privateIps.join(', '));
  }

  const transport = entry.command && url ? 'command+url' : entry.command ? 'stdio' : url ? (type === 'sse' ? 'sse' : 'remote') : 'unknown';
  const scope = capabilityScope(name, entry, tokens, url);
  if (entry.disabled === true) {
    add('mcp-disabled-server', 'This server is marked disabled, so the client will not start it; findings above apply if it is re-enabled.', 'Delete entries you no longer use instead of leaving them disabled with credentials.', name);
  }
  return finish(name, entry, transport, scope, findings, { envNames: envEntries.map(([k]) => k), host: url?.hostname ?? null });
}

const isLoopback = (host) => host === 'localhost' || /^127\./.test(host) || host === '::1' || host === '0.0.0.0';

function finish(name, entry, transport, capabilityScopeList, findings, extra = {}) {
  const disabled = entry && typeof entry === 'object' && entry.disabled === true;
  const score = Math.min(100, findings.reduce((a, f) => a + SEV[f.severity], 0));
  const decision = disabled ? 'allow'
    : findings.some(f => f.severity === 'critical') ? 'block'
    : findings.some(f => f.severity === 'high' || f.severity === 'medium') ? 'review'
    : 'allow';
  return {
    name, transport, decision, score, disabled: !!disabled,
    capabilityScope: capabilityScopeList,
    declared: {
      command: entry && typeof entry === 'object' && entry.command ? String(entry.command) : null,
      envNames: extra.envNames ?? [],
      host: extra.host ?? null,
    },
    findings,
  };
}

// Accepts { mcpServers: {...} } (Claude/Cursor style) or { servers: {...} }
// (VS Code style). Anything else is declared unsupported, explicitly.
export function evaluateMcpConfig(input, policy = {}) {
  let x = input;
  if (typeof x === 'string') { try { x = JSON.parse(x); } catch { x = null; } }
  const map = x && typeof x === 'object' && !Array.isArray(x)
    ? (x.mcpServers && typeof x.mcpServers === 'object' ? x.mcpServers
      : x.servers && typeof x.servers === 'object' ? x.servers : null)
    : null;
  if (!map) {
    const f = { ...finding('mcp-unsupported-shape',
      'This input is not an MCP config shape this checker understands (expected an object with "mcpServers" or "servers"). Nothing in it was checked, and it was not waved through as an unknown tool.',
      'Pass the client config file that contains mcpServers, or use `check` for a tool call.'), server: null };
    return {
      kind: 'mcp-config', unsupported: true, decision: 'review', score: SEV.medium,
      summary: 'Unsupported input shape: expected an MCP config with "mcpServers" (or "servers"). Nothing was checked.',
      servers: [], findings: [f],
    };
  }
  const servers = Object.entries(map).map(([name, entry]) => evaluateServer(name, entry, policy));
  const findings = servers.flatMap(s => s.findings);
  const decision = servers.some(s => s.decision === 'block') ? 'block'
    : servers.some(s => s.decision === 'review') ? 'review' : 'allow';
  const counts = { allow: 0, review: 0, block: 0 };
  for (const s of servers) counts[s.decision]++;
  return {
    kind: 'mcp-config', unsupported: false, decision,
    score: servers.reduce((a, s) => Math.max(a, s.score), 0),
    summary: servers.length === 0
      ? 'No servers declared; nothing would run.'
      : `${servers.length} server(s) checked statically (nothing was started): ${counts.allow} allow, ${counts.review} review, ${counts.block} block.`,
    servers, findings,
  };
}

export function isMcpConfigShape(input) {
  return !!input && typeof input === 'object' && !Array.isArray(input)
    && ((input.mcpServers && typeof input.mcpServers === 'object') || (input.servers && typeof input.servers === 'object'));
}

export function mcpConfigToMarkdown(r) {
  const lines = [`# MCP config check`, ``, `**Decision: ${r.decision.toUpperCase()}** — ${r.summary}`, ``];
  if (r.unsupported) {
    for (const f of r.findings) lines.push(`- **${f.severity}** \`${f.rule}\` — ${f.title}. ${f.why} Safer: ${f.safer}`);
    return lines.join('\n') + '\n';
  }
  for (const s of r.servers) {
    lines.push(`## ${s.name} — ${s.decision.toUpperCase()} (${s.transport})`, ``);
    lines.push(`Declared capability scope: ${s.capabilityScope.join('; ')}.`, ``);
    if (s.findings.length) {
      for (const f of s.findings) lines.push(`- **${f.severity}** \`${f.rule}\` — ${f.title}. ${f.why} Safer: ${f.safer}`);
    } else lines.push(`No findings. Scope above still applies.`);
    lines.push(``);
  }
  return lines.join('\n');
}
