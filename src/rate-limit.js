// Sliding-window rate limits for tools/call in both proxies — the loop
// breaker: a runaway agent hammering one tool (or every tool) gets a
// local JSON-RPC error instead of another execution.
//
// Off by default: nothing changes for existing users until they opt in
// via the policy file, CLI flags, or environment variables:
//
//   policy:  { "rateLimit": { "windowSeconds": 60, "maxCalls": 120,
//                              "perToolMax": 30,
//                              "perTool": { "shell": 10, "read_file": null } } }
//   CLI:     --rate-limit 120/60 --rate-limit-per-tool 30
//   env:     STCR_RATE_LIMIT=120/60  STCR_RATE_LIMIT_PER_TOOL=30
//
// maxCalls caps all tools together, perToolMax caps each tool, and
// perTool overrides perToolMax for named tools (null = no per-tool cap
// for that tool, 0 = block it entirely). Only admitted calls consume
// the window, so retryAfterMs is exact: wait that long and the oldest
// call has aged out. Limits are per proxy process — every session
// through the same proxy shares them, so rotating a session id does
// not evade the cap. Zero dependencies.

const isCount = (v) => v === null || v === undefined ||
  (typeof v === 'number' && Number.isFinite(v) && v >= 0);

// Validate + normalize a rateLimit config. Returns null when limits are
// off (no config, or config with no caps). Throws on malformed config:
// a typo'd limit must fail loudly at startup, never silently mean
// "unlimited".
export function normalizeRateLimit(config) {
  if (config === undefined || config === null || config === false) return null;
  if (typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('rateLimit must be an object like { "maxCalls": 120, "windowSeconds": 60 }');
  }
  const windowMs = config.windowMs ?? (config.windowSeconds !== undefined ? config.windowSeconds * 1000 : 60_000);
  if (!(typeof windowMs === 'number' && Number.isFinite(windowMs) && windowMs > 0)) {
    throw new Error('rateLimit window must be a positive number of milliseconds/seconds');
  }
  const { maxCalls = null, perToolMax = null, perTool = {} } = config;
  if (!isCount(maxCalls) || !isCount(perToolMax)) {
    throw new Error('rateLimit maxCalls/perToolMax must be non-negative numbers or null');
  }
  if (!perTool || typeof perTool !== 'object' || Array.isArray(perTool)) {
    throw new Error('rateLimit perTool must be an object mapping tool names to caps');
  }
  for (const [tool, cap] of Object.entries(perTool)) {
    if (!isCount(cap)) throw new Error(`rateLimit perTool cap for "${tool}" must be a non-negative number or null`);
  }
  if (maxCalls === null && perToolMax === null && !Object.keys(perTool).length) return null;
  return { windowMs, maxCalls, perToolMax, perTool: { ...perTool } };
}

// Parse the compact CLI/env form "120/60" (maxCalls/windowSeconds) or
// a bare "120" (per 60s). Returns a partial config object.
export function parseRateLimitSpec(spec) {
  const m = String(spec).trim().match(/^(\d+)(?:\s*\/\s*(\d+(?:\.\d+)?))?$/);
  if (!m) throw new Error(`rate limit must look like 120/60 (calls/window-seconds), got "${spec}"`);
  return { maxCalls: Number(m[1]), windowSeconds: m[2] === undefined ? 60 : Number(m[2]) };
}

// Merge policy-file config with env and CLI overrides (CLI wins over
// env wins over policy). Returns a normalized config or null (off).
export function resolveRateLimit(policy = {}, { spec, perToolMax, env = process.env } = {}) {
  let config = policy.rateLimit ? { ...policy.rateLimit } : undefined;
  const envSpec = env.STCR_RATE_LIMIT;
  const envPerTool = env.STCR_RATE_LIMIT_PER_TOOL;
  if (envSpec !== undefined && envSpec !== '') config = { ...config, ...parseRateLimitSpec(envSpec) };
  if (envPerTool !== undefined && envPerTool !== '') {
    if (!/^\d+$/.test(envPerTool.trim())) throw new Error(`STCR_RATE_LIMIT_PER_TOOL must be a non-negative integer, got "${envPerTool}"`);
    config = { ...config, perToolMax: Number(envPerTool) };
  }
  if (spec !== undefined) config = { ...config, ...parseRateLimitSpec(spec) };
  if (perToolMax !== undefined) {
    if (!/^\d+$/.test(String(perToolMax).trim())) throw new Error(`--rate-limit-per-tool must be a non-negative integer, got "${perToolMax}"`);
    config = { ...config, perToolMax: Number(perToolMax) };
  }
  return normalizeRateLimit(config);
}

export function createRateLimiter(config) {
  const limits = normalizeRateLimit(config);
  if (!limits) return null;
  const { windowMs, maxCalls, perToolMax, perTool } = limits;
  const globalHits = [];
  const toolHits = new Map(); // tool name -> timestamps[]
  const prune = (hits, now) => { while (hits.length && hits[0] <= now - windowMs) hits.shift(); };
  const over = (hits, cap, now) => {
    if (cap === null || cap === undefined) return null;
    prune(hits, now);
    if (hits.length < cap) return null;
    return { limit: cap, windowMs, retryAfterMs: cap === 0 ? windowMs : Math.max(0, hits[0] + windowMs - now) };
  };
  return {
    limits,
    // Admit (and record) a call, or report which cap it hit. A rejected
    // call is not recorded, so backing off for retryAfterMs works.
    check(toolName, now = Date.now()) {
      const toolCap = Object.hasOwn(perTool, toolName) ? perTool[toolName] : perToolMax;
      if (!toolHits.has(toolName)) {
        if (toolHits.size >= 500) toolHits.delete(toolHits.keys().next().value);
        toolHits.set(toolName, []);
      }
      const hits = toolHits.get(toolName);
      const toolOver = over(hits, toolCap, now);
      if (toolOver) return { allowed: false, scope: 'tool', tool: toolName, ...toolOver };
      const globalOver = over(globalHits, maxCalls, now);
      if (globalOver) return { allowed: false, scope: 'global', tool: toolName, ...globalOver };
      hits.push(now);
      globalHits.push(now);
      return { allowed: true };
    },
  };
}

// JSON-RPC error for a rate-limited call. -32029 is in the reserved
// server-error range; data carries the machine-readable retry hint.
export function rateLimitResponse(id, info) {
  const what = info.scope === 'tool' ? `tool "${info.tool}"` : 'all tools';
  const seconds = Math.ceil(info.retryAfterMs / 1000);
  return {
    jsonrpc: '2.0', id,
    error: {
      code: -32029,
      message: `Rate limit exceeded for ${what} by should-this-tool-call-run (${info.limit} calls per ${Math.round(info.windowMs / 1000)}s). The call was NOT executed. Retry after ${seconds}s, or raise the limit (--rate-limit / policy rateLimit).`,
      data: { scope: info.scope, tool: info.tool, limit: info.limit, windowMs: info.windowMs, retryAfterMs: info.retryAfterMs },
    },
  };
}
