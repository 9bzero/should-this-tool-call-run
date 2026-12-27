# Benchmark

Two separate sets:

- **Synthetic** (`run.js`, 260 template-generated cases): run
  `npm run benchmark`; it rewrites `cases.json` and `results.json`.
  Measures rule coverage on known patterns.
- **Real-world-shaped** (`realworld.json`, 62 cases modelled on public
  sources plus benign controls): run `npm run benchmark:realworld`; it
  rewrites `realworld-results.json`. Sources, results, known misses,
  and limits are documented in [REALWORLD.md](REALWORLD.md).

Neither is a claim about real-world attack distribution or success
rates, and a determined attacker can phrase around any static rule set.
