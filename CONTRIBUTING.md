# Contributing

Thanks for looking at `should-this-tool-call-run`. It simulates an AI tool call before execution and returns allow / review / block. The most useful
contribution is a case it gets wrong.

## Break the benchmark first

If you found an input that should be flagged and is not, or a safe input
that gets flagged, open a **Break the benchmark** issue with the smallest
reproducing example. Those cases become regression tests. Please redact
real secrets, tokens, and personal data before posting — a fake value
with the same shape works just as well.

## Running locally

Node 18 or newer, no dependencies to install:

```bash
npm test
npm run benchmark
node src/cli.js check ./tool-call.json
```

## Pull requests

- Keep the zero-dependency rule. If a change needs a package, open an
  issue first so we can talk about whether it belongs here.
- New detection rules need tests: at least one malicious case and one
  nearby safe case that must stay clean. False positives on ordinary
  safety guidance are the failure mode I care about most.
- If you change detection behaviour, rerun the benchmark and commit the
  updated `benchmark/results.json`. Do not hand-edit results.
- Arabic, RTL, and BiDi cases are especially welcome — that coverage is
  the point of this tool, and native-speaker examples beat invented ones.
- Small, focused diffs get reviewed fastest.

## Style

Plain JavaScript, no build step. Match the surrounding code, keep
functions small, and prefer a clear rule with a comment over a clever
regex nobody can audit.
