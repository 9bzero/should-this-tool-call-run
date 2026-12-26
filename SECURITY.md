# Security policy

`should-this-tool-call-run` is a security tool, so bugs in it matter. This policy
covers a detection bypass in the checker, a crash on crafted input, or a way to make the tool execute the call it was only supposed to judge.

## Reporting

Please do not open a public issue for a vulnerability. Use GitHub's
private vulnerability reporting on this repository (Security tab →
Report a vulnerability). If that is unavailable, open an issue asking
for a private channel without including the details.

Include the smallest input that reproduces the problem, the version or
commit you tested, and what you expected to happen. Redact real
secrets — shape-preserving fakes are fine.

## Scope

In scope: the scanner/checker itself, the CLI, the GitHub Action, and
the playground code in `docs/`.

Out of scope: the fact that heuristic detection can be evaded by novel
phrasing. That is a benchmark case, not a vulnerability — please send
it through the **Break the benchmark** issue template instead, where it
does the most good.

## Response

I maintain this in my spare time. I will acknowledge reports as soon
as I reasonably can, fix confirmed issues before the next release, and
credit reporters in the changelog unless they ask not to be named.
