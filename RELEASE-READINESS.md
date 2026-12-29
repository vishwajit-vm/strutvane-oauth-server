# Release readiness

<!--
  Created once by strutvane-tooling (canonical/RELEASE-READINESS.md). This repo owns this file:
  sync never overwrites it. Gates and rules: hub docs/19-production-readiness.md
  (https://github.com/vishwajit-vm/strutvane/blob/main/docs/19-production-readiness.md).

  A version reaches npm `latest` only when every gate below is "pass" with evidence. One row per
  gate: the status (pass / fail / not checked), a link to the evidence (CI run, report or test
  file; never "trust me"), and the date it was checked (YYYY-MM-DD). The coordinator re-runs the
  checks before a gate is accepted; the project lead approves the staged release.
-->

Package: @strutvane/oauth-server · Version: 0.1.0 (on npm `latest`; first published version) · Last reviewed: 2026-12-29

**Pre-1.0.** 0.1.0 is a 0.x release. By the project lead's decisions #131 (2026-11-19) and #140 (2026-12-05), every approved 0.x release goes to npm `latest` and must pass the machine-checked parts in CI; gates R1–R9 below are the bar for **1.0** ([hub docs/19](https://github.com/vishwajit-vm/strutvane/blob/main/docs/19-production-readiness.md)). A "not yet" here does not block a 0.x release; it is the work left before 1.0.

Status values: **pass** means every part of the gate has a checkable link below; **not yet** names what is missing. Gates passed for 0.1.0: R1, R5 (2 of 9).

## 0.1.0 release record

| What | Evidence |
|---|---|
| npm | `npm view @strutvane/oauth-server version gitHead` → `0.1.0` `e462688ca0b7813d01063e8c7d60defd8069c47b`; dist-tag `latest`; published 2026-12-28 21:53 UTC with a SLSA provenance attestation ([npm](https://www.npmjs.com/package/@strutvane/oauth-server/v/0.1.0)) |
| Tag and GitHub Release | [v0.1.0](https://github.com/vishwajit-vm/strutvane-oauth-server/releases/tag/v0.1.0) points at `e462688`, the same commit as npm's gitHead (Release published 2026-12-29) |
| Version PR | [#2](https://github.com/vishwajit-vm/strutvane-oauth-server/pull/2) "chore(release): @strutvane/oauth-server@0.1.0", merged 2026-12-28 |
| Release workflow run that staged it | [run 52376536681](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52376536681) on `e462688`: success |
| CI on the version PR head (`128643a`) | [run 52234579556](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52234579556): 10 jobs, all green. Its tree differs from the released commit only in `.github/workflows/` (the tooling sync merged first) |
| CI on the version commit (`e462688`, push) | [run 52376536724](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52376536724): 9 jobs, 8 green; verify (macos-latest, node 24) cancelled |
| Docs | [package page](https://vishwajit-vm.github.io/strutvane-docs/docs/0.5.x/packages/oauth-server/) and [guide](https://vishwajit-vm.github.io/strutvane-docs/docs/0.5.x/oauth-server/) |

## Gates

| Gate | What must be true (summary; docs/19 is the source) | Status | Evidence | Date |
|---|---|---|---|---|
| R1 Code | Strict TS, ESM, lint clean, no `console.` in `src/`, no TODO/FIXME without an issue, TSDoc on every export | pass | `verify` green on Linux, Windows and macOS (CI on the version PR head [run 52234579556](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52234579556)): Biome, `tsc` strict, `check-code-rules.mjs` (no `console.` in `src/`, no TODO without an issue), `check-deps.mjs`. TSDoc is not machine-checked: a scan of `src/` on `main` found a doc block above every exported declaration, apart from constants and overloads that share the block above them | 2026-12-29 |
| R2 Tests | Green on Node 24 and 26 × Linux, Windows, macOS; coverage ≥ 90/90/85/90; type-level tests; 3 green runs in a row; no unhandled rejections or open handles | not yet | Coverage thresholds 90/90/85/90 are enforced by `vitest.shared.ts` inside `npm run ci`; `repeat` (tests 3× in a row) green. Runs: version PR head [run 52234579556](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52234579556) (10 jobs, all green); version commit [run 52376536724](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52376536724) (9 jobs, 8 green; verify (macos-latest, node 24) cancelled). **Missing:** no type-level tests (`*.test-d.ts`) that prove misuse fails to compile | 2026-12-29 |
| R3 Security | Threat model; attack-style tests; parsers fuzzed; review with 0 open critical/high; `npm audit --omit=dev` 0 high/critical; secrets scan clean | not yet | CI `security (audit, secrets)` green (`npm audit --omit=dev --audit-level=high` and TruffleHog) on [run 52376536724](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52376536724); threat model: [RFC-0031 §8](https://github.com/vishwajit-vm/strutvane/blob/main/docs/rfcs/0031-oauth-server.md); attack-style tests: [`test/access-token.test.ts`](test/access-token.test.ts); property-based fuzzing (fast-check): [`test/parsers.test.ts`](test/parsers.test.ts). **Missing:** a security review of the package code (only the RFC-0031 design was reviewed, 2026-12-28) | 2026-12-29 |
| R4 Resilience | Failure scenarios named and tested; fails closed; idempotent retries; soak test with no growth | not yet | **Missing:** no `test:soak` script or soak run, and no resilience suite that names and tests the failure scenarios (dependency down or slow, timeouts, partial failure, shutdown with work in flight, restart) | 2026-12-29 |
| R5 Packaging | publint and attw clean; tarball has no tests, fixtures, secrets or local map paths; exports resolve; `engines.node` ≥ 24.3; one framework copy; LICENSE, README, CHANGELOG; a changeset | pass | CI `package-check` green on [run 52376536724](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52376536724) (the version commit): `check-package.mjs` (exports, `files`, `engines.node`, LICENSE / README / CHANGELOG), `publint --strict`, `attw --profile esm-only` on the packed tarball. The release consumed its changeset into [CHANGELOG.md](CHANGELOG.md) | 2026-12-29 |
| R6 Integration | Installs alone and with every package, in any order, identically; re-install is a no-op; complete `.env.example`; boot fails closed; only the six connections; Northwind Ops green | not yet | CI `integration` job green ([run 52234579556](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52234579556)). **Missing:** no hub nightly ecosystem run (install alone and with every package, in any order, re-install a no-op) and no Northwind Ops acceptance run with 0.1.0 | 2026-12-29 |
| R7 Docs | Every public feature documented with tested examples; upgrade guide; packages data, what's-new, versioning table and deprecations updated in the same change | not yet | Docs site: [package page](https://vishwajit-vm.github.io/strutvane-docs/docs/0.5.x/packages/oauth-server/) and [guide](https://vishwajit-vm.github.io/strutvane-docs/docs/0.5.x/oauth-server/) (both HTTP 200 on 2026-12-29); packages data status `available`; listed in "What's new in Strutvane 0.5" ([release notes](https://vishwajit-vm.github.io/strutvane-docs/docs/0.5.x/releases/)); docs site built and deployed by [run 52553863424](https://github.com/vishwajit-vm/strutvane-docs/actions/runs/52553863424). Upgrade guide: nothing to upgrade from (first release). **Missing:** evidence that the page's examples are tested against the published package | 2026-12-29 |
| R8 Release | Version per ADR-0020; staged by CI with provenance, approved with 2FA (ADR-0018); right dist-tag; release notes; rollback plan; `versions.json` updated | not yet | Plain 0.x version (decision #137). Staged by the release workflow [run 52376536681](https://github.com/vishwajit-vm/strutvane-oauth-server/actions/runs/52376536681) on `e462688` with npm trusted publishing; npm shows a SLSA provenance attestation; approved on npm by the project lead (published 2026-12-28 21:53 UTC). dist-tag `latest` (pre-1.0 rule, decisions #131/#140). Release notes: [GitHub Release v0.1.0](https://github.com/vishwajit-vm/strutvane-oauth-server/releases/tag/v0.1.0). Rollback plan: [below](#rollback-plan). **Missing:** the support table (`versions.json` on the docs site) lists only the framework's version lines, so it has no row for this add-on's 0.1 line | 2026-12-29 |
| R9 Operations | Logs only through the framework Logger with redaction (ADR-0022); health and readiness checks; no debug tool reachable in production | not yet | CI `check-code-rules.mjs` keeps `console.` out of `src/` (logging goes through the framework). **Missing:** a `security:check` run or tests that show redaction of what this package logs, health or readiness registration where relevant, and that no debug tool is reachable in production | 2026-12-29 |

## Rollback plan

If 0.1.0 turns out to be broken:

1. Ship the fix forward as the next patch through the normal release workflow (changeset, version PR, staged release, the lead's approval).
2. Deprecate the bad version so installs warn: `npm deprecate @strutvane/oauth-server@0.1.0 "<what is wrong>; upgrade to <fixed version>"` (the project lead, with 2FA).
3. If `latest` must move before the fix is out, point it back at the previous good version: `npm dist-tag add @strutvane/oauth-server@<previous good version> latest`. 0.1.0 is the first published version, so until a later version exists step 2 is the rollback.
4. Record what happened in the CHANGELOG entry of the fix and in the hub's `STATE.md`.
