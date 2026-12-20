# Weekly maintenance review — 2026-11-29

**Summary**
- **This was a report-only run, the same as 2026-10-23.**
  - The checkout is still on `fix/security-hardening` at 6a75865, not `main`. It has the same 3 unmerged commits and untracked `docs/maintenance/`. Nothing has been committed anywhere since the last review.
  - `git fetch` still fails with `Permission denied (publickey)`.
  - I made no branch, commit or dependency change. This file is untracked.
- **High — new advisory:** `re2js@2.8.6` (the only runtime dependency, pinned exactly) has GHSA-gg6h-894w-4m9c, a high-severity quadratic DoS in lookbehind matching. It's fixed in 2.8.7.
  - The SDK isn't actually exploitable: it never enables `LOOKBEHINDS`, only calls `test()`, and caps inputs at 1 KB.
  - Because of the exact pin, though, every consumer's `npm audit` now shows a high-severity finding until a release bumps it.
- Tests (507/507), typecheck, `publint --strict` and `attw` all pass. The pack contents are unchanged (140 files, 213.8 kB).
- Still open from last time:
  - The v0.19.0 security work isn't merged or published (npm `latest` is still 0.18.1).
  - Node 20 is EOL but still in `engines` and CI.

## Security

- **High — `re2js` advisory GHSA-gg6h-894w-4m9c (runtime dependency, affects users).**
  - **What it is:** `>=2.2.0 <2.8.7` is vulnerable. Θ(n²) matching occurs when the opt-in `RE2JS.LOOKBEHINDS` flag is combined with repeated-match APIs (`find()` loops, `matchAll`, `split`, `replaceAll`). It was published 2026-10-28.
  - **Exposure here:** none in practice. `src/flags/engine/operators.ts:28` calls `RE2JS.compile(pattern)` with no flags, so lookbehind patterns fail to compile and return `null`. Only `test()` is exposed, and inputs are capped at `MAX_MATCH_INPUT_LENGTH = 1024`.
  - **Why it's still High:** `dependencies` pins `"re2js": "2.8.6"` exactly, so consumers can't pick up the fix themselves. Their audits and scanners will flag a high-severity issue in `@shelbyb/daywalker-sdk` until a release bumps it.
  - `npm audit fix` (without `--force`) can't resolve it because of the exact pin. Its `--force` suggestion jumps to 2.10.0.
  - *Action:* change the pin to `"re2js": "2.8.8"`, the latest patch in the same minor line (released 2026-10-17, same `engines >=20`), and regenerate the lockfile. Fold this into the pending 0.19.0 release, so the first release with the security hardening is also audit-clean. Optionally move to 2.10.0 later (see Dependencies). Add a CHANGELOG line that the advisory wasn't reachable through the SDK.
- **Medium — the v0.19.0 security fixes still aren't on `main` or npm.** They've been waiting about 6 weeks (token expiry, HTTPS-only clients, path traversal, webhook NaN tolerance, license symlink writes). npm `latest` is still 0.18.1. *Action:* bump re2js on `fix/security-hardening`, add the missing SSE CHANGELOG line, open the PR to `main`, and release 0.19.0. First check why 0.18.2 never published (see Package improvements).
- **Low — no new code to review.** There are no commits since 2026-10-23, so `src/` and `.github/workflows/` are unchanged.
  - Two Low findings from last time still stand:
    - `EventProcessor.redact` builds plain `{}` objects, so a `__proto__` context key or kind isn't handled as data (`src/flags/common/events.ts`).
    - The `Signature` header regex is roughly O(n²) on comma-flooded input (`src/crypto/signatures.ts:372`).
  - Workflow hygiene is still good: actions are pinned to SHAs, `permissions` are least-privilege, `npm ci --ignore-scripts` is used, npm is pinned, and publishing uses `--provenance`.
  - *Action:* as in the 2026-10-23 report. Adding Dependabot for `npm` + `github-actions` would also have surfaced this re2js advisory as a PR automatically.

## Dependencies

| Package | Kind | Current | Wanted | Latest | Notes |
|---|---|---|---|---|---|
| re2js | runtime (exact pin) | 2.8.6 | 2.8.6 | 2.10.0 | **Vulnerable**. 2.8.7/2.8.8 patch it. 2.9.0, 2.9.1 and 2.10.0 also exist |
| @types/node | dev | 26.6.5 | 26.6.11 | 26.6.11 | Patch |
| @types/react | dev | 19.3.0 | 19.3.3 | 19.3.3 | Patch |

- **High — `re2js` → 2.8.8.** See Security. *Action:* bump the pin. Run the flag-engine `matches` tests and the server-parity cases, because the DevPulse server must agree on regex semantics, so bump the server's re2js in step.
- **Low — `re2js` 2.9.x / 2.10.0.** These are minor releases (2026-10-20 → 2026-11-10) and well past cool-off now. *Action:* after the patch bump ships, review the 2.9/2.10 changelogs for behavior changes to `compile`/`test`, and move server and SDK together.
- **Low — `@types/node` and `@types/react` patch bumps.** These are dev-only and safe. *Action:* run `npm update @types/node @types/react` on the next maintenance branch.
- **Medium — Node 20 has been EOL since 2026-04-30**, and Node 26 is now LTS.
  - `engines.node` is still `>=20.19`, and the CI matrix is still `[20, 22, 24]`.
  - *Action (unchanged):* raise `engines` to `>=22.12`, change the CI matrix to `[22, 24, 26]`, and ship it as its own minor release with a CHANGELOG note.
- **Low — peer ranges.** These are unchanged: `@openfeature/server-sdk ^1.17.0` (latest 1.23.0), `@openfeature/web-sdk ^1.5.0` (latest 1.10.0) and `react >=18` (latest 19.3.1). They still admit current releases, but the declared floors are untested. *Action (unchanged):* add a CI job that tests at the minimum peer versions, or raise the floors.

## Package improvements

- **Medium — the release pipeline is unverified.** `main` declares 0.18.2, but npm `latest` is 0.18.1. That has been true since October, so the 0.18.2 Release/Publish run apparently never succeeded. *Action:* check the Actions history for 31e71fc before relying on the pipeline for 0.19.0.
- **Low — `npm test`, `npm run typecheck` and `npm run lint:package` pass.** 507 tests pass. publint is clean, and attw reports 🟢 for node16-ESM and bundler on all subpaths (node10/CJS are ignored by the `esm-only` profile). *Action:* none.
- **Low — `npm pack --dry-run` is unchanged.** 140 files, 213.8 kB packed / 703.8 kB unpacked, with `docs/maintenance` excluded. *Action:* none.
- **Low — description claim verified.** "a single runtime dependency (re2js)" still matches `dependencies`. *Action:* none.
- **Low — carried over, still open:**
  - The 0.19.0 CHANGELOG entry is missing the SSE fix (afad206).
  - `"license": "UNLICENSED"` vs. the source-available LICENSE.
  - Duplicate commits are left over from the 2026-10-17 history rewrite.

  *Action:* see the 2026-10-23 report.
- **Low — scheduled review blockers.** Two things keep this run report-only:
  - The checkout has stayed on an unmerged feature branch.
  - The scheduler's SSH key can't fetch.

  The previous report (2026-10-23) also isn't committed anywhere. *Action:* fix the fetch (SSH agent, or an HTTPS remote with `gh` credentials), then merge or park `fix/security-hardening` and leave the checkout on `main`, so future runs can apply safe fixes like the re2js patch bump.
