# Weekly maintenance review — 2026-12-09

**Summary**
- **Report-only run, for the third time in a row.** The checkout is still on `fix/security-hardening` at 6a75865, not `main`, with untracked `docs/maintenance/`. No branch, commit or dependency change was made. This file is untracked.
  - `git fetch` **works again** (it failed on 2026-10-23 and 2026-11-29).
- **High, new: `main` is red, and that is why nothing ships.** Since a69c955 (0.18.2), `test/examples.test.ts` fails on `main`: `examples/auth-signed-oauth-token.ts` was added without a link in `examples/README.md`.
  - This explains the failed 0.18.2 Publish run (2026-10-20).
  - It also explains why both open Dependabot PRs (#36 npm, #37 setup-node) fail CI on every Node version. Their own changes aren't at fault.
  - The one-line fix is already on `fix/security-hardening` (PR #33, which is green).
- **High, carried over:** `re2js@2.8.6` (the only runtime dependency, pinned exactly) still has GHSA-gg6h-894w-4m9c. The SDK can't reach the vulnerable path, but consumer audits flag it. Dependabot PR #36 bumps it to 2.10.0.
- Locally on `fix/security-hardening`, all checks pass:
  - tests: 507/507
  - typecheck
  - `publint --strict`
  - `attw`
  - pack: unchanged, 140 files, 213.8 kB

  npm `latest` is still 0.18.1.

## Security

- **High — `re2js` advisory GHSA-gg6h-894w-4m9c (runtime dependency, affects users).** `npm audit` and `npm audit --omit=dev` both report one high-severity issue (`re2js 2.2.0 – 2.8.6`).
  - Exposure analysis is unchanged from 2026-11-29: there are no `LOOKBEHINDS` flags, only `test()` is called, and inputs are capped at 1 KB. So it isn't exploitable through the SDK.
  - The exact pin still means consumers can't pick up the fix themselves.
  - `npm audit fix` (without `--force`) can't resolve it.
  - *Action:* merge PR #33 first so `main` is green. Then rebase Dependabot PR #36 (`re2js` 2.10.0, plus the `@types/*` patches) onto it and let CI run. If you want the smallest change for 0.19.0, pin `2.8.8` instead and take 2.10.0 separately. Either way, run the flag-engine `matches` and server-parity tests, and move the DevPulse server's `re2js` in step.
- **Medium — the v0.19.0 security fixes are still unreleased (about 7 weeks now).** PR #33 (`fix/security-hardening` → `main`) has been open since 2026-10-20 with green checks.
  - It contains the token-expiry, HTTPS-only, path-traversal, webhook-NaN, license-symlink and SSE fixes.
  - It also contains the `examples/README.md` fix that turns `main` green.
  - *Action:* add the missing CHANGELOG line for the SSE pending-buffer fix (afad206). Fold in the `re2js` bump, merge #33, then release 0.19.0.
- **Low — no new code since the last review.** There are no commits on `fix/security-hardening` or `main` since 2026-10-20, apart from Dependabot branches. `src/` is unchanged.
  - Two Low findings carry over:
    - `EventProcessor.redact` builds plain `{}` objects (`src/flags/common/events.ts:70`), so a `__proto__` key isn't treated as data. *Action:* use `Object.create(null)` or `Object.defineProperty`.
    - The `Signature` header regex (`src/crypto/signatures.ts:372`) is roughly O(n²) on comma-flooded input. *Action:* cap the header length before matching, or split on `,` and parse.
- **Low — workflow hygiene is good.**
  - Every action is pinned to a SHA.
  - Workflow-level `contents: read`, with `contents: write` only on the release tag job and `id-token: write` only on the publish job.
  - The publish build uses `npm ci --ignore-scripts`.
  - The publish step uses `npm publish --provenance` from a built tarball.
  - Dependabot covers `npm` and `github-actions` weekly. It has been on `main` all along, so the 2026-11-29 suggestion to add it was already done.
  - Minor: `ci.yml` runs `npm ci --no-audit --no-fund` without `--ignore-scripts`. *Action (optional):* add `--ignore-scripts` to match publish, since there are no install scripts the tests need.

## Dependencies

| Package | Kind | Current | Wanted | Latest | Notes |
|---|---|---|---|---|---|
| re2js | runtime (exact pin) | 2.8.6 | 2.8.6 | 2.10.0 | **Vulnerable**. Dependabot PR #36 → 2.10.0 (minor). 2.8.8 is the patch-only option |
| @types/node | dev | 26.6.5 | 26.6.11 | 26.6.11 | Patch (in #36) |
| @types/react | dev | 19.3.0 | 19.3.3 | 19.3.3 | Patch (in #36) |
| actions/setup-node | CI | v7.1.0 | — | v7.2.0 | Minor, SHA-pinned bump in Dependabot PR #37 |

- **High — `re2js`.** See Security. *Action:* land it after #33, as described above.
- **Low — PRs #36 and #37 are red only because `main` is red.** Both fail on the same assertion in `test/examples.test.ts`, the example index check, and on nothing in their own diffs. *Action:* after #33 merges, comment `@dependabot rebase` on both PRs (or wait for the next weekly refresh), then merge them if green. #37 is low-risk: a minor version, still SHA-pinned.
- **Medium — Node 20 has been EOL since 2026-04-30, and Node 26 is LTS.** This is unchanged: `engines.node` is `>=20.19`, and the CI matrix is `[20, 22, 24]`. *Action:* raise `engines` to `>=22.12`, change the CI matrix to `[22, 24, 26]`, and ship it as its own minor release with a CHANGELOG note.
- **Low — peer ranges.** These are unchanged: `@openfeature/server-sdk ^1.17.0` (latest 1.23.0), `@openfeature/web-sdk ^1.5.0` (latest 1.10.0) and `react >=18` (latest 19.3.1). They admit current releases, but the floors are untested. *Action:* add a CI job at minimum peer versions, or raise the floors.

## Package improvements

- **High — `main` fails its own test suite.**
  - **Cause:** a69c955 added `examples/auth-signed-oauth-token.ts` but not its `examples/README.md` link. `test/examples.test.ts:21` requires every example to be indexed.
  - **Effects:**
    - The 0.18.2 Publish run failed (2026-10-20). That's why npm `latest` is still 0.18.1, which answers the open question from the last two reports.
    - Every PR against `main` inherits the failure.
  - *Action:* merge PR #33, which already contains the fix. If you want `main` green before the security release is ready, cherry-pick just the `examples/README.md` hunk to `main`. Consider making branch protection require the `Test` checks, so a red merge like #32 can't happen again.
- **Low — tests, typecheck and package lint pass** (on `fix/security-hardening`). 507 tests pass, and `publint --strict` is clean. `attw` (esm-only profile) shows 🟢 node16-ESM and bundler on every subpath. *Action:* none.
- **Low — `npm pack --dry-run` is unchanged.** 140 files, 213.8 kB packed / 703.8 kB unpacked, with `docs/maintenance` excluded by `files`. *Action:* none.
- **Low — description claim verified.** "a single runtime dependency (re2js)" matches `dependencies`. *Action:* none.
- **Low — still open from earlier reports:**
  - The CHANGELOG is missing the SSE pending-buffer fix (afad206).
  - `"license": "UNLICENSED"` vs. the source-available LICENSE.
  - Leftover duplicate commits from the 2026-10-17 history rewrite.
  - Many stale remote branches (`claude/*`, `release/v0.14.0`–`v0.18.1`, `backup/*`, and `copilot/daywalker-auth`, which is identical to `main`).

  *Action:* prune merged or empty remote branches after 0.19.0 ships.
- **Low — scheduled-review blocker.** The checkout has been parked on `fix/security-hardening` for every run since 2026-10-23, so no safe fixes could be applied. The reports from 2026-10-23, 2026-11-29 and today are untracked. *Action:* once #33 merges, leave the checkout on `main` so the next run can branch, apply patch bumps and commit the reports.
