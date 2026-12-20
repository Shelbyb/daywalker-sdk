# Weekly maintenance review — 2026-12-19

**Summary**
- **Report-only run, for the fourth time in a row.** The checkout is still on `fix/security-hardening` at 6a75865 (not `main`), with untracked `docs/maintenance/`. I made no branch, commit or dependency change. This file is untracked.
  - **`git fetch` failed again.** The SSH agent couldn't sign with the "Personal Github" key, and git reported `Permission denied (publickey)`. Remote state comes from `gh` (HTTPS) instead. `main` is still 31e71fc, and `fix/security-hardening` is still 6a75865. Nothing new has been pushed to either.
- **Nothing has moved since 2026-12-09.** `main` is still red because of the missing example-index link, and PR #33 (v0.19.0 security hardening, green) has now been open about 8.5 weeks. npm `latest` is still 0.18.1.
- **High, carried over:** `re2js@2.8.6` (the only runtime dependency, pinned exactly) still has GHSA-gg6h-894w-4m9c. The SDK can't reach the vulnerable path, but consumer audits flag it. 2.11.0 is now out (released 2026-12-11). Dependabot PR #36 still proposes 2.10.0.
- **New, Low:** a moderate `semver` ReDoS advisory (GHSA-rfgr-cjwv-66j6) affects dev tooling only, through `@arethetypeswrong/cli`. `npm audit fix` (without `--force`) resolves it.
- Local checks on `fix/security-hardening` all pass:
  - tests: 507/507
  - typecheck
  - `publint --strict`
  - `attw`
  - pack: unchanged, 140 files, 213.8 kB

## Security

- **High — `re2js` advisory GHSA-gg6h-894w-4m9c (runtime dependency, affects users).** This is the only finding from `npm audit --omit=dev`.
  - The exposure analysis hasn't changed: there are no lookbehind flags, only `test()` is called, and inputs are capped at 1 KB. So it isn't exploitable through the SDK.
  - The exact pin still means consumers can't pick up the fix themselves.
  - `npm audit fix --force` would install 2.11.0.
  - *Action:* merge PR #33, then take Dependabot PR #36 after `@dependabot rebase`. Or bump directly to 2.11.0, or to 2.8.8 for a patch-only change. Run the flag-engine `matches` and server-parity tests, and move the DevPulse server's `re2js` in step.
- **Low — new: `semver` 7.0.0–7.8.5 ReDoS in range parsing (GHSA-rfgr-cjwv-66j6, moderate).**
  - It's dev-only: `@arethetypeswrong/cli@0.18.5` → `semver@7.8.5`. It doesn't ship to users and only parses trusted ranges in `lint:package`.
  - `npm audit fix` without `--force` fixes it, as does `@arethetypeswrong/cli` 0.18.6.
  - *Action:* run `npm audit fix` on the next maintenance branch, together with the dev patch bumps below.
- **Medium — the v0.19.0 security fixes are still unreleased.** PR #33 has been open since 2026-10-20 with green checks on Node 20, 22 and 24.
  - It contains the token-expiry, HTTPS-only, path-traversal, webhook-NaN, license-symlink and SSE fixes.
  - It also contains the `examples/README.md` fix that turns `main` green.
  - *Action:* add the CHANGELOG line for the SSE pending-buffer fix (afad206), merge #33, and release 0.19.0.
- **Low — no new code to review.** There are no commits on `main` or `fix/security-hardening` since 2026-10-20. `src/` and `.github/workflows` are unchanged.
  - Two Low findings carry over, both still present:
    - `EventProcessor.redact` builds plain `{}` objects (`src/flags/common/events.ts:70`). *Action:* use `Object.create(null)`.
    - The `Signature` header regex (`src/crypto/signatures.ts:372`) is roughly O(n²) on comma-flooded input. *Action:* cap the header length before matching, or split on `,`.
- **Low — workflow hygiene is unchanged and good.**
  - Actions are SHA-pinned, and permissions are least-privilege.
  - The publish build uses `npm ci --ignore-scripts`, and the publish step uses `--provenance`. Dependabot is enabled.
  - Optional: add `--ignore-scripts` to `ci.yml`'s `npm ci`.

## Dependencies

| Package | Kind | Current | Wanted | Latest | Notes |
|---|---|---|---|---|---|
| re2js | runtime (exact pin) | 2.8.6 | 2.8.6 | 2.11.0 | **Vulnerable.** Minor bump; PR #36 has 2.10.0 |
| @arethetypeswrong/cli | dev | 0.18.5 | 0.18.6 | 0.18.6 | Patch; pulls fixed `semver` |
| @types/node | dev | 26.6.5 | 26.6.12 | 26.6.12 | Patch |
| @types/react | dev | 19.3.0 | 19.3.4 | 19.3.4 | Patch |
| tsx | dev | 4.23.15 | 4.23.16 | 4.23.16 | Patch |
| typescript | dev | 7.0.2 | 7.1.2 | 7.1.2 | Minor. Re-run typecheck and attw; check the `re2js` types fix in 2.9.1 if you bump both |
| actions/setup-node | CI | v7.1.0 | — | v7.2.0 | PR #37 |

- **High — `re2js`.** See Security.
- **Low — dev patch/minor bumps.** All are within range and low-risk. *Action:* apply them on the next maintenance branch with `npm update` and `npm audit fix`. I couldn't do that here because the checkout isn't on `main`.
- **Low — PRs #36 and #37 are still red only because `main` is red.** CI for both last ran on 2026-11-29 and 2026-12-06. *Action:* after #33 merges, comment `@dependabot rebase` on both PRs and merge them if green.
- **Medium — engines (unchanged).** Node 20 has been EOL since 2026-04-30, but `engines.node` is still `>=20.19` and CI still tests 20/22/24. *Action:* raise `engines` to `>=22.12`, change the CI matrix to 22/24/26, and ship it as its own minor release.
- **Low — peer ranges (unchanged).** `@openfeature/server-sdk ^1.17.0` (latest 1.23.0), `@openfeature/web-sdk ^1.5.0` (latest 1.10.0) and `react >=18` (latest 19.3.1). They admit current releases, but the floors are untested. *Action:* add a CI job at minimum peer versions, or raise the floors.

## Package improvements

- **High — `main` still fails its own test suite** (`test/examples.test.ts`: `examples/auth-signed-oauth-token.ts` isn't indexed in `examples/README.md`). This blocks 0.18.2/0.19.0 publishes and every PR against `main`. *Action:* merge #33, or cherry-pick just the `examples/README.md` hunk to `main`. Require the `Test` checks in branch protection.
- **Low — tests, typecheck, `publint --strict` and `attw` pass** on `fix/security-hardening`. *Action:* none.
- **Low — `npm pack --dry-run` is unchanged.** 140 files, 213.8 kB packed / 703.8 kB unpacked, with no stray files. *Action:* none.
- **Low — description claim is still accurate.** It says there's a single runtime dependency (`re2js`), and that matches `dependencies`. *Action:* none.
- **Low — carried over:**
  - The CHANGELOG is missing the SSE fix (afad206).
  - `"license": "UNLICENSED"` vs. the source-available LICENSE.
  - Stale remote branches.

  *Action:* handle these with the 0.19.0 release.
- **Medium — the scheduled review is blocked.**
  - The checkout has been on `fix/security-hardening` for every run since 2026-10-23. Four reports are now untracked.
  - SSH fetch is failing.

  *Action:*
  1. Fix the SSH agent or the "Personal Github" key, for example by re-adding the key to the agent or unlocking 1Password's SSH agent.
  2. Merge #33.
  3. Leave the checkout on `main` (clean) so the next run can branch, apply the safe bumps above, and commit these reports.
