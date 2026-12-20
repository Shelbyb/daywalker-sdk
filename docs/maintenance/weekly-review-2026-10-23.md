# Weekly maintenance review — 2026-10-23

**Summary**
- **This was a report-only run.** The checkout was on `fix/security-hardening` (clean, 3 commits ahead of `main`: the v0.19.0 security release, an SSE fix and a test fix), not `main`. `git fetch` also failed with `Permission denied (publickey)`, so remote state could not be refreshed. I made no branch, commit or dependency change. This file is untracked in the working tree.
- Health is good: `npm audit` reports 0 advisories (all deps and `--omit=dev`). 507/507 tests pass, and typecheck, `publint --strict` and `attw` are clean.
- **Top items:**
  - npm `latest` is **0.18.1**, but `main` is already at **0.18.2** (PR #32), so that release apparently never published. **(Medium)**
  - Node 20 reached EOL on 2026-04-30, but `engines` and CI still target it. **(Medium)**
  - `re2js` 2.8.6 → 2.9.0 is available for the only runtime dep. **(Low)**
- Everything below was reviewed against the `fix/security-hardening` tip (6a75865). It covers main plus the unmerged v0.19.0 work.

## Security

- **Low — `npm audit`: nothing to report.** 0 vulnerabilities, both with and without dev deps. The runtime dependency tree is just `re2js@2.8.6`. *Action:* none.
- **Medium — the v0.19.0 security fixes are not on `main` or npm yet.** `fix/security-hardening` covers token expiry, HTTPS-only clients, path traversal, webhook NaN tolerance and license symlink writes. Users of 0.18.x are still exposed to these issues until it ships. *Action:* open a PR from `fix/security-hardening` to `main` and release 0.19.0. The release workflow will tag and publish it.
- **Low — Recent changes reviewed, no problems found.**
  - The SSE parser fix (afad206) takes an early return only when the new chunk has no CR/LF. That is safe because line scanning starts at `scanFrom`, so earlier buffered bytes are never re-scanned. It also keeps the `maxEventSize` check, so an endless line without a newline is still capped.
  - Webhook tolerance now fails closed on NaN.
  - `timingSafeEqual`/`timingSafeEqualString` are used for DPoP `jkt`/`ath` and `Content-Digest`.
  - The JWKS filter keeps only OKP/Ed25519/EdDSA public keys (it rejects `d`, `alg:none`, RSA and EC), and the kid-flood refetch is rate-limited.
  - The secrets JSON parse error no longer echoes input.
  - `secrets/env` skips `__proto__`, and flag maps and engine attributes are null-prototype.

  *Action:* none.
- **Low — `EventProcessor.redact` writes context keys into plain `{}` objects** (`src/flags/common/events.ts`, `strip()` and the multi-context branch).
  - A context with an own `__proto__` attribute (for example from `JSON.parse`) replaces the output object's prototype instead of being an attribute. In a multi-context, `KIND_RE` (`/^[a-zA-Z0-9._-]+$/`) accepts `__proto__` as a kind, so that whole sub-context is dropped from analytics events.
  - There is no global prototype pollution (`removePointer` guards with `Object.hasOwn`), but this doesn't match the 0.19.0 note that such keys are "handled safely".

  *Action:* build `out` with `Object.create(null)`, or skip `__proto__`. Also reject `__proto__`/`constructor`/`prototype` as context kinds, and add a test.
- **Low — Possible quadratic regex in `src/crypto/signatures.ts:372`.** The `Signature` header regex starts a match at every comma (`(?:^|,\s*)sig1=:…`). A header made of many `,sig1=:AAAA…` fragments costs about O(n²). Real impact is bounded by server header-size limits (8–16 KB). *Action:* optionally cap `Signature`/`Signature-Input` header length (e.g. 8 KB) before matching.
- **Low — Workflow supply-chain hygiene is good.**
  - All actions are pinned to SHAs.
  - The top-level `permissions: contents: read`. `id-token: write` is granted only in the `publish` job, which never runs dependency code: it only uploads the tarball built in a separate job with `npm ci --ignore-scripts`.
  - npm is pinned (`npm@11.6.2`), and publishing uses `--provenance`.
  - Version, tag and on-main checks are in place, and `inputs.version` is passed via env.
  - `release.yml` needs `contents: write` + `actions: write` and is scoped to that job.

  *Action:* none. Optionally add Dependabot/Renovate for `github-actions` so pinned SHAs keep getting bumped.

## Dependencies

| Package | Kind | Current | Wanted | Latest | Notes |
|---|---|---|---|---|---|
| re2js | runtime (exact pin) | 2.8.6 | 2.8.6 | 2.9.0 | Minor, published 2026-10-20 |
| everything else | dev | — | — | — | Up to date (`npm outdated` lists only re2js) |

- **Low — `re2js` 2.8.6 → 2.9.0.** This is a minor bump of the only runtime dependency, and it's pinned exactly (a sensible choice for a security-relevant regex engine). The release is three days old. *Action:* after a short cool-off, review the 2.9.0 changelog and bump the pin in the next maintenance branch. Run the flag-engine regex tests.
- **Medium — Node 20 has been EOL since 2026-04-30.**
  - `engines.node` is `>=20.19`, and the CI matrix is `[20, 22, 24]`.
  - Node 26 has been out since April and enters LTS this month. Node 22 is in maintenance until April 2027.
  - *Action:* raise `engines` to `>=22.12` (or `^22.12 || >=24`), drop 20 and add 26 to the CI matrix, and note it in the CHANGELOG. This is breaking for Node 20 users, so it goes out as its own minor release (0.x) with a clear note. The coverage-gate `if: matrix.node != 20` condition can then be removed.
- **Low — Peer ranges:** `@openfeature/server-sdk ^1.17.0`, `@openfeature/web-sdk ^1.5.0` and `react >=18`. Upstream latest is 1.23.0 / 1.10.0 / 19.3.1, so the ranges still admit current releases. CI only tests against the dev versions (latest), though, so the declared floors are untested. *Action:* add one CI job that installs the minimum peer versions (OpenFeature server 1.17 / web 1.5 / React 18), or raise the floors to what's actually tested.

## Package improvements

- **Medium — 0.18.2 isn't on npm.** `npm view` shows `latest: 0.18.1`, while `main` (31e71fc, merged PR #32) has `"version": "0.18.2"`. Either the Release/Publish run for v0.18.2 failed, or the tag was never created. That release was docs/examples-only, so the impact is small, but it may point to a broken release pipeline that would also affect 0.19.0. *Action:* check the Actions history for the Release and Publish runs on 31e71fc before merging 0.19.0.
- **Low — "Single runtime dependency" claim verified.** The description no longer says "zero-dependency". It says "a single runtime dependency (re2js)", which matches `dependencies` and `npm ls --omit=dev`. *Action:* none.
- **Low — `npm pack --dry-run` looks clean.**
  - 140 files, 214 KB packed / 704 KB unpacked.
  - It ships only `dist/`, public `docs/*.md`, `README.md`, `LICENSE` and `package.json`.
  - `docs/maintenance` is excluded via `"!docs/maintenance"`.
  - No tests, sources, `.env` files or sourcemaps.
  - All 22 subpath exports resolve with types under node16-ESM and bundler (attw `esm-only` profile).

  *Action:* none.
- **Low — CHANGELOG is missing the SSE fix.** afad206 ("don't flatten the pending buffer on chunks without a line ending") landed after the 0.19.0 release commit and isn't in the 0.19.0 entry. *Action:* add a line under 0.19.0 (performance: the SSE parser no longer re-scans the buffer on chunks without line endings) before merging.
- **Low — `"license": "UNLICENSED"` on a public package.** The repo ships a source-available `LICENSE`. With `UNLICENSED`, npm shows no license, which can trip consumers' license scanners. *Action:* if that's not intended, consider `"SEE LICENSE IN LICENSE"`. Leave it if `UNLICENSED` is deliberate for the source-available terms.
- **Low — git history has duplicate commits.** `git log --all` shows most commits from 10-17 to 10-19 two or three times, left behind by the 2026-10-17 history rewrite, probably still referenced by stale remote branches. This doesn't affect the package. *Action:* optionally prune stale remote-tracking branches (`git remote prune origin`) and delete old merged branches on GitHub.
- **Low — Local fetch is failing.** `git fetch` returned `Permission denied (publickey)` on this machine, so scheduled reviews can't see the latest remote state. *Action:* check the SSH agent or key used by the scheduler, or switch the remote to HTTPS with `gh` credentials.
