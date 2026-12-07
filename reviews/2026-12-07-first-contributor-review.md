# safegate-verify — first contributor review (outside-customer pass)

**Date:** 2026-12-07 · **Scope:** read-only. No changes to `verify.js`, no live
systems, no real payments. `DEPLOY=NO · PAYMENT=NO · DB_WRITE=NO · SECRET_OUTPUT=NO`
**Commit reviewed:** `a42936b` (HEAD at review time)
**Environment:** Node v22 on Linux

This is a first pass over the public `safegate-verify` repository, approached the
way an outside developer would: clone it, run the tests, then read the README as
someone deciding whether to trust and adopt the tool. Findings are
developer-experience gaps, not correctness defects — the tool and its claims held
up.

## 1. Negative test run (`node test-negative.js`)

**Result: 52 correct, 0 wrong. Exit code 0.** Reproduces the README's stated
breakdown exactly: 40 rejected, 9 accepted, 3 malformed exit-2. No external
dependency, no network, throwaway key. The deletion family and the self-reading
completeness scenario are strong design choices.

## 2. README review (outside-customer eyes)

Strong. Bilingual (EN/TR), leads with *what it does not prove* — integrity, not
identity, not delivery; `OBSERVED`, `commerce_verified = false`. The unsealed-fields
NOTE and the "claims with no bound counterpart" table are exactly the honesty an
external reviewer wants. Verified consistent with the code: default registry URL in
`verify.js` matches the README; exit-code table matches behaviour; `SECURITY.md`
present with a private-report path.

## 3. Gaps found during use (prioritised)

- **High — no sample document ships with the repo.** The quickstart and three of
  five usage examples center on `node verify.js document.json`, but no document is
  included; a newcomer can only run `test-negative.js`. Suggestion: add
  `examples/sample-commerce-evidence.json` (synthetic, throwaway key), documented
  to work with `--no-registry` / `--demo`.
- **Medium — no `package.json`.** So no `npm test` and the "Node 14+" claim is
  unenforced. A minimal file (`"test": "node test-negative.js"`, `"engines"`) adds
  no dependency.
- **Medium — README says "drops straight into CI" but there is no CI workflow.**
  A small GitHub Actions job running the negative suite on PR + a badge would make
  the "52 correct" claim self-evident.
- **Medium — default happy path depends on a live well-known endpoint.** `node
  verify.js document.json` fetches the key from `pay.safegatelabs.xyz`. (Not checked
  here — live systems out of scope.) Confirm the endpoint serves the cited
  fingerprint; consider stating the exact `publicKeySha256` to pin.
- **Low — no version / release tag / CHANGELOG.** The tool invites pinning and CI
  use but carries no version to pin.

## 4. What was deliberately not touched
`verify.js` and all production/live systems were left untouched. No real document,
key, payment, or network call to SafeGate infrastructure. Only `node
test-negative.js` was run, which is self-contained by design.
