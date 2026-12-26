# Task: daily IDs (one ID per website per day)

## The idea

Today a holder has one ID per website, the same forever: `Nf = Poseidon(ms, domainHash)`. A daily ID adds the date:

```
Nf_day      = Poseidon(ms, contextHash)
contextHash = Poseidon(TAG_DAILY, domainHash, day)        day = floor(unix seconds / 86400), UTC
```

A website that uses daily IDs sees a new ID for the same holder every day. Within a day it can enforce limits
(one vote, five free articles) and ban the ID for the rest of the day. Across days it cannot link the holder's
visits. Websites with accounts keep the permanent ID.

Why: the CFRG per-verifier pseudonym draft fixes the number of IDs N at issuance, and its login grows with N. With
daily IDs, N counts sites × days (10 sites for a year: N = 3,650). HALP's cost does not depend on N.

## Read first

- `TODO.md`: the item "Build daily IDs and measure them", with its safety rules.
- `HALP_SYSTEM_OVERVIEW.md`: §2.2 (how values come from `ms`), §2.4 (what the circuit proves), §5.3–§5.7 (login,
  checks, attacks), §6 (revocation).
- `docs/a1-migration.md` (the current login and how it was measured), `docs/pq-claim.md`,
  `docs/implementation-record.md` §15, §17, §18.
- Code: `wallet-sdk/src/{domain,poseidon-hash,nullifier-manager,auth-orchestrator}.ts`;
  `verifier-service/src/services/{challenge-manager,verifier-domain,auth-checks,revocation-manager,session-tracker,
  stores}.ts`, `verifier-service/src/routes/{auth-challenge,revocation}.ts`;
  `registry-service/src/services/domain-registry.ts`.

## My decisions

Fill these in before starting. Blank means the default.

| Decision | Choice | Default |
|---|---|---|
| Periods | day / day and week | **day only** |
| Grace at midnight | minutes | **5** (the challenge lifetime): the wallet accepts the neighbouring day only within 5 minutes of midnight on its own clock |
| Where daily bans live | verifier's own store / registry, one list per day | **verifier's own store**, persisted under `HALP_DATA_DIR`, days that have ended pruned. Permanent bans stay in the registry, unchanged |
| ID type per website in the wallet | pinned on first use / free | **pinned**: a website that got daily IDs never gets the permanent ID, and the reverse, unless the user resets it through an explicit API call |
| Self-revoke on a daily website | allow (lasts the day) / refuse | **allow**, and say in the response that the ban lasts until the end of the day (UTC) |
| Site-named scopes ("poll #123") | build / do not build | **do not build**: a site could reuse one label every day and get a permanent ID back |
| `nullifier-manager.ts` (hashes the domain with `hashString`, not `domainHash`) | fix / delete | **fix** it to call the canonical functions. Ask me before deleting it: it is exported from `index.ts` |

## Done when

- A verifier configured for daily IDs runs the whole login with them: SDK, `e2e-halp.mjs`, verifier service.
- Permanent IDs are unchanged: the same `ms` and domain give the same `Nf` as before, bit for bit, and every
  existing test passes unmodified.
- The circuit, the zkey and both pins (`VK_SHA256`, `VK_SHA256_D1`) are byte-identical.
- Every safety rule below has a test with a positive control.
- The report is written.

## Rules

- **Branch.** Create `daily-ids` from `a1-migration` **after the A1 work is committed**. If `git status` shows the
  A1 files uncommitted, stop and ask me.
- **Git.** Do not commit, merge or push without asking me.
- **Tests.** Never weaken, delete or change an existing check or test. This task adds behaviour; nothing should need
  to be retired. If something does, stop and ask.
- **Keys and secrets.** Development keys only. Never print, log or send `ms`, `v`, `ρ_v` or any nonce, including
  in errors, debug output, snarkjs logs and test output.
- **Marks.** Mark every statement in the report: measured [M], read in the code with file and line [R], argued
  [A], or not checked [N].
- **Conflicts.** If this prompt and the code disagree, trust the code and tell me.
- **How to run.** Scripts run from `wallet-sdk/` (only its `node_modules` resolves snarkjs and the BBS
  libraries); end scripts with `process.exit()`. `scratch/a1-migration/run-suite.sh`, `run-bench.sh` and
  `run-cfrg-large.sh` can be copied and adapted.
- **Files to leave alone.** Set `BENCH_OUT_DIR` to a scratch directory, so `paper/`, `eval_figures/` and the
  committed bench results are never overwritten. Do not touch `HALP_SYSTEM_OVERVIEW.pdf` or
  `docs/build_overview_pdf.py`.

## The design

- **Context hash** (`poseidon-hash.ts`, `domain.ts`).
  - The permanent ID keeps `domainHash` exactly as it is. Changing it would change every `Nf` and lose every ban.
  - `contextHash(domain, day)` = `Poseidon(TAG_DAILY, domainHash(domain), day)`.
  - **Separation, argued and tested:** a `contextHash` must never equal any domain's `domainHash`, nor the
    `contextHash` of another domain or day. Careful: `domainHash` of a domain of 63–93 bytes is also a Poseidon of
    3 inputs. Pick `TAG_DAILY` so that no canonical domain chunk can take its value, and write the argument in the
    report. Mind that chunks are reduced mod q (`domainChunks` → `bytesToScalar`): a chunk whose first byte is
    0x74 ('t') or higher is at least q and wraps (once at most). A quick computation gives about 2^244 as the
    smallest possible chunk (0x74·2^248 − q), so a small tag such as 1 cannot be a chunk. Redo it in the report,
    with the canonical-domain rules (ASCII only after punycode), and test it.
- **Circuit and keys: no change.** The circuit takes `domainHash` as a public number (`circuits/halp-auth.circom`).
  For a daily login that number is `contextHash`. Check that the keys are byte-identical after the work.
- **Wallet.**
  - The day comes from the wallet's own clock (UTC). Refuse a challenge for any other day, except the neighbouring
    day within the grace window. Otherwise a website asks for yesterday's ID today and links the two days.
  - Pin the ID type per website (decision above). One login never shows both IDs.
  - The verifier's domain still comes from the origin (`loginDomain`, G-12), as today.
- **Transcript.** `contextHash` takes the place of `domainHash` in the public values and the transcript.
  Decide whether the ID type and day also enter the transcript (a new label, `HALP_AUTH_V5`) or are bound only
  through `contextHash`, and argue the choice in the report. Do not change the label without a reason.
- **Verifier.**
  - Setting `VERIFIER_ID_SCOPE = permanent | daily`. Default `permanent`, so existing deployments do not change.
  - The challenge record carries the scope and the day, fixed when the challenge is made.
  - `verifyLoginRequest` computes the expected `contextHash` from the consumed challenge record, not from the clock
    at verify time (a login that crosses midnight). Keep the order: consume → parse → nonce → verify → ban.
  - Ban lookup by `(contextHash, Nf_day)` in the store chosen above. `/admin/revoke` by pseudonym works through
    the session tracker, and says the ban lasts until the end of the day.
- **Registry.** Unchanged if daily bans stay at the verifier. If you choose the registry, a write must carry the
  domain and the day, so the registry can still find the verifier's key (keys are looked up by `domainHash` today,
  `domain-registry.ts:93-114`).

## Tests (each with a positive control)

- Same holder, same website: same daily ID within a day, different IDs on different days; different from the
  permanent ID and from other websites' IDs. Property test plus a known-answer test.
- Permanent IDs unchanged: a known-answer test of `Nf` for a fixed `ms` and domain, computed before the change.
- The wallet refuses yesterday's and tomorrow's day outside the grace window, and accepts the neighbouring day
  inside it. Control: a wallet without the check gives the same ID on two days.
- ID-type pinning: a website that got daily IDs cannot get the permanent ID, and the reverse. Control.
- Verifier: a package whose `contextHash` is for another day, another scope or another domain is rejected.
- A daily ban blocks the rest of that day, not the next day, and survives a verifier restart. Old days are pruned.
- Midnight: a challenge made at 23:59:58 and answered after midnight is accepted with the challenge's day.
- The `ms` search (`test/ms-leak.test.mjs`) also covers daily logins.
- `e2e-halp.mjs`: a daily login, and new rejection cases (for example `wrongDayRejected`,
  `permanentAfterDailyRefused`, `dailyBanExpires`). The 22 existing cases stay as they are.
- Circuit, zkey, `VK_SHA256` and `VK_SHA256_D1` byte-identical to before.

## Measurements

Same method as `docs/a1-migration.md` §4: one core (`taskset -c 2` plus `bench-single-thread.mjs`) and 12 threads,
15 runs after one warm-up, medians and p05–p95, idle machine, one benchmark at a time, everything on the same day.

- HALP daily login against permanent login. It should cost the same; measure it.
- CFRG per-verifier pseudonyms at N = sites × days, for example 3 × 365 = 1,095, 10 × 365 = 3,650 and
  12 × 365 = 4,380, in a scratch copy with `MAX_MESSAGES` raised. Do not change the cap in the repo.
- The honest alternative for CFRG: a new credential every month, N = sites × 31. Report its login cost, its
  issuance cost, and how many extra issuer round trips a year it needs.

## Docs to update

- `HALP_SYSTEM_OVERVIEW.md` (md only): §2.2, §2.3, §5.3, §5.5–§5.7, §6 (bans that last a day) and §6.4, §9, §10 item 8.
  Keep the §0–§10 numbers, check every formula against the SDK, and render every Mermaid diagram.
- `docs/pq-claim.md`: unlinkability across days at one website, with what it does not hide (IP address, cookies,
  timing, shown attributes); the CFRG comparison sentence, including the monthly re-issue alternative.
- `docs/implementation-record.md`: a new §19 with every measured number and its source file.
- `TODO.md`: the daily-ID item.

## Report

Write `docs/daily-ids.md`: the design as built, the separation argument, files changed and added, the tests (counts
before and after), the measurements, what was not checked, and how to rerun everything.

Then stop. Do not commit, merge or push. Tell me what is ready to commit.

## Stop and ask me if

- the circuit, the zkey or a pin would have to change;
- a permanent `Nf` would change;
- an existing test would have to change;
- the separation argument does not hold for some domain;
- a decision above is still open and the next step depends on it.
