# Daily IDs (one ID per website per day)

2026-12-26, branch `daily-ids` from `a1-migration` (`bb3063f`), **not committed**. Task:
[daily-ids-prompt.md](daily-ids-prompt.md); all decisions there were left at their defaults.

Marks: **[M]** measured or run, **[R]** read in the code, **[A]** argued, **[N]** not checked.

## 1. Result

- A website can ask for daily IDs with `VERIFIER_ID_SCOPE=daily`. The whole login runs with them: SDK,
  `e2e-halp.mjs`, and the verifier's modules, routes and process [M]. The HTTP login route is still 501, as it is for
  permanent IDs [R: `verifier-service/src/routes/proof-verification.ts`].
- Permanent IDs are the default and unchanged: ten known answers computed before the change (domains of 1 to 9 chunks)
  give the same `domainHash` and `Nf` after it [M]. Every existing check still passes [M].
- Circuit, zkey, `VK_SHA256` and `VK_SHA256_D1` are byte-identical [M, §6.3].
- A daily login costs the same as a permanent one: wallet {h1.d.prove} against {h1.p.prove} on one core, same
  1,136 B [M, §7.1].
- **Against CFRG the picture depends on the alternative.** With one credential for a year, CFRG proves in
  {y.3650.prove} at 10 sites (N = 3,650) and HALP is {x.3650} times faster. With a **new CFRG credential every month**
  (N = sites × 31), CFRG proves in {m.372.prove} at 12 sites, which is **{x.372} times faster than HALP**. HALP then
  still sends less and verifies faster, and needs no re-issue [M, §7.2]. The paper must show both.

## 2. Design as built

```
day         = floor(unix seconds / 86400), UTC
contextHash = Poseidon(TAG_DAILY, domainHash(domain), day)       TAG_DAILY = "HALP_DAILY_V1" as a number
Nf_day      = Poseidon(ms, contextHash)
P           = Poseidon(ms, sessionNonce, contextHash)
```

`contextHash` goes into the login wherever a permanent login has `domainHash`: `P`, `Nf`, the transcript, the circuit's
public input 4 and the wire field, which is still called `domainHash` [R: `wallet-sdk/src/poseidon-hash.ts:{L.ctx}`,
`auth-orchestrator.ts:{L.v4}`].

**Wallet** (`loginTarget`, `wallet-sdk/src/id-scope.ts:{L.target}`) [R]. It decides what a login is for, or refuses, before
anything is proved:

1. the domain, from the https origin (`loginDomain`, unchanged, G-12);
2. the ID type, from the challenge: no `idScope` means permanent; an unknown type is refused;
3. the day, from the wallet's own clock (`loginDay`, `domain.ts:{L.day}`). Another day is refused, except the
   neighbouring one within 5 minutes of midnight;
4. the pin (`IdScopePins`): the first type a website gets is the only one it gets. The pin is on disk before the wallet
   proves. A refused challenge pins nothing. Only `IdScopePins.reset(domain)` changes it; it is an SDK call, not an
   HTTP route, because `wallet-service` has no authentication and open CORS.

One login shows one ID: `proveAuth` takes one `domainHash`, and `P`, `Nf`, the transcript and the circuit all use it [R].

**Verifier** [R]

- `VERIFIER_ID_SCOPE` = `permanent` (default) or `daily`; anything else refuses to start
  (`verifier-domain.ts:{L.scope}`).
- The challenge record holds the type and the day, fixed once from the time the challenge was made
  (`challenge-manager.ts:{L.chday}`). A daily answer to `/auth/challenge` has two more fields, `idScope` and `day`; a
  permanent answer has the same fields as before.
- `verifyLoginRequest` keeps its order: consume → parse → nonce → verify → ban. It takes the day from the consumed
  record, never from the clock (`auth-checks.ts:{L.scopeHash}`). A record of the other type, or without a valid day, gives
  401 `challenge-scope`.
- Bans on daily IDs live in the verifier's own store (`services/daily-bans.ts`): one file per day in `HALP_DATA_DIR`,
  written with fsync before the ban counts, read again at start; a damaged file stops the service. A day's file is
  deleted 10 minutes after the day ends (two challenge lifetimes), because a challenge from 23:59:59 can be answered
  until 00:04:59. A lookup for a day that may be deleted gives no answer, and the login is refused with 503.
- `/admin/revoke` by nullifier uses today's list; by pseudonym, the day of that login (session tracker). Self-revoke uses
  the day of its challenge. The answer has `banEndsAt` and says that the ban lasts until the end of the day (UTC). If that
  day is over: 409, nothing revoked.
- The registry is unchanged and is not contacted for daily IDs.

**`nullifier-manager.ts`** now calls the canonical functions (`canonicalizeDomain`, `domainHash`) and has
`deriveDailyNullifier`. Its output for a domain therefore changed: before, it hashed with `hashString` and gave an `Nf`
that no verifier would accept. No login used it [R]. It also printed the first 25 digits of the session nonce; that is
removed.

## 3. Why a `contextHash` is never another website's or day's value

The danger: `domainHash` of a domain of 63–93 bytes is also a Poseidon of three inputs. If its first chunk could equal
`TAG_DAILY`, an attacker could look for a domain whose permanent ID is somebody's daily ID.

`domainHash` = Poseidon over the 31-byte pieces of the canonical domain. Each piece is put at the **front** of 32 bytes (the
last byte is always 0), read as a big-endian number and reduced mod q
[R: `poseidon-hash.ts:{L.chunks}`]. q = 0x73eda753…00000001.

**First argument, from the alphabet** [A, checked M].

- A canonical domain has only `a–z 0–9 - . [ ] :` (IDNA names are punycode; `[ ] :` only in IPv6) [R:
  `domain.ts` `canonicalizeDomain`]. Checked on 4,010 odd inputs, random ones included [M].
- So the first byte of a piece is between 0x2d (`-`) and 0x7a (`z`). A piece that starts with 0x73 or less is below q (its
  second byte is at most 0x7a, and q starts with 0x73ed), so it does not wrap and is at least 0x2d·2^248.
- A piece that starts with 0x74 (`t`) to 0x7a (`z`) wraps exactly once. The smallest result is
  0x74·2^248 − q ≈ **2^244.2**. This confirms the "about 2^244" of the task.
- `TAG_DAILY` = 0x48414c505f4441494c595f5631 is below 2^104. So no piece equals it.

**Second argument, for any bytes at all** [A, checked M]. A piece is a multiple of 256 (its last byte is 0) and below
2^256 < 3q. If a piece were `TAG_DAILY` mod q, it would be `TAG_DAILY + k·q` with k = 0, 1 or 2. But q ≡ 1 and
`TAG_DAILY` ≡ 0x31 (mod 256), so these numbers end in 0x31, 0x32, 0x33, never in 0. The separation therefore does not
depend on the domain rules staying as they are.

From this [A]:

| `contextHash(d, t)` equal to | needs |
|---|---|
| `domainHash(d')`, 3 pieces | a Poseidon collision on 3 inputs: the first inputs differ |
| `domainHash(d')`, another number of pieces | equal outputs of Poseidon instances of different width. Assumed not to be findable, as for hashes of different functions |
| `contextHash(d', t')`, (d', t') ≠ (d, t) | a collision: t ≠ t' gives other inputs (days are integers far below q); otherwise `domainHash(d) = domainHash(d')`, itself a collision |

The test has the control: with a piece of a real 92-byte domain as the tag, the collision happens; with `TAG_DAILY` it does
not [M: `test/daily-ids.test.ts`, group 3].

## 4. The transcript label stays `HALP_AUTH_V4`

The type and the day do not enter the transcript as fields of their own. They are bound through `contextHash`, which is in
the transcript (field 6), in the circuit's public input and in the verifier's own computation [R]. Writing them out would
stop nothing more [A]:

- A login accepted for (type, domain, day) but made for another one needs the same `contextHash`, so a collision (§3).
  And with the same `contextHash` it would be the same `Nf` too.
- The verifier never takes the type or the day from the package. Both come from its challenge record, and `challengeId` and
  `challenge` of that record are in the transcript (field 4).
- The format of the transcript did not change, so there is no old and new form to keep apart, and permanent logins stay
  byte-compatible. That is the reason not to go to V5.

## 5. Files

{FILES}

Not changed: `circuits/`, `registry-service/`, `issuer-service/`, `verifier-service/circuits/`, `paper/`,
`eval_figures/`, the committed bench results, the PDF and its build script, `MAX_MESSAGES` (1,024) [M: `git status`].

## 6. Tests

### 6.1 Counts [M]

| | Before | After the code, existing tests untouched | Now |
|---|---|---|---|
| Test files | 31 passed, 0 failed | 33 passed, 0 failed | {S.files} |
| Checks (lines `  ✓`) | 377 | 429 | {S.checks} |
| e2e rejection cases | 22 | 22 | 22, and 9 daily cases |

The 377 checks of before are all still there, file by file ({S.same}). New: `daily-ids.test.ts` 22,
`daily-login.test.mjs` 30, and 3 added to `ms-leak.test.mjs` (20 → 23). `ms-leak.test.mjs` and `e2e-halp.mjs` only got additions to their
checks, which the task asks for; the middle column is the run **before** I touched `ms-leak`.
`docs/a1-migration.md` counts 378 checks (10 in `self-revoke`): one of them is a log line of the service that also has a
✓. Four services typecheck [M].

### 6.2 Rule → test → control [M]

| Rule | Test | Control |
|---|---|---|
| Permanent IDs unchanged | `daily-ids` 1: ten answers from before the change | the old `hashString` formula and a daily hash miss them |
| Same ID all day, another each day; never the permanent ID or another website's | `daily-ids` 2 (known answers; 420 IDs), `daily-login`, e2e `dailyLoginAccepted` | the answers were confirmed by the circuit's own Poseidon; off by one is refused |
| `contextHash` is separate | `daily-ids` 3 | a chunk as the tag collides |
| Wallet refuses other days; 5 minutes of grace | `daily-ids` 4, e2e `walletRefusesAnotherDay` | a wallet without the check shows yesterday's ID again |
| ID type pinned | `daily-ids` 5, e2e `permanentAfterDailyRefused`, `dailyAfterPermanentRefused` | without the pin the website gets both; the same type passes |
| Pins survive a restart, fail closed | `daily-ids` 5 | an undamaged file loads |
| Verifier refuses another day, type or domain | `daily-login`, e2e `wrongDayRejected`, `permanentIdAtDailyVerifierRejected`, `dailyIdAtPermanentVerifierRejected` | each package verifies for the value it was made for |
| Midnight: challenge 23:59:58, answer 00:00:03 | `daily-login`, e2e `loginAcrossMidnightAccepted` | a verifier that uses its clock refuses this honest login |
| Ban: rest of the day, not the next; restart; pruning; damaged file | `daily-login`, e2e `dailyBanExpires` | before the ban, another holder, and an empty store are accepted |
| A ban survives `kill -9` of the real process | `daily-login`, last group | another holder is accepted |
| Routes: `/auth/challenge`, `/admin/revoke`, `/admin/self-revoke`, no registry call | `daily-login` | a permanent verifier has the old fields and does call the registry |
| No `ms` and no permanent `Nf` in a daily login | `ms-leak`, `daily-login` (also all state files) | `ms` put in on purpose is found; the daily ID is found |

### 6.3 Keys [M]

`sha256sum` of the circuit, r1cs, wasm, zkey, both verification keys and both pin files (`circuits/`,
`verifier-service/circuits/`) before and after: {S.keys}. List: `scratch/daily-ids/keys-before.sha256`.

## 7. Measurements

Machine: i5-1235U (12 logical CPUs), Node 22.22.1, governor `powersave`, 2026-12-26 17:33–{T.end}, one benchmark at a time,
load average 1.5–2.3 from the desktop and this session. Medians of 15 runs after one warm-up, in brackets p05–p95 (nearest rank:
the fastest and the slowest of 15). One core = `taskset -c 2`, snarkjs single-threaded. Raw data:
`scratch/daily-ids/measure/`.

### 7.1 Daily against permanent login, alternating in the same run [M]

| | One core, permanent | One core, **daily** | 12 threads, permanent | 12 threads, **daily** |
|---|---|---|---|---|
| Wallet, `proveAuth` | {h1.p.prove+} | **{h1.d.prove+}** | {h12.p.prove+} | **{h12.d.prove+}** |
| Wallet, before it: `loginTarget`, `P`, `Nf` | {h1.p.prepare+} | {h1.d.prepare+} | {h12.p.prepare+} | {h12.d.prepare+} |
| Website, `verifyLogin` | {h1.p.verify+} | **{h1.d.verify+}** | {h12.p.verify+} | **{h12.d.verify+}** |
| Website, expected hash | {h1.p.expected+} | {h1.d.expected+} | {h12.p.expected+} | {h12.d.expected+} |
| Login, binary / JSON | 1,136 / 2,653 B | same | | |

The proof steps are equal within the spread. What a daily ID adds is one more Poseidon call at each end, about
{add.prep} ms in the wallet and {add.exp} ms at the website (one core). The day-to-day difference to `docs/a1-migration.md`
(544 and 80.6 ms) is of the same size as the spread there.

### 7.2 Against CFRG per-verifier pseudonyms, one core [M]

CFRG draft -05 with MSM (`bench-nym.mjs`), from a scratch copy with `MAX_MESSAGES` = 8,192; the repo keeps 1,024. Issuance:
median of 5. A CFRG pseudonym per site and day is a context like any other, so N counts sites × days.

| | Contexts N | Prove | Verify | Login | One issuance | Issuances a year |
|---|---|---|---|---|---|---|
| **HALP, daily** | any | **{h1.d.prove}** | **{h1.d.verify}** | **1,136 B** (JSON 2,653) | {h1.d.issue} | 1 |
| CFRG, one credential a year: 3 sites | 1,095 | {y.1095.prove+} | {y.1095.verify} | {y.1095.bytes} | {y.1095.issue} | 1 |
| 10 sites | 3,650 | {y.3650.prove+} | {y.3650.verify} | {y.3650.bytes} | {y.3650.issue} | 1 |
| 12 sites | 4,380 | {y.4380.prove+} | {y.4380.verify} | {y.4380.bytes} | {y.4380.issue} | 1 |
| CFRG, **a new credential every month**: 3 sites | 93 | {m.93.prove+} | {m.93.verify} | {m.93.bytes} | {m.93.issue} | 12 |
| 10 sites | 310 | {m.310.prove+} | {m.310.verify} | {m.310.bytes} | {m.310.issue} | 12 |
| 12 sites | 372 | {m.372.prove+} | {m.372.verify} | {m.372.bytes} | {m.372.issue} | 12 |

How to read it:

- **One credential a year:** HALP proves {x.1095}×, {x.3650}× and {x.4380}× faster at 3, 10 and 12 sites, and sends {b.1095}, {b.3650} and
  {b.4380} times less in binary [M]. At 3 sites the time advantage is small.
- **Monthly re-issue: CFRG proves faster**, {x.93}×, {x.310}× and {x.372}×. HALP verifies about as fast at 3 sites and {v.372}× faster
  at 12, and its login is 3 to 11 times smaller in binary (1.4 to 4.7 times as JSON) [M]. Equal proving time is at N ≈ 900 read
  between today's points, and N ≈ 991 in `docs/a1-migration.md` §4.2. That is about **30 sites used every day of a month**;
  below that, monthly CFRG proves faster [A].
- The price of monthly re-issue is **11 extra issuer round trips a year** per person, each {m.372.issue} of computing at
  12 sites, an issuer that is online every month, and an issuer that learns who is still active each month [A]. The number of
  sites must be guessed at each issuance.
- To get a new budget of N, the holder needs new nym secrets. The permanent pseudonyms at websites with accounts then change
  too, unless those use a separate credential or secrets that are kept [A].
- **N matters only against a later quantum computer** (or unlimited computing power): the draft's N contexts are then
  perfectly unlinkable, and N + 1 are linked (`docs/pq-claim.md` §3). Against today's computers, pseudonyms of one secret at
  many contexts are believed unlinkable (DDH in G1) [A], so N = 1 would do, and that login is far cheaper than HALP's: prove
  53 ms, verify 49 ms, 648 B [M: `scratch/a1-migration/after/bench/bench-nym/cfrg.json`]. I did not read the draft again for
  this point [N].
- IDs per scope are not new: arXiv 2510.05419 proposes them. Do not claim "first" or "only".

## 8. What daily IDs do not give [A]

- IP address, cookies, browser fingerprint, timing and shown attributes still link days.
- Within 5 minutes of midnight an honest wallet accepts both days, so a website can collect both IDs in one session and link
  those two days. That is the price of logins that are open at midnight.
- The day comes from the wallet's clock. Whoever can set it chooses the day.
- Pins are stored in one wallet. A second device starts without them.
- A website that owns two domains can ask for a permanent ID at one and a daily ID at the other, and link both in one
  browser session.
- An older wallet that ignores `idScope` would send its permanent ID to a daily website. The website refuses the login, but it
  has seen the ID. No wallet is deployed, and the HTTP login is 501.
- A ban lasts until the end of the day. The revocation audit log keeps the daily nullifiers of banned people after the day's
  ban file is gone; they say "banned at this time", and no other day can be computed from them.
- `/admin/revoke` by **nullifier** bans in today's list. The verifier cannot see which day an ID is from, so an admin who pastes
  yesterday's ID gets 200 for a ban that stops nobody. (With permanent IDs a mistyped nullifier behaves the same way.) A ban
  by pseudonym uses the right day or answers 409.
- Changing `VERIFIER_ID_SCOPE` of a running website drops its bans in effect, and wallets that already logged in refuse the new
  type until their user resets the pin.

## 9. Where the task and the code differ

- "`contextHash` is bound to the day only through the hash" needed no new label (§4).
- The task lists `ms-leak.test.mjs` both as an existing test ("unmodified") and as one to extend. I ran it unmodified first
  (it passed), then added a section; no line was changed or removed.
- The deletion of ended days waits 10 minutes. Deleting at midnight would let a banned holder in with a challenge from
  just before midnight.
- `JsonlLog` in `wallet-sdk/src/storage.ts` got a `close()`, so that a deleted day's file is really released.
- "N counts sites × days" holds for the quantum claim only (§7.2).

## 10. Not checked [N]

- No written proof of unlinkability across days; §3 and `docs/pq-claim.md` §1.1 are arguments. That Poseidon instances of
  different width do not collide is an assumption.
- The login over HTTP (Stage 6) and the wallet's settings page for pins do not exist yet, so nothing was tested through them.
- `/admin/revoke` by pseudonym was tested with a session recorded by the test, because only the login route records them.
- Several verifier processes for one website do not share daily bans, sessions or challenges (all are files or memory of one
  process, as before).
- Clock jumps while the verifier runs (NTP, a manual change). A clock set back can bring back a day whose bans are deleted.
- `verifier-service/public/index.html`: one line changed (the text after an admin ban), not opened in a browser.
- The paper, its tables and `docs/usenix-abstract-and-contributions.md` were not touched. The latter mentions per-day
  pseudonyms with N ≈ 4,400 but not the monthly re-issue; see §7.2.

## 11. How to rerun

From the repo root. Results go to `scratch/daily-ids/`; the suite also rebuilds `wallet-sdk/dist` (not in git).

```bash
bash scratch/daily-ids/run-suite.sh scratch/daily-ids/final/suite
```

```bash
bash scratch/daily-ids/run-measure.sh scratch/daily-ids/measure
```

| What | Command (from `wallet-sdk/`, after `npm run build`) |
|---|---|
| New tests alone | `npx tsc -p tsconfig.test.json && node _tbuild/test/daily-ids.test.js`; `node test/daily-login.test.mjs` |
| End to end | `RUNS=3 BENCH_OUT_DIR=../scratch/daily-ids/smoke node e2e-halp.mjs` |
| Daily known answers, checked by the circuit | `node ../scratch/daily-ids/kat-daily.mjs` |
| Overview formulas against the SDK | `node ../scratch/daily-ids/check-overview.mjs` |
| Diagrams of the overview | `python3 ../scratch/daily-ids/mermaid/check.py` (needs Chrome) |
| This report's numbers | `python3 ../scratch/daily-ids/fill-report.py` (fills `report-template.md` from the result files) |

The suite takes about 3 minutes (three files at a time), the measurements about 6.
