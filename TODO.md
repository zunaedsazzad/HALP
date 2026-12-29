# HALP: things to do later

Written 2026-12-23, when `main` was at `3f5a8db` (BLS12-381 port + fixes G-14 and G-15, pushed).
Sources: [docs/pq-migration-plan.md](docs/pq-migration-plan.md) (the "plan"),
[HALP_SYSTEM_OVERVIEW.md](HALP_SYSTEM_OVERVIEW.md) §10, [docs/implementation-record.md](docs/implementation-record.md)
§11 and §13.6–13.7, and the full review of 2026-12-23.

Tick a box when it is done.

---

## 0. Deadlines (USENIX Security '27, cycle 2)

| What | Date |
|---|---|
| Register the paper (title + abstract) | 2027-01-19 |
| Submit the paper | 2027-01-26 |
| Submit the artifacts | 2027-01-29 |

The whole plan is 10–13 weeks of work. About 5 weeks are left, so §7 suggests what to do before the deadline
and what to leave until after.

---

## 1. Decisions only you can make

- [x] **Ban model** (the reviewer question "why prove not-banned inside the SNARK?"). **A is built** (2026-12-23,
  record §17). Options as listed then:
  - **A.** *(chosen)* Keep `Nf` public. Remove the tree proof from the circuit and the wallet's registry request.
    The verifier looks `Nf` up itself.
  - **B.** Hide `Nf`. Ban a session by publishing its `(sessionNonce, P)`; every later login proves "none of
    these is mine". No trusted party, hash-only, but the cost grows with every ban.
  - **C.** Hide `Nf`. Each login encrypts `Nf` to a threshold ban authority, which decrypts it only for a
    session that abused. Cheap tree kept, but needs a trusted quorum, and the encryption is not quantum-safe.
  - **D.** Show `Nf` once at sign-up, then ban through zk-promises callbacks
    ([docs/pq-feasibility-report.md](docs/pq-feasibility-report.md) §8). Too big for this deadline.
  - Why "the banned user must reveal `Nf`" does not work: the verifier cannot compute `Nf` from a session, so
    an abuser simply never reveals it.
  - Measured on 2026-12-23 (circom 2.2.3, BLS12-381):

    | Part | Constraints |
    |---|---|
    | whole circuit | 19,837 |
    | the tree proof (20 levels) | 12,026 (61%) |
    | one "this banned session is not mine" check (B) | 607 per ban |
    | encrypting `Nf` (C) | about 8,200 |
- [ ] **What to cut** from the plan for the deadline (§7 has a suggestion).
- [ ] **R-2 permanent fix:** decide on [docs/r2-identity-bound-ms.md](docs/r2-identity-bound-ms.md) (threshold
  OPRF). Option 1 (one live credential per identity) is what runs today.
- [ ] **Ceremony (plan Phase 9):** pick at least 3 contributors (one from outside the project) and the beacon
  source. Then decide whether the new key replaces the dev key.
- [x] **Paper tables:** regenerated 2026-12-28 from a full rerun (`evaluation/results/tables/`); old results removed (git `a3ac1bb`).
- [ ] **Plan Phase 8:** before BBS+ is deleted, whether to tag its last state.
- [ ] **Old BN254 files still tracked:** delete `circuits/build/halp-auth_1.zkey` (5.9 MB) and the
  `powersOfTau28_hez_final_16.ptau` LFS pointer?
- [ ] **`docs/related-work-study.md`** is untracked. Commit it?

---

## 2. The paper (most important for acceptance)

- [ ] **New headline.** The last reviewers called the paper "incremental" (it combines known parts). Lead with:
  a person's logins stay unlinkable across any number of sites, even to a later quantum computer, at constant
  cost (but see the benchmark below: this alone is weak). CFRG BBS per-verifier pseudonyms (draft -05) give this only for N sites, with N fixed at issuance
  ([docs/pq-claim.md](docs/pq-claim.md) §3). Say "standard BBS credentials" only after plan Phases 5–6; until
  then the code uses a HALP-specific BBS+ (pq-claim §4).
- [ ] **Never write "first" or "only".** PRF pseudonyms from a credential seed are old: cite "How to Win the Clone
  Wars" (CCS 2006), Baum et al., Cryptographers' Feedback on the EUDI ARF (June 2024, §3.3), and
  Mayrhofer–Lehmann–shelat (arXiv 2510.05419: HMAC sketch, and DL pseudonyms are quantum-linkable). See
  `docs/related-work-study.md` §10.5.
- [ ] **Read before citing:** "How to Win the Clone Wars" (ePrint 2006/454) and compact e-cash (Eurocrypt 2005) for
  the PRF-seed credit; check whether the HMAC pseudonym has been implemented over ECDSA credentials (Frigo–shelat,
  ePrint 2024/2010).
- [x] **Plan Phase 4: crossover benchmark** — done 2026-12-23 (`scratch/bench-nym-2026-12-23/RESULTS.md`,
  record §15). **Result changes the pitch:** an MSM-based CFRG proves faster than HALP at every N up to 1000
  (556 ms vs 4.7 s on one core, 1.08 s on 12 threads). HALP wins only on login size (N ≳ 103) and verify time
  (N ≳ 187).
  With ban model A (record §17): 1.81 s on one core, 535 ms on 12 threads. MSM CFRG (552 ms at N = 1000, one
  core) is still faster; HALP wins on size (N ≳ 63 in binary) and verify time (N ≳ 208).
- [ ] **Answer "why not CFRG with N = 1000?"** (0.55 s prove, 33 KB). The answer: N counts IDs, not websites, and
  daily IDs (next item) use up N fast. 12 sites × 365 days is about 4,400 IDs a year. *Updated 2026-12-26:* since A1 the
  proving times are equal at N ≈ 900–1,000 (before: 4,300), but a CFRG credential re-issued every month stays below that
  up to about 30 sites used daily, so always give both cases.
- [x] **Build daily IDs and measure them** (added 2026-12-23; **built 2026-12-26** on branch `daily-ids`,
  commit `a3ac1bb`: [docs/daily-ids.md](docs/daily-ids.md), record §19). A site that only needs a limit (one vote, five free
  articles a day) gets a new ID per time period, so its own visits cannot be linked across days. Sites with
  accounts keep the permanent `Nf`.
  - Idea: `Nf_day = Poseidon(ms, contextHash)`, where `contextHash` covers the domain **and** the period.
    `domainHash` is already a public input computed outside the circuit, so no new circuit or key should be needed.
  - Code to change: `wallet-sdk/src/{domain,poseidon-hash,nullifier-manager,auth-orchestrator}.ts`, the verifier's
    `challenge-manager.ts`, `verifier-domain.ts` and `auth-checks.ts`, and the registry (bans per period).
  - Safety rules, each with a test:
    - the wallet works out the period itself (UTC) and refuses any other one; otherwise a site asks for
      yesterday's ID today and links the two days;
    - a daily ID can never equal a permanent ID or another site's ID (separate, unambiguous hash input);
    - one login never shows both the permanent and the daily ID;
    - decide what happens to a login that is open at midnight.
  - Measured on 2026-12-23, one core, CFRG with MSM (medians; 5 logins at N = 3000 and 5000, 15 for the others):

    | | HALP, any N | CFRG N = 1000 | N = 3000 | N = 5000 |
    |---|---|---|---|---|
    | prove | 1.81 s | 0.55 s | 1.40 s | 2.05 s |
    | verify | 0.12 s | 0.30 s | 0.72 s | 1.04 s |
    | login size | 2.6 KB | 33 KB | 97 KB | 161 KB |

    The N = 3000 and 5000 runs used a temporary copy of the code and are not saved in the repo. Rerun them for the
    paper: `bench-nym.mjs` stops at N = 1024 because of our own cap (`MAX_MESSAGES` in `bbs-cfrg.ts`).
  - Say in the paper: a ban on a daily ID lasts one day; CFRG users could renew the credential every month
    instead; IDs per scope are already proposed (Baum et al. 2024, §3.3; arXiv 2510.05419).
  - **Built:** `VERIFIER_ID_SCOPE=daily`; the four safety rules are tested with positive controls; a login open at
    midnight uses the day of its challenge. Bans on daily IDs live at the verifier, not in the registry. No new circuit
    or key.
  - **Result changes the answer to "why not CFRG?"** (one core): with one credential a year HALP proves 1.2× / 3.0× /
    3.4× faster at 3 / 10 / 12 sites. With a **monthly** CFRG credential CFRG proves faster (120 / 252 / 279 ms against
    556 ms), up to about 30 sites used every day; HALP keeps the smaller login and faster verification and saves 11
    issuer round trips a year. The paper must show both ([docs/pq-claim.md](docs/pq-claim.md) §3).
- [x] **Decide: commit-and-prove on top of option A?** (record §16) Decided 2026-12-26: method A1 (committed-input
  Groth16, Crescent style; `docs/leg-c-decision.md`), built on branch `a1-migration` (`docs/a1-migration.md`,
  record §18). Leg C is removed, `ms` is uniform mod q (Grover about 2^127 per holder for new secrets). No Rust
  prover was needed (snarkjs). Measured numbers: `docs/a1-migration.md` §4. Still not faster than CFRG at small N.
- [ ] **Plan Phase 7: hiding proof and simulator test** (1–2 weeks). See §3.
- [x] **FAB measured** (2026-12-28, [docs/fab-comparison.md](docs/fab-comparison.md)): same job and stack, HALP proves 1.9×
  faster, FAB verifies 6.8× faster and sends 5× less.
- [x] **zk-promises measured** (2026-12-29, [docs/zk-promises-comparison.md](docs/zk-promises-comparison.md)): a different job;
  with the same prover HALP's SNARK is 12–21× faster, zk-promises verifies faster and sends less.
- [ ] **Tell the zk-promises authors** what their code does not enforce, on GitHub and in the
  Zenodo archive (same document, §5) before the paper mentions it.
- [ ] **Tell the FAB authors** about the two errors in their code (same document, §4) before the paper mentions them.
- [ ] **Comparison table** (Table I): EL PASSO (a reviewer asked for it), FAB, ShadowPath, NACRE, zk-promises,
  SNARKBlock, BLAC, CFRG pseudonyms, Crescent, Longfellow, zkLogin, World ID, Self, Privado ID.
- [ ] **Related-work study:** verify the cells marked [check] (study §12.3) against the papers.
- [ ] **Move the prose from BN254 to BLS12-381.** The sentences to change are listed in
  [docs/implementation-record.md](docs/implementation-record.md) §13.6 (generator lines 221, 289, 322, 333, 343,
  354, 363–373, 383 and the `tab:pic-comparison` caption).
- [ ] **Rerun all benchmarks on one day**, on an idle machine, one after another (plan Phase 11). Do not mix
  runs from different days in one table.
- [ ] **Limitations, said plainly:**
  - soundness is not quantum-safe (pairings);
  - the key is a dev key until the ceremony;
  - a full-size `ms` gives about 2^127 per target against Grover, 2^112 for one of 2^30 (state the multi-target
    bound); secrets stored under the old 128-bit rule keep about 2^64 until re-issued;
  - the D-link's soundness rests on the website's δ1 being the real one (pinned with `VK_SHA256_D1`);
  - Poseidon has no published quantum analysis (it is an assumption).
- [ ] **Fix the wrong references** in the latest draft (`~/Downloads/HALP_SP (2).pdf`):
  - [19] Coconut omits Sarah Meiklejohn;
  - [32] Twisted Edwards omits Whitehat, Daza and Muñoz-Tapia;
  - [21] Transparency Overlays is CCS 2016, not 2014;
  - the introduction names Chase–Ganesh–Mohassel but cites [4], and describes a per-bit proof HALP does not use;
  - 15 references could not be matched online and need checking by hand: 4, 7–11, 14, 26–28, 30, 36–39.
- [ ] **Submission rules:** USENIX LaTeX template (the draft uses the NDSS template), 13 pages of body text,
  the mandatory AI-usage statement, no simultaneous submission.
- [ ] **Artifact package** by 2027-01-29: code, the benchmark scripts and how to run them.

---

## 3. Plan phases not started ([docs/pq-migration-plan.md](docs/pq-migration-plan.md) §2–§3)

Phases 0–4 are done (Phase 4: 2026-12-23).

| Phase | What | Needs | Effort | Status |
|---|---|---|---|---|
| 4 | Crossover benchmark `bench-nym.mjs`: CFRG pseudonyms vs HALP for N = 1, 10, 100, 1000 contexts; median, p95, size; a column that names library-bound costs | 3 | 2–3 days | [x] |
| 5 | HALP issuance on Blind BBS with a raw committed `ms` | 2 | 1 week | [ ] |
| 6 | Leg A as a standard CFRG proof; orchestrator v3; the D-link (Leg C removed 2026-12-26) | 1, 5 | 1.5–2 weeks | [ ] |
| 7 | `docs/pq-hiding-proof.md` (hybrid argument against an unbounded adversary) + `test/hvzk-simulator.test.ts` | 1; Leg A part needs 6 | 1–2 weeks | [ ] |
| 8 | Remove BBS+ (`bbs-noble.ts`), move curve helpers to `bls-curve.ts`, update benches and docs | 6 | 2–3 days | [ ] |
| 9 | Multi-party ceremony: HALP's own BLS12-381 Powers of Tau + phase 2 on the A1 circuit; it must output δ1; new `VK_SHA256_D1` | 1 | 2–3 days + people | [ ] |
| 10 | Stage 5 issuance + **Stage 6 login over HTTP** (§4) | 6, 8 | 2–3 weeks | [ ] |
| 11 | Final benchmarks, paper tables (with your OK), final docs | 4, 9, 10 | 3–4 days | [ ] |
| 12 | *(optional)* zk-promises enrolment | 10 | — | [ ] |

Notes:

- Phase 7 without Phase 6: write the Leg A part for the current BBS+ proof instead of the CFRG proof.
- Phase 9 needs a new key, and a new key means a new pin everywhere (overview §3, README, paper).

---

## 4. Stage 6: login over HTTP (plan Phase 10, overview §10)

- [ ] **Issuer** `/credentials/request` + `/approve`: accept `BlindCommitMsg`, return `PartialSigMsg`; call
  `issuancePolicy().recordIssued` and `recordRevoked` (R-2); persist the request queue (`openLog`); issuer key
  from configuration outside development.
- [ ] **Wallet** `/request-credential`: `holderCommit`, keep the blind, then unblind, verify and store.
- [ ] **Wallet** `/authenticate` (no registry request any more):
  - takes the **verifier URL**, not a domain, and derives the domain with `loginDomain` (refuse on
    `DomainMismatchError`, G-12);
  - **proves Groth16 only through `openPinnedProver`** (G-15). Never call `snarkjs.groth16.prove` directly;
- [ ] **Verifier** `/proof/verify/hybrid`: `verifyLoginRequest(body, {purpose: 'login', …})`, feed the IDS on
  failure, `sessionTracker.recordSession`, `jwtManager.sign`; set `ISSUER_PUBLIC_KEYS`.
- [ ] **UIs:** the verifier UI's self-revoke form still sends the old `{nullifier, domain}` body, which is
  refused. (The registry page no longer has a register form.)
- [ ] **Tests:** the route tests' 501 assertions flip; a new `test/http-login.test.mjs` runs
  issue → login → ban → login refused across all four services; `bench-http.mjs` (loopback + WAN delay).

---

## 5. Design questions a reviewer will ask (from the 2026-12-23 review)

- [x] **Why prove "not banned" in the SNARK?** We no longer do: the verifier looks `Nf` up (ban model A).
- [ ] **Say the trade in the paper:** the verifier sees the ban list and decides; the SNARK proves nothing about
  bans. A banned holder can still produce a valid proof; the verifier refuses it.
- [ ] **The shared registry sees `(Nf, domainHash)` at every login, from the verifier.** Since ban model A it no
  longer sees the wallet's IP, but one registry for all domains can still match logins across sites by timing.
  Options: each verifier keeps its own list, or downloads it and looks up locally.
- [ ] **The per-session pseudonym `P` adds nothing while `Nf` is public**, and the IDS and session tracker key
  on `P`. Drop it or justify it.
- [x] **Is Leg C still needed?** No. Removed on 2026-12-26 by method A1: `ms` is a committed public input of the
  Groth16 proof, linked to Leg A by the D-link (`docs/a1-migration.md`). Say in the paper that this is the
  Crescent / zk-creds technique, not new (`docs/related-work-study.md`).
- [x] **The 128-bit `ms` caps the quantum claim** at about 2^64 per target (Grover). New secrets are full size since
  2026-12-26 (about 2^127). Still open: a re-issuance flow for secrets stored under the old rule.
- [ ] **The R-2 threshold OPRF is discrete-log based:** a quantum computer could recover `ms` for known
  identities.
- [ ] **No issuer-enforced revocation or expiry** of credentials.
- [ ] **wallet-service has `cors()` and no authentication:** any website open in the browser can read the
  stored credentials.
- [ ] **issuer `/pending` and `/reject` have no authentication.**

---

## 6. Smaller cleanups

From the port ([docs/implementation-record.md](docs/implementation-record.md) §13.7) and later:

- [x] **Two files a fresh clone needs** (record §15.4): `circuits/build/verification_key.sha256` and
  `setup-provenance.json` are now tracked (2026-12-23).
- [ ] **Keep `circuits/build/pot_bls12381_dev-only.ptau`** (56 MB, not in git). `export-keys` needs it to verify
  the committed dev key, and regenerating it would not match. Decide: Git LFS, or keep it as a local file
  until the ceremony replaces the key.
- [x] Old `paper/halp-eval-tables.tex` (wrong "single-threaded" label) replaced 2026-12-27 by `evaluation/results/tables/halp-eval-tables.tex`, which states the thread count per column.

- [ ] `registry-service/package.json` still lists circomlibjs and ffjavascript; nothing imports them.
- [ ] `circuits/scripts/trusted-setup.js` deletes the tracked empty `circuits/build/pot_0.ptau` at the end of a
  run (restore it from git after each run, or fix the script).
- [ ] `verifier-service/src/services/snark-verifier.ts` `parseProof` (demo stub) cuts coordinates to 64 hex
  digits; BLS12-381 needs 96. Nothing uses it today.
- [ ] `wallet-sdk/test/investigation/phase1-defects.mjs` loads the deleted `dist/babyjub-noble.js` and Leg C
  modules (historical script; delete or mark it).
- [x] Paper pipeline rebuilt for A1 (2026-12-27): `bench-pic.js` and `bench-emit-csv.mjs` removed, `gen-paper-tables.mjs` rewritten, `bench-scale.mjs` and `evaluation/{run-all.sh,plot_figures.py}` added.
- [ ] CFRG modules: SHA-256 suite only, not exported from `index.ts`, not benchmarked. Only the Blind BBS
  SHA-256 fixtures were fetched (not the -15 or per-verifier ones). The CFRG pseudonym draft is now -07; the
  baseline implements -05.
- [ ] A registry audit log written by the tree design is refused at start (its nullifiers no longer match). Move
  any old log aside and ban again.
- [x] `bench-emit-csv.mjs` (which called `groth16.prove` directly) is removed; every benchmark now proves through `openCommittedProver`.

---

## 7. Suggested order until the deadline

This is a suggestion; change it as you like.

| When | What |
|---|---|
| Dec 24 – Dec 31 | Ban model A and the Phase 4 benchmark are done. Merge the branch; regenerate the overview PDF |
| Jan 1 – Jan 8 | Plan Phase 7: definitions, hiding proof, simulator test (Leg A part for the current BBS+) |
| Jan 9 – Jan 15 | Rewrite the paper: headline, BLS12-381 prose, comparison table, limitations. Final benchmarks on one day |
| by Jan 19 | Register title + abstract |
| Jan 16 – Jan 26 | References, AI-usage statement, USENIX template, 13 pages. Submit |
| Jan 27 – Jan 29 | Artifact package |
| after the deadline | Plan Phases 5, 6, 8, 9, 10 (Stage 6), the design questions in §5 that are not answered, §6 cleanups |
