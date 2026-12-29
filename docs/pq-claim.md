# What HALP claims against quantum adversaries (Phase 0 of the PQ change plan)

Status: **draft for review** (2026-12-09; updated 2026-12-26 for A1: Leg C removed, `ms` full size; and for daily
IDs, §1.1).

- Source analysis: [pq-feasibility-report.md](pq-feasibility-report.md).
- Plan: [pq-migration-plan.md](pq-migration-plan.md).

This file fixes the wording the paper may use. It is the reference for later phases. If code and this file
disagree, one of them is wrong.

## 1. The claim

> **HALP gives post-quantum *computational* cross-verifier unlinkability for an unlimited number of
> verifiers.** Every value a holder sends at login hides the master secret `ms` either perfectly or
> statistically, against an adversary with unlimited computing power. The only values that depend on `ms`
> are Poseidon outputs: the per-verifier nullifier `Nf = Poseidon(ms, domainHash)` and the
> per-session pseudonym `P = Poseidon(ms, nonce, domainHash)`. Linking one holder's sessions across verifiers
> therefore needs a Poseidon preimage (or a distinguisher for Poseidon as a PRF keyed by `ms`). Since
> 2026-12-26 a new `ms` is uniform mod q (255 bits), so Grover's search costs about 2^127 Poseidon
> evaluations per targeted holder. A secret stored under the old 128-bit rule (2026-08 → 2026-12-26) keeps
> about 2^64 (NIST category 1, like AES-128 key search) until the holder is re-issued with a new secret.

Conditions the claim depends on:

1. **Per-target security.** An adversary who wants *any one* of T holders in one domain needs about
   √(q / T) evaluations for full-size secrets; with T = 2^30 that is about 2^112. For secrets stored under the
   old 128-bit rule it is √(2^128 / T), about 2^49 for T = 2^30. State it this way. Do not state "2^127 for
   every holder at once".
2. **Statistical terms.** Since A1 (2026-12-26) no login value is a masked integer: Leg C and its responses
   `z_i` are gone, and with them the term of about Q·2^-103 over Q logins (λs = 106; Q·2^-102 at λs = 105,
   Q·2^-85 at λs = 88). Every value is either a uniform group element or scalar, or fixed by a verification
   equation (`docs/leg-c-checks.md` §5). Random scalars are drawn wide (48 bytes mod q), so "perfect" hiding is
   really statistical at about 2^-128.
3. **Well-formed proving key, and a proof that verifies.** Groth16 hides the witness perfectly, no matter
   who ran the setup, when (a) δ1 and δ2 are well-formed and (b) the proof verifies under the pinned
   verification key. (a) makes A and B uniform; (b) is what makes C a function of A, B and the public
   inputs. (a) alone is not enough (G-15, corrected 2026-12-23): a proving key with the pinned vk and a
   shifted L entry for `masterSecret` passes both key checks, and every proof it makes carries
   e(E, δ2)^ms, a static tag computable from public data (`wallet-sdk/test/zkey-query-tamper.test.mjs`).
   `openPinnedProver` (`vk-pin.ts`) checks (a) once and (b) for every proof, and never returns a proof that
   fails (b). Since A1 the SDK's only login prover is `openCommittedProver` (`groth16-committed.ts`), which
   adds: (c) two independent readers of the zkey give the same δ1, and (d) the vk **with δ1** matches the pin
   `VK_SHA256_D1`, with γ2 = g2, δ1 valid and tied to δ2 by `e(δ1, g2) = e(g1, δ2)`, and IC_ms ≠ 0. The
   website pins the same `VK_SHA256_D1` and runs the same key checks. `D = ms·IC_ms + v·δ1` is perfectly
   hiding for any δ1 ≠ 0, so for privacy (c)–(d) only add fail-closed checks; for soundness the website's δ1
   must be the real one (a website that took δ1' = IC_ms on trust accepts a ban-evading forgery;
   `test/committed-groth16.test.mjs`). The Stage 6 wallet-service must use `openCommittedProver`. The R-3
   ceremony is about soundness, not privacy; it must output δ1.
4. **Assumption on Poseidon.** There is no published quantum (or post-quantum algebraic) analysis of
   Poseidon over the BLS12-381 scalar field (width 3 and 4: `x5_255_3` and its width-4 sibling, from the
   reference generator; `docs/leg-b-curve-migration.md` §2) as a PRF or one-way function. Until the port of
   2026-12-17 it was circomlib's BN254 Poseidon (width 3 and 4); the assumption is the same for both.
   Grover is assumed to be the best attack. This is an assumption, not a theorem.

### 1.1 Daily IDs: unlinkability across days at one website

A website may use daily IDs instead of permanent ones ([daily-ids.md](daily-ids.md), built 2026-12-26):
`Nf_day = Poseidon(ms, contextHash)` with `contextHash = Poseidon(TAG_DAILY, domainHash, day)`. What may be said:

> **With daily IDs, HALP also gives post-quantum computational unlinkability of one holder's logins on different
> days at the same website.** One website on two days is, for the proof system, the same as two websites on one
> day: two different public numbers in the same hash. So the argument of §1 and its four conditions apply
> unchanged, and the number of days is not limited.

This is argued, not proved; it uses that `contextHash` never equals a `domainHash` or another `contextHash`
(daily-ids.md §3) and that the wallet follows its three rules: the day comes from its own clock, one website gets
one kind of ID, one login shows one ID.

It covers **the login data only**. It does **not** hide:

| Not hidden | Why |
|---|---|
| Logins on the same day | `Nf_day` is the same all day. That is its purpose |
| IP address, cookies, browser fingerprint, TLS metadata | Not part of the login. A website that keeps a cookie links the days without looking at the ID |
| Time and rhythm of the visits | The website sees when a login happens |
| Shown attributes | As linkable as their values. A shown name links all days |
| Two neighbouring days, within 5 minutes of midnight | An honest wallet accepts both days then (a login that is open at midnight must work), so a website can ask for both IDs in one session |
| Days, against someone who can set the wallet's clock | The wallet has no other source for the day |
| The two kinds of ID across two domains of one owner | The kind is stored per website; an owner of two domains can use a different kind at each and link them in one browser session. The same holds for any two domains it owns today |

A ban on a daily ID ends with the day. Daily IDs and lasting bans exclude each other: a value that lets the website
recognise a banned person tomorrow also links that person's days.

## 2. What HALP does NOT claim

| Not claimed | Why |
|---|---|
| **Everlasting** unlinkability | `Nf` values determine `ms` information-theoretically. For a 128-bit `ms` one `Nf` already does (a 128-bit input maps to a 255-bit output). For a full-size `ms`, one `Nf` leaves only a few candidates (for a random function from F_q to F_q, about two on average), and `Nf` at a second domain pins `ms` down with overwhelming probability [A]. An unbounded classical adversary finds `ms` by exhaustive search. The word "everlasting" must not be used for HALP. |
| Post-quantum **soundness** | A cryptographically relevant quantum computer (CRQC) recovers the BBS issuer key from its public key, the Groth16 trapdoor from the CRS, and the discrete log between IC_ms and δ1 (so it can open `D` to any `ms`). It can then forge credentials and logins. |
| Post-quantum **revocation** | A banned `Nf` is refused by the verifier's own ban list, but a CRQC can forge a Groth16 proof that carries a different `Nf`. "Revocable" holds only against classical adversaries **at login time**. |
| Unlinkability of **revealed attributes** | A revealed attribute is as linkable as its value. The claim covers only hidden attributes. |
| Network or timing unlinkability | IP addresses, timing and TLS metadata are out of scope. |
| Same-verifier unlinkability with **permanent** IDs | `Nf` is the same at one verifier by design. That is what makes banning possible. With daily IDs: only logins on different days are unlinkable (§1.1). |

## 3. How it compares with the CFRG baseline

| | HALP | CFRG BBS per-verifier pseudonyms (draft -05) |
|---|---|---|
| Hiding type with a CRQC | computational (Poseidon, Grover ≈ 2^127 per holder at full-size `ms`; ≈ 2^64 for a secret stored under the old 128-bit rule) | **information-theoretic** ("limited everlasting") |
| Number of verifiers covered | **unlimited** | **N** contexts per credential. With a CRQC, N pseudonyms of one Prover are perfectly unlinkable and N + 1 are linked with certainty; with N = 1, two contexts already link. §10.1 says both "unlinkable if N > M" and "not more than N" contexts; the second is exact (5.2) |
| Cost growth | constant in the number of verifiers | proof and issuance grow linearly with N: the proof is `8 + 272 + 32·(N + 1)` B when nothing else is hidden, plus the 48 B pseudonym; the commitment is `112 + 32·N` B. N is fixed at issuance (§7.1.1) and bound into the signature (§11.2) |
| Without a CRQC | DL and Poseidon | DL |

The paper must report both notions side by side. Neither scheme dominates the other: CFRG is stronger in kind
for few contexts, and HALP covers unlimited contexts at constant cost.

**With an ID per site and day** (§1.1), CFRG's N counts sites × days. Measured on one core on 2026-12-28, CFRG with MSM
(`evaluation/results/`, `cfrg-daily/` and `bench-nym/halp-one-core/`; the run of 2026-12-26 in [daily-ids.md](daily-ids.md)
§7.2 gave the same picture):

| | N | Prove | Verify | Login | Issuances a year |
|---|---|---|---|---|---|
| HALP, any number of sites and days | — | 550 ms | 81 ms | 1,136 B (JSON 2,653 B) | 1 |
| CFRG, one credential a year, 3 / 10 / 12 sites | 1,095 / 3,650 / 4,380 | 647 / 1,601 / 1,840 ms | 345 / 821 / 940 ms | 36 / 117 / 141 KB | 1 |
| CFRG, a new credential every month, 3 / 10 / 12 sites | 93 / 310 / 372 | 118 / 245 / 272 ms | 81 / 144 / 158 ms | 3.6 / 10.5 / 12.5 KB | 12 |

Sentence the paper may use:

> With one credential for a year of daily IDs at 10 sites, HALP proves 2.9 times faster than CFRG per-verifier
> pseudonyms and its login is about 100 times smaller. If the CFRG credential is re-issued every month, CFRG proves
> faster than HALP (2.2 times at 10 sites); it then needs 11 more issuer round trips a year, an issuer that is online
> every month, and a guess of the number of sites at each issuance, and its login is still 9 times larger.

Do not leave out the second half. Two more points belong next to it: a new budget of N needs new nym secrets, so permanent
pseudonyms at websites with accounts change at every re-issue unless they use a separate credential; and N has to cover
sites × days only for unlinkability against a **later quantum computer** (or unlimited computing power). Against today's
adversaries N = 1 is believed to be enough, and that login is cheaper than HALP's (54 ms, 648 B).

## 4. "Standard BBS credentials" — what may be said

After plan Phases 2–6:

- **Issuance** uses CFRG Blind BBS (draft -05, BLS12-381-SHA-256) with **one named extension:** `ms` is a raw
  committed *scalar*, not a hashed committed message. Per-verifier draft -05 §7.1.1 does the same
  with `prover_nyms`. No signer entropy is added to `ms`. Since `ms` is full size (2026-12-26), this extension
  may not be needed: `ms` could be an ordinary committed message whose scalar the wallet uses in `D` and in the
  circuit (to check in plan Phase 5).
- **Leg A** is a standard CFRG Blind-BBS proof. HALP's data is carried in the presentation header `ph`, and a
  plain CFRG verifier accepts Leg A.
- Leg B (Groth16 with `ms` as a committed public input) and the D-link are HALP-specific. (Leg C, the cross-group
  link, was removed on 2026-12-26.)

Until those phases are done, the code uses a HALP-specific BBS+ and this section does not apply.

## 5. Pinned draft versions

| Draft | Version read | Notes |
|---|---|---|
| `draft-irtf-cfrg-bbs-signatures` | **-15** (19 Nov 2026) | Its test vectors are marked "work in progress". See 5.1 |
| `draft-irtf-cfrg-bbs-blind-signatures` | **-05** (30 Oct 2026) | Still the latest on datatracker on 2026-12-09. `signer_blind` is defined (§1.4) but never used. Test vectors number the blind generators from J_0, §4.3.1 from J_1. Its proof vectors print wrong challenges. See 5.1 |
| `draft-irtf-cfrg-bbs-per-verifier-linkability` | **-05** (16 Nov 2026) | §5 and §8.3 disagree on whether `api_id` enters `OP` and `z`; follow §8 and the test vectors. It cites old BBS versions (-03, -07). Built in Phase 3; see 5.2 |

A newer version of any draft means re-reading these points and re-running the test vectors.

### 5.1 Draft issues found while implementing (Phase 2)

`src/bbs-cfrg.ts` and `src/bbs-cfrg-blind.ts` follow the draft text. Where the text and the vectors disagree,
or the text leaves a gap:

- **Blind -05 proof vectors (§10.1.5) print wrong challenges.**
  - For N = 0 (10.1.5.1–.8) the challenge leaves out the 8-octet N that §5.4 hashes.
  - For N > 0 (10.1.5.9–.11) the printed challenge cannot be reproduced.
  - Given the printed challenge, every other proof byte matches: Abar, Bbar, D, all responses, C_i and s^_i.
  - Upstream kept the text: issue #47 of `cfrg/draft-irtf-cfrg-bbs-blind-signatures` says "always incorporate
    N". The fixtures were regenerated on 2–5 Nov 2026, after -05.
  - The code follows §5.4. The corrected SHA-256 fixtures at upstream commit `56e54dd` (fetched with your OK
    on 2026-12-09, kept verbatim in `wallet-sdk/test/vectors/cfrg-blind-fixtures-56e54dd/`) match it byte for
    byte: all eleven proofs, with every traced value (C~_i, T1, T2, the challenge), N > 0 included. Their
    generators, commitments and signatures are identical to -05.
- Blind -05 §10.1.5.8 reprints the proof of 10.1.5.5, with no trace and no blind disclosures.
- Blind -05 still calls the older BBS core API: ProofInit takes the random scalars, ProofFinalize takes e,
  and calculate_domain takes Q_1 apart. The math is that of -15, and the code passes the same values to the
  -15 functions.
- Blind -05's mocked random scalars use the BBS `api_id` in their DSTs
  (`…H2G_HM2S_COMMIT_MOCK_RANDOM_SCALARS_DST_`, `…H2G_HM2S_PROOF_MOCK_RANDOM_SCALARS_DST_`), not the blind one.
- Blind -05 does not range-check RAW messages, and does not check that BlindSign's M = (length − 112)/32 is a
  whole number. The code refuses a RAW value ≥ r and any other commitment length.
- Blind -05 Appendix A says the -04 vectors were "not independently verified yet".
- BBS -15: the KeyGen vector uses `key_dst = api_id ‖ "KEYGEN_DST_"`, while the default is
  `ciphersuite_id ‖ "KEYGEN_DST_"`. The code keeps the default, and the test passes the vector's DST.
- BBS -15: the D.2.2.1 trace prints an empty T.
- noble 2.0.1 (not a draft issue): `Point.fromBytes` accepts a non-canonical x + p encoding. The code
  re-encodes every decoded point and refuses any that differs.

### 5.2 Per-verifier -05 issues found while implementing (Phase 3)

`src/bbs-pseudonym.ts` matches every §13.1 vector byte for byte: generators, 4 commitments, 7 signatures,
16 proofs, N = 1 and N = 10. Where the text and the vectors disagree, or the text leaves a gap:

- **§7.1.2 BlindSignWithNym creates one blind generator too many.**
  - It computes `M = (length − 80)/32`. That is already the commitment's generator count: Q_2 plus one J per
    committed scalar.
  - It then creates `M + 1` generators. With that count, Blind's `deserialize_and_validate_commit` refuses
    every commitment, and `blind_generators[-1]` (where the signer entropy goes) belongs to no committed scalar.
  - The printed B values and signatures use the Blind count: the entropy goes on the J of the last prover nym.
    The test shows the literal count is refused and gives another B.
- **§5 vs §8.3 DSTs.** §5 writes `hash_to_curve_g1(context_id)` and `hash_to_scalar(context_id)` with no DST;
  §8.3 uses `api_id` and `api_id ‖ "VECT_NYM_SECRETS"`. Only §8.3's DSTs reproduce the printed pseudonyms.
- **§10.1 is off by one against itself.** It says "if N > M the pseudonyms will be unlinkable" (M pseudonyms
  pooled by colluding verifiers), then, "in other words", unlinkability holds while the Prover uses "not more
  than N" contexts.
  - The second statement is exact. With discrete logs, k pseudonyms give k values of a polynomial of degree
    N − 1 whose coefficients are uniform.
  - For k ≤ N those values are uniform (the Vandermonde map is a bijection), so they look exactly like k
    different Provers. The (N+1)-th value is predicted by the first N.
  - So with N = 1, two contexts already link. `test/bbs-pseudonym.test.ts` Group 10 checks this for
    N = 1, 3 and 10.
- **§8.2** takes its pseudonym "as outputted by the CalculatePseudonym operation", which is not defined. The
  code defines `calculatePseudonym` from §8.3.1.
- **§7.1.3 typos:** step 6 copies `prover_nym` (meaning `prover_nyms`), the steps restart at 7 after 10, and
  the operation is shown returning `nym_secret` but outputs `nym_secrets`.
- **§13.1.2** prints the blind generators as "Q1" and J_0..J_5 (Q_2 and J_1..J_6 in the text), as Blind -05 does.
- **Mocked-scalar DSTs** use the BBS `api_id` (`…H2G_HM2S_COMMIT_MOCK_…`, `…H2G_HM2S_PROOF_MOCK_…`), not the
  pseudonym one, as in Blind -05.
- **Missing checks.** The code refuses these; the draft does not:
  - N < 1 outside verification (the draft checks N ≥ 1 only in §8.2);
  - an empty commitment at BlindSignWithNym (the default!), which puts the signer entropy on Q_2;
  - a `length_nym_vector` above the number of committed scalars;
  - `signer_nym_entropy = 0`;
  - an empty `context_id`;
  - a pseudonym equal to BP1 (§4.3 excludes it; the procedures check only the identity).

## 6. Baseline frozen for before/after comparisons

Run of 2026-12-09, sequential, on an i5-1235U (12 threads), node 22.22.1, snarkjs 0.7.6, Leg C
`{t:128, λc:16, λs:88, R:8}`. The output is copied to `scratch/bench-baseline-2026-12-09/`.

| | Prove | Verify | Size |
|---|---|---|---|
| Legs A + C | 114.2 ms | 99.4 ms | 656 + 1,552 B |
| Leg B (witness + Groth16) | 56.6 + 620.1 ms | 11.2 ms | 1,387 B (JSON) |
| **Total** | **791.0 ms** | **110.7 ms** | **3,595 B** |

**After the BLS12-381 port (2026-12-17).** The baseline above stays frozen. Leg B moved to BLS12-381, so a
before/after comparison of later phases must use the same-day pair below, `RUNS=5`, Leg C at the Phase 1
parameters (λs = 105 on BN254, 106 on Jubjub). Files: `scratch/bench-bn254-baseline-2026-12-17/` and
`scratch/bench-bls12381-2026-12-17/` (`bench-results.json`).

| | BN254 (rerun) | BLS12-381 |
|---|---|---|
| Legs A + C prove / verify | 109.1 / 104.1 ms | 106.5 / 100.0 ms |
| Leg B witness + Groth16 prove | 55.8 + 615.0 ms | 62.1 + 878.3 ms |
| Leg B verify | 11.1 ms | 11.9 ms |
| Sizes: Leg A + Leg C, Leg B (JSON) | 656 + 1,568 B, 1,384 B | 656 + 1,568 B, 1,695 B |
| **Total** | **779.9 ms / 115.3 ms / 3,608 B** | **1,046.8 ms / 111.8 ms / 3,919 B** |

The privacy claim does not depend on the curve and is unchanged.
