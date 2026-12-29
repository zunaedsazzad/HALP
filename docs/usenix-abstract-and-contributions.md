# HALP for USENIX: new abstract and contribution list (draft)

Written 2026-12-26; daily IDs added the same day. It describes the **target system**:

- A1: `ms` as a committed Groth16 input, replacing Leg C;
- ban model A;
- a 255-bit `ms`;
- daily IDs as an option per website;
- Leg A on CFRG Blind BBS.

Several parts are not built yet. §4 lists what each claim rests on today and what must be done before it may stay
in the paper. *Update 2026-12-26 (evening):* A1, ban model A and the full-size `ms` are now built on branch
`a1-migration` (committed as `bb3063f`; `docs/a1-migration.md`), and daily IDs on branch `daily-ids` (`a3ac1bb`;
`docs/daily-ids.md`); the † numbers below are replaced by measurements of that
code. Leg A on CFRG Blind BBS is still not built.

Marks, as in the other docs: **[M]** measured, **[R]** read in the code or a document, **[A]** argued,
**[N]** not checked. A † on a number meant it had to be rerun on the final code; since the A1 migration every
number in §1 is measured on the repository code [M]. Rerun once more if the code changes again.

---

## 1. Abstract (325 words)

> Anonymous credentials based on BBS signatures are being standardized for digital identity wallets, together
> with per-verifier pseudonyms: a site recognizes a returning user, but two sites cannot tell that they serve the
> same user. In the current CFRG draft, an adversary who records logins today and later has a quantum computer
> links a user's pseudonyms once the user has visited more than N sites. N is fixed when the credential is
> issued, and the proof grows linearly with it.
>
> We present HALP, a login protocol for blind-issued BBS credentials whose pseudonyms stay unlinkable across any
> number of sites against such an adversary, assuming no quantum attack on the Poseidon hash beats generic
> search. Each login combines a standard BBS proof with a small Groth16 proof (1,125 constraints) that derives
> the site's pseudonym from a 255-bit secret held in the credential. Building on zk-creds and Crescent, the two
> proofs are linked through a committed input of the Groth16 proof. Everything the user sends hides the secret
> perfectly or statistically, except the pseudonyms themselves.
>
> Sites can ban a pseudonym, and each login is bound to the site's origin and fresh challenge. A site can
> instead ask for a pseudonym that changes every day and does not link visits across days; a ban then lasts one
> day. We also show that the wallet must check its own proofs: pinning the verification key alone lets whoever
> supplies the proving key tag every login.
>
> Our prototype proves a login in 0.55 s on one laptop core. It verifies in 86 ms and sends 1.1 KB.
> Against an implementation of the CFRG draft configured for 1,000 sites, HALP proves about as fast, verifies
> about 3.4× faster and sends about 29× less data. Its cost does not depend on the number of sites or days. For
> daily pseudonyms at ten sites, HALP proves 2.9× faster than the draft with a yearly credential, but 2.2×
> slower than the draft with a monthly one.

### Where each number comes from

All from one run of the whole evaluation on 2026-12-28 (`evaluation/run-all.sh` → `evaluation/results/`, tables in
`evaluation/results/tables/RESULTS.md`), one core, medians of 15 after one warm-up [M]. The earlier runs of 2026-12-26
were removed; they are in git at `a3ac1bb`.

| Number | Source | Note |
|---|---|---|
| 1,125 constraints | `circuits/build/halp-auth.r1cs`, checked by `test/circuit-bounds.test.mjs` [M] | Repo flags (`--O1`). 504 with `--O2` in the prototype; R1CS check of `--O2` not done [N] |
| 0.55 s prove | 546 ms [529–564] (p05–p95 of 15), one core [M] | 216 ms with 12 snarkjs threads [M] |
| 86 ms verify | 85.8 ms [78.6–93.2], one core, parsing excluded [M] | 10.6 ms more to parse. The website's checks alone, 50 times: 77.6 ms [76.2–83.5] (`verifier-1core/`) [M] |
| 1.1 KB | 1,136 B binary, 2,653 B as request JSON [M] | Compare binary with binary |
| CFRG at N = 1,000 | 545 ms prove, 295 ms verify, 32,616 B, same run [M] | Pippenger MSM copy, variable time (it flatters CFRG) |
| "about as fast" | 546 against 545 ms; HALP proves faster from N ≈ 1,003 [M] | At N = 3,000 / 5,000 CFRG proves in 1.39 / 2.03 s (`cfrg-large/`, our message cap lifted in a temporary copy) [M] |
| 3.4×, 29× | 295 / 85.8 = 3.44 and 32,616 / 1,136 = 28.7 [M] | Verify crossover N ≈ 107, size crossover N ≈ 14 (binary) [M] |
| 2.9× (one-year credential, 10 sites) | CFRG at N = 10 × 365 = 3,650: 1,601 ms; HALP daily login: 550 ms [M] | 1.2× at 3 sites, 3.3× at 12. HALP's permanent login in the same runs: 546 ms |
| 2.2× the other way (monthly credential, 10 sites) | CFRG at N = 10 × 31 = 310: 245 ms; HALP 550 ms [M] | 4.7× at 3 sites, 2.0× at 12. CFRG stays faster up to about 32 sites used every day (1,003 / 31) [A]. HALP's login is still 9× smaller at 10 sites (10,536 / 1,136) [M] |

**Fair-comparison sentence the paper also needs** (from `docs/pq-claim.md` §3) [R]: the CFRG draft's protection
against a quantum adversary is information-theoretic, but only for N sites. HALP's is computational and covers any
number of sites. Neither dominates the other. N matters only against that later quantum adversary: against today's, N = 1 is
believed to be enough (DDH) [A], and that login is cheaper than HALP's (54 ms, 648 B) [M].

**Do not drop the monthly re-issue sentence.** Without it the daily-pseudonym comparison is misleading, and a reviewer will
ask for it.

---

## 2. Contributions (never "first" or "only")

1. **The gap in standard per-verifier pseudonyms.**
   - We analyse the CFRG BBS per-verifier pseudonym draft (-05) against an adversary who records logins now and
     links them later with a quantum computer.
   - Its pseudonyms are unlinkable for at most N sites, with N fixed at issuance: N + 1 sites link with
     certainty. The proof is `8 + 272 + 32·(N + 1)` B when nothing else is hidden.
   - We implement the drafts (BBS -15, Blind BBS -05, per-verifier -05) and check them against their test vectors.
     We report the issues we found:
     - an off-by-one in §10.1;
     - one blind generator too many in §7.1.2;
     - wrong Blind -05 proof vectors upstream (`docs/pq-claim.md` §5).
   - We state the requirements a fix must meet: no site limit, constant cost, bans, and binding to the site's
     origin. PRF pseudonyms from a seed in the credential are not ours: PRF tags from a credential seed appear in
     "How to Win the Clone Wars" (CCS 2006, a DL-based PRF); Baum et al. (Cryptographers' Feedback on the EUDI ARF,
     June 2024, §3.3) propose `P = F(s, R)` with a hidden PRF seed; Mayrhofer–Lehmann–shelat (arXiv 2510.05419)
     sketch it with HMAC and warn that DL pseudonyms are quantum-linkable. We cite all three.

2. **HALP's design.**
   - A blind-issued BBS credential carries a secret `ms` that the issuer never sees.
   - At each login the wallet sends:
     - a BBS proof (selective disclosure, `ms` hidden);
     - a 1,125-constraint Groth16 proof that `Nf = Poseidon(ms, domainHash)`, with `ms` a committed public input;
     - one Schnorr equation that reuses the BBS proof's response for `ms`.
   - A site chooses permanent pseudonyms (accounts, lasting bans) or daily ones:
     `Nf_day = Poseidon(ms, Poseidon(TAG, domainHash, day))`. Circuit, keys and login size are the same. The wallet takes the
     day from its own clock and gives one site only one kind, so a site cannot ask for another day's or the permanent
     pseudonym. Pseudonyms per scope are not our idea (Baum et al. 2024, §3.3; arXiv 2510.05419).
   - One Fiat–Shamir transcript binds the site's challenge, the site's origin and the session nonce.
   - The link is the committed-input technique of zk-creds and Crescent, applied to a BBS hidden message. We do
     not claim it.
   - The cost is constant in the number of sites, needs no per-site setup, and allows any `ms` below the group
     order.

3. **Security analysis.**
   - **Unlinkability across sites against a quantum adversary (computational).** Every value sent at login hides
     `ms` perfectly or statistically against an unbounded adversary. Only Poseidon outputs depend on `ms`. With a
     255-bit `ms`, a quantum search costs about 2^127 Poseidon evaluations per targeted holder, or about 2^112
     for one of 2^30 holders.
   - **Unlinkability across days at one site, with daily pseudonyms.** The same argument, with the day in the hash
     input. It covers the login data only, not IP address, cookies, timing or shown attributes, and not two neighbouring
     days within five minutes of midnight (`docs/pq-claim.md` §1.1).
   - **Soundness and ban evasion (classical, at login time).** One credential gives one pseudonym per site (per site and
     day with daily pseudonyms), and
     proofs cannot be mixed and matched across logins.
   - **Privacy against a malicious proving key.**
     - Pinning the verification key and checking δ do not stop a proving key that tags every proof (tested on
       today's circuit and on the A1 prototype key).
     - Verifying each proof in the wallet does stop it, for about 11 ms.
     - For the committed-input link, δ1 must be pinned and checked against δ2. Otherwise a forged login evades a
       ban (tested).
     - We relate this to subversion-resistant SNARKs (Abdolmaleki et al. 2017; Fuchsbauer 2018).
   - **What we do not claim** (`docs/pq-claim.md` §2): everlasting unlinkability, post-quantum soundness,
     post-quantum bans, network-level unlinkability, and unlinkability
     at the same site with permanent pseudonyms, or within one day with daily ones.

4. **Implementation and evaluation.**
   - An open-source prototype: a TypeScript wallet SDK, the circuit, and the issuer and verifier services.
   - A head-to-head comparison with the CFRG draft from N = 1 to 5,000 sites, run in one harness: proving,
     verifying, login size and issuance.
   - Daily pseudonyms, where N counts sites × days, against both ways to run the draft (one core, prove time):

     | | 3 sites | 10 sites | 12 sites | Issuances a year |
     |---|---|---|---|---|
     | HALP | 550 ms | 550 ms | 550 ms | 1 |
     | CFRG, one credential a year | 647 ms | 1,601 ms | 1,840 ms | 1 |
     | CFRG, new credential every month | 118 ms | 245 ms | 272 ms | 12 |

     So HALP's advantage is constant cost, small logins, and no monthly issuer contact, not always faster proving.
   - A design-space study of three ways to link the BBS proof to the SNARK, on the same machine, one core
     (`docs/leg-c-decision.md` §3; measured 2026-12-26, raw files removed 2026-12-27 and kept in git at `a3ac1bb`; Leg C
     cannot be rerun because its code is gone):

     | Link | Wallet | Website | Login | Circuit | Largest `ms` |
     |---|---|---|---|---|---|
     | Cross-group equality proof (our earlier design) | 1,701 ms | 108 ms | 2,640 B | 7,288 | 128 bits |
     | Same, 2 rounds of 64-bit challenges | 1,673 ms | 93 ms | 1,584 B | 7,288 | 128 bits |
     | Committed input (final design) | 540 ms | 81 ms | 1,136 B | 1,125 | 255 bits |

   - This keeps the Leg C work in the paper as a measured alternative and as the reason for the final design.

---

## 3. Old draft against new draft

The old draft is `~/Downloads/HALP_SP (2).pdf` (2026-11-20), the version S&P rejected.

| Old contribution | What happens to it |
|---|---|
| 1. BBS+ and Groth16 under one Fiat–Shamir challenge, linked by a cross-group equality proof [5] | The transcript stays. The cross-group proof is replaced by the committed-input link (new 2), and the old link becomes a row in the design-space study (new 4) |
| 2. Revocation with domain-scoped Poseidon nullifiers and an Indexed Merkle Tree | The tree went with ban model A (`docs/implementation-record.md` §17): the verifier looks `Nf` up. Bans become part of new 2 and 3 |
| 3. Anonymous (blind) issuance with a fresh Baby Jubjub commitment at login | Blind issuance stays, on CFRG Blind BBS (plan Phase 5). The Jubjub commitment goes |
| 4. Analysis of the bounded-response construction | Dropped. Our own audit found the construction alone is only about 2^-8 sound; the circuit's range check made it sound (G-7) |
| (none) | New 1: the gap in the CFRG draft, measured |
| (none) | New 3: the quantum claim, the malicious-key result and the δ1 pin |

| | Old draft | New draft |
|---|---|---|
| Main claim | Cross-domain unlinkability with bans; the cross-group link "makes the protocol practical" | Unlinkability across any number of sites against a quantum adversary, for standard BBS credentials |
| Curves | BBS+ on BLS12-381, Groth16 on BN254 | Both on BLS12-381 |
| Cost in the abstract | 763 ms prove, 117 ms verify, 3.5 KiB | 0.55 s, 86 ms, 1.1 KB (one core, measured 2026-12-28) |
| Baseline | Table I of systems | The CFRG draft measured head-to-head, plus the design-space table |
| Not mentioned | Quantum adversaries | Covered, with what is not claimed |

---

## 4. What each claim rests on today

| Claim in §1–2 | Today | Needed before submission |
|---|---|---|
| Committed-input link, 1,125 constraints | **Built 2026-12-26** on branch `a1-migration`, committed as `bb3063f`: δ1 in the key pin (`VK_SHA256_D1`), no `publicSignals` from the client; full suite and `e2e-halp.mjs` pass (`docs/a1-migration.md`) [M] | Merge to `main` |
| 255-bit `ms` | **Built 2026-12-26:** new secrets uniform mod q; secrets stored under the 128-bit rule still log in [M] | Secrets minted under the 128-bit rule keep about 2^64 per holder until re-issued; say so in the paper. No re-issuance flow yet |
| "Standard BBS proof" | Leg A is still HALP's own BBS+ (`bbs-noble`) [R] | Plan Phases 5–6, or drop "standard" and say "BBS+" |
| Numbers in §1 | **Rerun 2026-12-28** (with FAB, `docs/fab-comparison.md`): the whole evaluation in one run (`evaluation/run-all.sh`), after the full test suite passed [M]. N above 1,024 with `CFRG_MAX_MESSAGES=8192` in a temporary copy (the repo keeps 1,024) [M] | Rerun if the code changes; decide whether to lift the repo cap so the paper's N > 1,024 numbers come from the repo |
| Daily pseudonyms | **Built 2026-12-26** on branch `daily-ids` (`a3ac1bb`): SDK, `e2e-halp.mjs`, verifier; each safety rule tested with a positive control (`docs/daily-ids.md`) [M] | Merge to `main`. Login over HTTP: see below |
| Unlinkability across days | Argued (`docs/pq-claim.md` §1.1) [A] | Cover it in the hiding proof (plan Phase 7) |
| Unlinkability proof | Argued (`docs/pq-claim.md` §1; the Leg C term is removed there) [A] | Write the hiding proof (plan Phase 7) |
| Soundness of the link | Argued (`docs/leg-c-checks.md` §5) [A] | A written proof, e.g. in the algebraic group model; check the γ = 1 references [N] |
| Malicious proving key | G-15 tested on the A1 key in the repo: `test/zkey-query-tamper.test.mjs` shifts the L entry of an internal wire that depends on `ms` alone; the tampered keys pass the `VK_SHA256_D1` pin; without the self-check one holder gets the same tag at two domains, and the self-check of `openPinnedProver` (which `openCommittedProver` uses) refuses to return a proof [M] | Check whether the self-check idea is already known [N] |
| Bans | Built (ban model A) [M]. Classical only. A new credential gives new pseudonyms, limited by issuance policy (R-2 not built) [R] | State both limits in the paper |
| Login over HTTP | Not built: `/proof/verify/hybrid` and `/authenticate` return 501 (Stage 6) [R] | Build Stage 6, or say "SDK-level prototype" |
| Setup | Development key only [R] | Run the multi-party ceremony (plan Phase 9), or say "development key" |
| Related work | zk-creds, Crescent, U2SSO, FAB, EL PASSO, ShadowPath, zk-promises read [R]; FAB and zk-promises measured (`docs/fab-comparison.md`, `docs/zk-promises-comparison.md`) [M]. Privacy against a later quantum computer does not set HALP apart from zk-promises [A] | Read NACRE in full [N]. Add EL PASSO to Table I (S&P reviewer A) |
| W3C VC Data Model v2.0 (old abstract) | Not checked [N] | Check before keeping it |

**Open design point.** The per-session pseudonym `P` adds nothing, because `Nf` already links logins at one site
(full review, 2026-12-23). Either drop it from the circuit or explain why it stays. The abstract above does not
mention it.
