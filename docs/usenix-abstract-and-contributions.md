# HALP for USENIX: new abstract and contribution list (draft)

Written 2026-12-26. Untracked, not committed. It describes the **target system**:

- A1: `ms` as a committed Groth16 input, replacing Leg C;
- ban model A;
- a 255-bit `ms`;
- Leg A on CFRG Blind BBS.

Several parts are not built yet. §4 lists what each claim rests on today and what must be done before it may stay
in the paper. *Update 2026-12-26 (evening):* A1, ban model A and the full-size `ms` are now built on branch
`a1-migration` (not committed; `docs/a1-migration.md`); the † numbers below are replaced by measurements of that
code. Leg A on CFRG Blind BBS is still not built.

Marks, as in the other docs: **[M]** measured, **[R]** read in the code or a document, **[A]** argued,
**[N]** not checked. A † on a number meant it had to be rerun on the final code; since the A1 migration every
number in §1 is measured on the repository code [M]. Rerun once more if the code changes again.

---

## 1. Abstract (272 words)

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
> Sites can ban a pseudonym, and each login is bound to the site's origin and fresh challenge. We also show that
> the wallet must check its own proofs: pinning the verification key alone lets whoever supplies the proving key
> tag every login.
>
> Our prototype proves a login in 0.54 s on one laptop core. It verifies in 81 ms and sends 1.1 KB.
> Against an implementation of the CFRG draft configured for 1,000 sites, HALP proves about as fast, verifies
> about 3.6× faster and sends about 29× less data. Its cost does not depend on the number of sites.

### Where each number comes from

| Number | Source | Note |
|---|---|---|
All from one `bench-nym.mjs` run on 2026-12-26, one core, medians of 15 after one warm-up
(`scratch/a1-migration/after/bench/bench-nym/`; `docs/a1-migration.md` §4) [M].

| Number | Source | Note |
|---|---|---|
| 1,125 constraints | `circuits/build/halp-auth.r1cs`, checked by `test/circuit-bounds.test.mjs` [M] | Repo flags (`--O1`). 504 with `--O2` in the prototype; R1CS check of `--O2` not done [N] |
| 0.54 s prove | 544 ms [525–595] (fastest–slowest of 15), one core [M] | 215 ms with 12 snarkjs threads [M]. The prototype gave 540 ms |
| 81 ms verify | 80.6 ms [78.2–104.5], one core, parsing excluded [M] | 92.6 ms with parsing [M] |
| 1.1 KB | 1,136 B binary, 2,653 B as request JSON [M] | Compare binary with binary |
| CFRG at N = 1,000 | 548 ms prove, 294 ms verify, 32,616 B, same run [M] | Pippenger MSM copy, variable time (it flatters CFRG) |
| "about as fast" | 544 against 548 ms; HALP proves faster from N ≈ 991 [M] | At N = 3,000 / 5,000 CFRG proves in 1.39 / 2.08 s (scratch copy with the message cap raised) [M] |
| 3.6×, 29× | 294 / 80.6 = 3.65 and 32,616 / 1,136 = 28.7 [M] | Verify crossover N ≈ 90, size crossover N ≈ 14 (binary) [M] |

**Fair-comparison sentence the paper also needs** (from `docs/pq-claim.md` §3) [R]: the CFRG draft's protection
against a quantum adversary is information-theoretic, but only for N sites. HALP's is computational and covers any
number of sites. Neither dominates the other.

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
     origin. PRF-based pseudonyms per scope were proposed by Mayrhofer–Lehmann–shelat (arXiv 2510.05419); we
     cite them for the idea.

2. **HALP's design.**
   - A blind-issued BBS credential carries a secret `ms` that the issuer never sees.
   - At each login the wallet sends:
     - a BBS proof (selective disclosure, `ms` hidden);
     - a 1,125-constraint Groth16 proof that `Nf = Poseidon(ms, domainHash)`, with `ms` a committed public input;
     - one Schnorr equation that reuses the BBS proof's response for `ms`.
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
   - **Soundness and ban evasion (classical, at login time).** One credential gives one pseudonym per site, and
     proofs cannot be mixed and matched across logins.
   - **Privacy against a malicious proving key.**
     - Pinning the verification key and checking δ do not stop a proving key that tags every proof (tested on
       today's circuit and on the A1 prototype key).
     - Verifying each proof in the wallet does stop it, for about 11 ms.
     - For the committed-input link, δ1 must be pinned and checked against δ2. Otherwise a forged login evades a
       ban (tested).
     - We relate this to subversion-resistant SNARKs (Abdolmaleki et al. 2017; Fuchsbauer 2018).
   - **What we do not claim** (`docs/pq-claim.md` §2): everlasting unlinkability, post-quantum soundness,
     post-quantum bans, network-level unlinkability, and unlinkability at the same site.

4. **Implementation and evaluation.**
   - An open-source prototype: a TypeScript wallet SDK, the circuit, and the issuer and verifier services.
   - A head-to-head comparison with the CFRG draft from N = 1 to 5,000 sites, run in one harness: proving,
     verifying, login size and issuance. It includes per-day pseudonyms, which use up N quickly
     (12 sites × 365 days ≈ 4,400).
   - A design-space study of three ways to link the BBS proof to the SNARK, on the same machine, one core
     (`docs/leg-c-decision.md` §3):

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
| Cost in the abstract | 763 ms prove, 117 ms verify, 3.5 KiB | 0.54 s, 81 ms, 1.1 KB (one core, measured 2026-12-26) |
| Baseline | Table I of systems | The CFRG draft measured head-to-head, plus the design-space table |
| Not mentioned | Quantum adversaries | Covered, with what is not claimed |

---

## 4. What each claim rests on today

| Claim in §1–2 | Today | Needed before submission |
|---|---|---|
| Committed-input link, 1,125 constraints | **Built 2026-12-26** on branch `a1-migration`, not committed: δ1 in the key pin (`VK_SHA256_D1`), no `publicSignals` from the client; full suite and `e2e-halp.mjs` pass (`docs/a1-migration.md`) [M] | Commit and merge |
| 255-bit `ms` | **Built 2026-12-26:** new secrets uniform mod q; secrets stored under the 128-bit rule still log in [M] | Secrets minted under the 128-bit rule keep about 2^64 per holder until re-issued; say so in the paper. No re-issuance flow yet |
| "Standard BBS proof" | Leg A is still HALP's own BBS+ (`bbs-noble`) [R] | Plan Phases 5–6, or drop "standard" and say "BBS+" |
| Numbers in §1 | **Rerun 2026-12-26** with A1 in one harness, one core and 12 threads [M]. N = 3,000 and 5,000 again only in a scratch copy with `MAX_MESSAGES` raised (the repo keeps 1,024) [M] | Rerun if the code changes; decide whether to lift the repo cap so the paper's N > 1,024 numbers come from the repo |
| Unlinkability proof | Argued (`docs/pq-claim.md` §1; the Leg C term is removed there) [A] | Write the hiding proof (plan Phase 7) |
| Soundness of the link | Argued (`docs/leg-c-checks.md` §5) [A] | A written proof, e.g. in the algebraic group model; check the γ = 1 references [N] |
| Malicious proving key | G-15 tested on the A1 key in the repo: `test/zkey-query-tamper.test.mjs` shifts the L entry of an internal wire that depends on `ms` alone; the tampered keys pass the `VK_SHA256_D1` pin; without the self-check one holder gets the same tag at two domains, and the self-check of `openPinnedProver` (which `openCommittedProver` uses) refuses to return a proof [M] | Check whether the self-check idea is already known [N] |
| Bans | Built (ban model A) [M]. Classical only. A new credential gives new pseudonyms, limited by issuance policy (R-2 not built) [R] | State both limits in the paper |
| Login over HTTP | Not built: `/proof/verify/hybrid` and `/authenticate` return 501 (Stage 6) [R] | Build Stage 6, or say "SDK-level prototype" |
| Setup | Development key only [R] | Run the multi-party ceremony (plan Phase 9), or say "development key" |
| Related work | zk-creds, Crescent, U2SSO, FAB, EL PASSO, ShadowPath read [R] | Read NACRE in full [N]. Add EL PASSO to Table I (S&P reviewer A) |
| W3C VC Data Model v2.0 (old abstract) | Not checked [N] | Check before keeping it |

**Open design point.** The per-session pseudonym `P` adds nothing, because `Nf` already links logins at one site
(full review, 2026-12-23). Either drop it from the circuit or explain why it stays. The abstract above does not
mention it.
