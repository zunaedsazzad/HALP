# HALP against FAB: results

2026-12-28. Plan: [fab-comparison-plan.md](fab-comparison-plan.md). FAB is Soler et al., "Federated Anonymous
Blocklisting Across Service Providers and Its Application to Group Messaging", IEEE OJCS 7, 2026; code
`github.com/SDABIS/mls_fab` at `52d4066`.

Every number is from one run of `evaluation/run-all.sh` (2026-12-28, i5-1235U laptop, one core unless said; tables in
`evaluation/results/tables/RESULTS.md`, figure `evaluation/results/figures/fig_fab`). HALP, CFRG and FAB ran one after
the other in that run. Marks: **[M]** measured, **[R]** read in the code or paper, **[A]** argued.

## 1. Result

- **Same job, same stack: HALP proves 1.9× faster. FAB verifies 6.8× faster and sends 5× less** [M].
- FAB's own Rust code proves in 527 ms, about as fast as HALP in JavaScript (546 ms), and verifies in 3 ms [M]. So
  "HALP is faster than FAB" is **not** a claim the paper can make without "on the same stack" and "proving".
- FAB pays one more proof for every trusted realm. HALP's cost is constant, but HALP has no such function.
- The published FAB code has two errors (§4). One lets a blocked user log in.

## 2. Same job: one site, no trusted realms (R = 0)

| | Code | Prove | Verify, with parsing | Issue | Login | Constraints | Proving key |
|---|---|---|---|---|---|---|---|
| **HALP** | JS + WASM | 546 ms | 96.8 ms | 122 ms | 1,136 B | 1,125 | 0.79 MB |
| **FAB, same stack** | JS + WASM | 1,029 ms | 14.3 ms | — | 224 B | 4,090 | 2.88 MB |
| FAB published | Rust | 527 ms | 3.07 ms | 0.85 ms | 496 B | 7,766 | 4.28 MB |
| FAB tuned | Rust | 489 ms | 2.03 ms | 0.83 ms | 224 B | 7,766 | 4.28 MB |
| FAB corrected | Rust | 473 ms | 2.02 ms | 0.83 ms | 224 B | 7,766 | 4.28 MB |
| CFRG msm, N = 1,000 | JS | 545 ms | 295 ms | 1,064 ms | 32,616 B | — | — |

Why [A]: FAB checks the issuer's signature inside the circuit, which makes the circuit larger and leaves the website
with one small proof. HALP keeps the credential outside the circuit (BBS+ and the D-link). That makes the circuit small,
and costs 656 + 128 B and most of the website's time (73 of 97 ms).

What HALP does in this row and FAB does not: it shows chosen attributes, and it binds the login to a fresh challenge.
FAB's public inputs have no challenge, so the same bytes are accepted again at the same realm [M: test `controls_*`].

"tuned" and "corrected" use the same circuit at R = 0; the 3 % between them is measurement noise. On 12 threads: HALP
216 ms, FAB published 175 ms, corrected 145 ms.

## 3. Trusted realms

| R | Prove, same stack | Prove, Rust published | Prove, Rust corrected | Verify, same stack | Verify, Rust published | Verify, Rust corrected | Login |
|---|---|---|---|---|---|---|---|
| 0 | 1.03 s | 0.53 s | 0.47 s | 14 ms | 3.1 ms | 2.0 ms | 224 B |
| 1 | 2.56 s | 0.87 s | 0.85 s | 30 ms | 6.0 ms | 3.7 ms | 416 B |
| 5 | 8.77 s | 2.26 s | 2.36 s | 60 ms | 18 ms | 6.1 ms | 1,184 B |
| 20 | 32.0 s | 7.45 s | 8.01 s | 144 ms | 61 ms | 15 ms | 4,064 B |
| 100 | — | 35.3 s | 38.3 s | — | 292 ms | 61 ms | 19,424 B |
| HALP, no trusted realms | 0.55 s | | | 97 ms | | | 1,136 B |

Lists of up to 2^20 entries. A FAB login costs more than a HALP login from these R on:

| | Same stack | Rust published | Rust corrected |
|---|---|---|---|
| Prove | always | R = 1 | R = 1 |
| Verify | R = 13 | R = 33 | not up to R = 100 |
| Size | R = 5 | R = 2 (uncompressed proofs) | R = 5 |

**Any text that uses these rows must say that HALP does not check bans at other sites.** The rows show what federated
bans cost in FAB, not that HALP does the same for less.

- **List capacity** [M]: one proof for one realm takes 284 ms at d = 10 and 558 ms at d = 30 (Rust corrected), 0.93 s and
  1.90 s on the same stack. Verify and size do not change.
- **Entries in the list** [M]: proving does not depend on them. But the published client fetches the whole state of each
  trusted realm [R], which is 167 KB at 1,024 entries and 2.6 MB at 16,384. A HALP wallet fetches nothing.

## 4. Errors in the published FAB code

Both were tested against the authors' unmodified crate (`evaluation/fab/native/tests/fab.rs`).

1. **The range check in the `block` circuit is not enforced** (`zkproofs/block.rs`, `is_odd`). The parity bits are free
   witnesses. Test `f1_published_blocked_user_logs_in`: a user who is blocked at a trusted realm makes a proof that the
   unmodified verifier accepts. The target realm's own list is not affected, because the realm checks it directly.
   - The fix adds 2,834 constraints per proof (3,906 → 6,740 at d = 20), 8 % more proving time there than published and
     15 % more than tuned.
   - It is an error of the code, not of the scheme: the paper's relation requires the check [R].
2. **The Merkle tree update ignores the right neighbour** (`merkle_tree.rs`, `recalculate_branches`). After 100 blocks 190 of
   200 honest users got a path that does not match the root, so they could not log in. The authors' benchmark uses
   an empty trusted list, which hides this.

**Not yet reported to the authors.** Tell them before a paper or a public repository mentions this.

## 5. How FAB was measured

| Variant | What it is |
|---|---|
| published | the authors' crate, unchanged; the few lines of login code of `fab_client` repeated in our harness |
| tuned | no constraint tracing, Poseidon constants computed once, prepared keys, one batched check, compressed proofs, `target-cpu=native` |
| corrected | tuned, plus the two fixes |
| same stack | the corrected relations in circom, proved by snarkjs, points decoded by noble, as in HALP |

Choices in the same-stack version favour FAB [M/R]: fewer constraints than the Rust circuits (4,090 against 7,766 and
5,703 against 6,740), full `--O2` simplification (HALP's circuit uses circom's default `--O1`), batched verification, and
hashing and path search not counted (0.2 ms or less per realm in Rust).

Checks before measuring [M]: 7 Rust tests and 8 circom tests. They cover values made in Rust accepted by the circom
version, every changed value refused, the forgery of §4 refused, and 566 values around the field order.

## 6. Limits

- 15 logins per point; 5 for R = 10 and 20; 2 for R = 100. Same stack only up to R = 20.
- The same-stack circuits are ours. The authors have not reviewed them.
- HALP was not measured in Rust, so the native comparison is missing on HALP's side.
- FAB's issuance has no same-stack figure; it is one hash and one Schnorr signature.
- The paper's Fig. 12 names no machine, so its absolute times cannot be compared. The shape agrees: linear in R, slowly
  growing with d, verify independent of d [R/M].

## 7. Sentence the paper may use

> On the same stack and for the same task, HALP proves a login 1.9 times faster than FAB (0.55 s against 1.03 s), because
> it keeps the credential outside the circuit, and it also discloses attributes. FAB's login is 5 times smaller and
> verifies 7 times faster, and FAB can also enforce bans of other sites, which HALP does not offer, at the price of one
> more proof per site.
