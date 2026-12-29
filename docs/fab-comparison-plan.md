# Plan: performance comparison of HALP and FAB

2026-12-28. Status: **done the same day; results in [fab-comparison.md](fab-comparison.md).** The text below is the plan
as agreed, unchanged.

FAB is Soler et al., "Federated Anonymous Blocklisting Across Service Providers and Its Application to Group
Messaging", IEEE OJCS 7, 2026, doi 10.1109/OJCS.2026.3685417. Code: `github.com/SDABIS/mls_fab`, read at commit
`52d4066`.

Marks: **[M]** measured, **[P]** from the FAB paper, **[R]** read in the FAB code, **[A]** argued or estimated,
**[N]** not checked. HALP and CFRG numbers are from `evaluation/results/tables/RESULTS.md` (2026-12-27, one core).

## 1. What the comparison will answer

1. What does one login cost in HALP and in FAB when both do the same job (one website, no trusted realms)?
2. How does FAB's cost grow with its two parameters, and where does it pass HALP's constant cost?
3. How much of the difference is the design, and how much is only Rust against JavaScript?

For CFRG the growing parameter was `N` (contexts per credential). FAB has two others:

| Parameter | Meaning | What it changes |
|---|---|---|
| `R` | realms the target realm trusts | one more Groth16 proof per realm: prove, verify and size all grow by `R` |
| `d` | depth of the blocklist tree; the list holds up to `2^d` entries | prove time of each of the `R` proofs; not verify, not size |

## 2. How the two systems differ

| | HALP | FAB |
|---|---|---|
| Per-site ID | `Poseidon(ms, domainHash)` | `Poseidon(x, seed)` |
| Credential check | BBS+ proof outside the circuit, tied to the circuit by the D-link | Schnorr signature on `H(x)`, verified inside the circuit |
| Proof system | Groth16, BLS12-381, 1,125 constraints | Groth16, BLS12-381; one `auth` circuit and one `block` circuit per trusted realm |
| Attributes | selective disclosure | none |
| Ban at the site itself | website looks `Nf` up in its list | website looks the pseudonym up in its list |
| Bans at **other** sites | not possible | yes, this is FAB's main feature |
| Fresh challenge in the proof | yes | none in the public inputs, so a login can be replayed at the same realm [R] |
| Code | JavaScript and WebAssembly (noble, snarkjs) | Rust (arkworks 0.5) |

Two rules follow, and every table and caption must keep to them:

- **`R = 0` is the fair comparison.** Both systems then do the same job: valid credential, per-site ID, ban at that
  site. HALP also shows attributes and binds a challenge.
- **`R ≥ 1` is the price of a function HALP does not have.** It may be plotted against HALP's line, but the text must
  not say "HALP is faster than FAB at 20 realms" without saying that HALP does not check those 20 realms.

## 3. Problems in the FAB code that affect the measurement

Found by reading. Each gets a test in stage 1 before we rely on it or write about it.

| # | Problem | Effect on us |
|---|---|---|
| F1 | **The range check in the `block` circuit is not enforced** [R: `zkproofs/block.rs`, `is_odd`, `enforce_gt`]. The "is odd" bit is a free witness: `(x − b)/2` always exists in a prime field and adds no constraint. A prover can pick the bits, so a blocked user could use any leaf | The published circuit is too small. A correct one needs full bit decompositions, roughly 2,000–3,000 more constraints per proof [A] |
| F2 | **The tree update is wrong** when an even leaf that has a right neighbour changes [R: `merkle_tree.rs`, `recalculate_branches`]. In a Python model of that index logic, 9 of 10 paths are wrong after 100 blocks [M, model only] | Honest users would fail with a filled list. Needs a patch before we can measure filled lists |
| F3 | Their benchmark proves against a trusted realm whose list is **empty** [R: `benches/benchmarks.rs`] | Harmless for proof time, which depends only on `d`. It hides the cost of fetching and searching the list |
| F4 | `auth` proving runs with constraint tracing switched on; every verification prepares the key again [R] | Makes FAB look slower than it is. We must also measure it without these |
| F5 | The user's client downloads the whole blocklist state of each trusted realm [R: `RealmInfo`] | This cost grows with the list, although the paper calls the scheme independent of list size. Measure it |
| F6 | The saved "verifying key" files contain the proving key [R: `save_keys`] | Take key sizes from the real keys, not from the files |

The paper's Fig. 12 does not name its machine or thread count [P], so its times cannot go next to ours. Its sizes match
uncompressed proofs (384 B); compressed proofs are 192 B, as HALP counts them.

## 4. What will be measured

Four FAB variants. "published" and "tuned" repeat the idea of "repo" and "msm" for CFRG: also give the opponent its best
case.

| Variant | What it is | Why |
|---|---|---|
| **FAB published** | their code, unchanged, Rust | what the authors ship |
| **FAB tuned** | no tracing, prepared keys, one batched check for all proofs, `target-cpu=native` | FAB's best case |
| **FAB corrected** | tuned, plus fixes for F1 and F2 | the cost of a FAB that does what the paper says |
| **FAB same-stack** | the corrected circuits written in circom, proved with snarkjs, same harness as HALP and CFRG | removes the Rust/JavaScript difference |

**The same-stack variant is the main comparison**, because HALP and CFRG were also measured in JavaScript and
WebAssembly. The Rust variants stand next to it, so nobody can say that we slowed FAB down.

| Measure | HALP side | FAB side |
|---|---|---|
| Prove | `proveAuth` | ID, `auth` proof, `R` × (tree path + `block` proof) |
| Verify, with parsing | `parseAuthPackage` + `verifyLogin` | decoding + `R + 1` Groth16 checks |
| Login size | 1,136 B binary | `224 + 192·R` B: ID and compressed proofs; the size with their framing is given too |
| Issuance | 121 ms | hash + Schnorr signature |
| Circuit and keys | constraints, proving key, verification key | the same for `auth` and `block(d)` |
| Ban data the user fetches | none | size of the realm state, time to find the path |

Parameters:

| Sweep | Values | Fixed |
|---|---|---|
| trusted realms `R` | 0, 1, 2, 5, 10, 20, 100 | `d = 20` |
| tree depth `d` | 10, 16, 20, 26, 30 | `R = 1` |
| entries really in the list | 0, 2^10, 2^12, 2^14 | `d = 20`, FAB corrected |

15 logins per point after one warm-up, as for CFRG (5 logins at `R = 100`). Median with p05–p95. Rust variants run on one
core (`taskset -c 2`, `RAYON_NUM_THREADS=1`) and on 12 threads, like HALP. The same-stack variant runs on one core, up
to `R = 20`.

## 5. Work, stage by stage

**Stage 0. Setup.** Needs your OK, because it downloads software.
- Rust toolchain (`rustup` is installed, but no toolchain is), minimal profile, pinned in `evaluation/fab/`.
- FAB at commit `52d4066` into `evaluation/fab/vendor/`, git-ignored (licence MPL-2.0), and its crates. The repo has no
  `Cargo.lock`; ours will be kept so that the build can be repeated.
- The disk has 6.5 GB free (94 % full). I expect to need 2–3 GB [A] and stop if less than 2 GB would remain.

**Stage 1. FAB in Rust.** `evaluation/fab/native/`, a small program that uses only `fab_core` (no MLS, no server).
- Changes are patch files, one per topic: `tuned`, `fix-range-check` (F1), `fix-tree` (F2). The original stays untouched.
- Tests: F1, a blocked user's forged proof is accepted by the published circuit and refused by the corrected one; F2,
  every path matches the root at 1,000 entries after the fix; wrong ID, seed or root is refused in every variant.
- Constraint counts for `auth` and `block(d)`. Output `bench-fab/native.json`, same statistics format as `cfrg.json`.

**Stage 2. FAB on our stack.** `evaluation/fab/circom/fab-auth.circom` and `fab-block.circom`.
- Uses our BLS12-381 port of circomlib and the existing dev powers-of-tau file. FAB's own Poseidon parameters (8 full,
  31 partial rounds) are exported from the Rust code; HALP's constants are not reused.
- Tests: the same `x` and seed give the same ID as Rust; a signature made in Rust is accepted; the same root and path are
  accepted; the F1 forgery is refused.
- Fairness check: if our circuit has over 5 % more constraints than the arkworks one, improve it or report the factor.
- `wallet-sdk/bench-fab.mjs` reuses the one-core setup of `bench-nym.mjs`. Output `bench-fab/circom.json`.

**Stage 3. One run for everything.**
- Add the FAB steps to `evaluation/run-all.sh`, the tables to `gen-paper-tables.mjs`, the figure to `plot_figures.py`.
- Rerun **all** of it (HALP, CFRG, FAB). The kernel has changed since the last run (7.0.0-44 → 7.0.0-56), so old and new
  numbers must not be mixed. The last full run took 21 minutes, without FAB.

**Stage 4. Write-up.** `docs/fab-comparison.md` with results and limits; the FAB row in `HALP_SYSTEM_OVERVIEW.md` §13.2;
the FAB item in `TODO.md`.

## 6. Tables and figure

1. **One login, same job (`R = 0`), one core:** HALP; CFRG msm at N = 1, 100, 1000; the four FAB variants. Columns: prove,
   verify, issue, login bytes, constraints, proving key.
2. **FAB against `R`**, with HALP as the constant line.
3. **FAB against `d`**, one `block` proof.
4. **Filled blocklist:** bytes fetched and path time, against HALP's lookup.
5. **Where FAB passes HALP:** the `R` for prove, verify and size, read between measured points.
6. **Figure `fig_fab`:** prove, verify and size against `R`, in the style of `fig_cfrg`.

## 7. What I expect

Estimates, not results; they are here so that surprises stand out.

| At `R = 0` | Expectation | Reason |
|---|---|---|
| Login size | **FAB smaller**, 224 B against 1,136 B; HALP smaller from `R = 5` | from the formula |
| Verify | **FAB faster**, also on the same stack; HALP faster from about `R = 7` without batching | one Groth16 check costs us about 11.6 ms, a HALP login 85.6 ms |
| Prove, same stack | **HALP faster**, perhaps 2–4× | HALP has no signature in the circuit; our old login with 7,288 constraints took 1.79 s, today's takes 0.55 s |
| Prove, FAB in Rust | **FAB probably faster** than HALP in JavaScript | arkworks against snarkjs |
| Issuance | **FAB faster** | one Schnorr signature |

So the likely message is not "HALP is faster than FAB". It is: *HALP moves the credential check out of the circuit. That
makes proving cheaper on the same stack and adds selective disclosure, and costs a larger login and a slower check at the
website. FAB pays per trusted realm for a function HALP does not offer.*

## 8. When it is done

- All tests of stages 1 and 2 pass, and the full test suite still passes.
- Every number in the tables comes from one run of `evaluation/run-all.sh`.
- FAB's growth with `R` and `d` has the shape of the paper's Fig. 12; any difference is explained.
- Every table with `R ≥ 1` says that HALP has no federated bans.

## 9. Decisions for you

| # | Question | Default |
|---|---|---|
| D1 | Both stacks, or only FAB's Rust code? | Both. With Rust alone the result mostly measures the language |
| D2 | What to do about F1 and F2? | Measure published and corrected. If the tests confirm them, tell the FAB authors before the paper says so. You decide on and send that message |
| D3 | Also write HALP's wallet and verifier in Rust? | No. It is a much larger job; take it up only if reviewers ask for native numbers |
| D4 | Also run SNARKBlock and ALPACA, which FAB compares with? | No. They solve another problem (every action unlinkable, one big list) |
