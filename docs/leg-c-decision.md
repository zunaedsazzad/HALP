# Leg C: remove it or shorten it?

Written 2026-12-26 on branch `leg-c-decision`. The prototypes, tests and raw results are in
`scratch/leg-c-decision/`. The real protocol, circuit, keys and services were **not** changed. All keys used are
development keys.

> **Status, 2026-12-26 (evening):** A1 was chosen and built on branch `a1-migration` (steps 1–9 of §7; step 10, the
> paper tables, not done). Report and measurements: [a1-migration.md](a1-migration.md).

**How each statement is marked**

| Mark | Meaning |
|---|---|
| **[M]** | measured on this machine |
| **[R]** | read in the code. In §6 it means read in the source named in that row |
| **[A]** | argued (reasoning, not a test) |
| **[N]** | not checked |

---

## 1. Recommendation

**Remove Leg C and use A1.** A1 makes `ms` a committed public input of the Groth16 proof, linked to Leg A by one
shared Schnorr response. It passed every security argument and all 42 attack tests. It has no statistical leak and
no range or aliasing condition. It cuts the circuit from 7,288 to 1,125 constraints, the one-core wallet time from
1,701 to 540 ms, and the login from 2,640 to 1,136 B [M] [A].

**What A1 costs.** It needs a new key whose `δ1` is pinned and checked against `δ2`. The verifier must never use an
unpinned `δ1`. The paper must drop Leg C as a contribution. If those costs are not acceptable, Option B is the safe
fallback: it keeps today's circuit and key and still removes the 2^-103 leak [M] [A].

---

## 2. Step 1: the assumptions

### Q1. Are the two fields the same?

Yes [M] [R].

- **Circuit prime.** It equals the BBS+ `Fr.ORDER` and Jubjub's base field `P_J`:
  `q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`, which is 255 bits, log2 ≈ 254.857.
  - Sources: `crypto-utils.ts` `FIELD_MODULUS`, `bbs-noble.ts` `curve.Fr.ORDER` and `jubjub-noble.ts:44`.
  - The equality was checked by a script.
- **Jubjub subgroup order.** `ℓ_J = 0xe7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7`, log2 ≈ 251.857
  (`jubjub-noble.ts:46`).
- **`γ2` in our key.** `vk_gamma_2` in `circuits/build/verification_key.json` equals the noble G2 generator. The vk
  has 7 public inputs and 8 IC points, and its curve is `bls12381`. This is the condition A1 needs.

So the BBS+ message `ms` and the circuit's `masterSecret` live in the same field. Only Leg C's Jubjub commitment needs
a second group (order ℓ_J ≠ q), and only that is why the range check and the integer responses exist [R] [A].

### Q2. Is there a written reason to keep Leg C or Jubjub?

Yes. I reported these before going on [R].

1. **`docs/leg-b-curve-migration.md` §8** defers LegoGroth16 for three reasons:
   - snarkjs has no LegoGroth16;
   - there is no ceremony tooling for it;
   - the paper's Leg C contribution would go away.

   The first two are about **A2**, not A1: A1 uses snarkjs unchanged [A]. The third reason still holds (§6.3).
2. **`docs/r2-identity-bound-ms.md`** is a spec only. It describes a threshold OPRF on Baby JubJub whose issuance
   circuit uses `C_bj` plus "the existing Leg C". Under A1 that part of R-2 would need its own link [A].
3. **`TODO.md:184`** asks "Is Leg C still needed?" and **`TODO.md:103`** asks "commit-and-prove on top of option
   A?". Both are open questions, not reasons.
4. **The paper draft** (`~/Downloads/HALP_SP (2).pdf`) names the cross-group proof, the fresh Baby Jubjub commitment
   and the bounded-response analysis in three of its four contribution bullets.

### Q3. How many constraints exist only for `C_bj` and its range check?

Measured with circom's default flags (`--O1`), which `circuits/build-circuit.sh` uses [M] [R]:

| Circuit | Constraints | Breakdown |
|---|---|---|
| Real `halp-auth.circom` | 7,288 | 6,410 non-linear + 878 linear; 7,292 wires |
| The same without the commitment (= A1's circuit) | 1,125 | 510 non-linear + 615 linear |
| `JubjubPedersenCommitment(129)` alone | 6,163 | |
| …of which `Num2Bits(129)` (the range check) | 130 | |

**6,163 of the 7,288 constraints (84.6%) exist only for `C_bj` and its range check** [M].

With `--O2` the counts become 1,674 for the real circuit and 504 for A1 [M]. The real circuit's r1cs, recompiled
from source, matched the repo's sha256 `c2b0af38…` [M].

### Q4. Does each option still work with the planned move to CFRG BBS?

Yes, for both A1 and B [R] [A].

- **What the code already allows.**
  - CFRG Leg A hides `ms` with a nonce `m~_ms`.
  - `bbs-cfrg-blind.ts` takes a `RandomScalarSource`, so the wallet can draw `m~_ms` first. Its
    `proofChallengeCalculate` hashes a presentation header `ph` into the challenge.
  - The CFRG challenge is mod r = q [R].
- **A1.** Compute `T_D = m~_ms·IC_ms + ρ_v·δ1`, put `D` and `T_D` (and the SNARK publics) into `ph`, and check
  `m^_ms·IC_ms + z_v·δ1 = T_D + c·D` [A]. This is the same as plan Phase 6 steps 1–2 with "Leg C" replaced by
  "the D-link". It also removes the plan's risk row about the mod-ℓ_J → mod-r challenge change
  (`pq-migration-plan.md:576`), because A1 is mod q from the start [A].
- **B.** Same as plan Phase 6. Link ① is BLS-only and works with a mod-r `c`, and the 64-bit `c_i` are hashed from
  `c` [R] [A].
- **Both.** The "raw-scalar `ms`" extension issue (plan risk row 578) is unchanged [A].

### Where the task text and the code disagree

1. **"A1 has about 505 constraints."** That is true only with `--O2` (504). The repo builds with the default flag,
   which gives **1,125** [M].
2. **"`c` is reduced mod q" (A1).** Today's code reduces `c` mod ℓ_J (`cL(...)` in `crossgroup-bounded.ts`). A1
   uses `sha512(transcript) mod q` [R].
3. **B's nonces and window.** "`k_i` uniform in [0, 2^250)" is already true today. Today's verifier accepts
   `z < 2^251` with no lower bound; B adds the window [2^192, 2^250) [R].
4. **B's condition on `ms`.** The condition `2^250 + 2^(129+64) < ℓ_J` holds (slack ≈ 2^251.39) [M]. B's
   *privacy* needs a tighter condition than the circuit's: `c_i·ms < 2^192`, so `ms < 2^128`, while the circuit
   allows `ms < 2^129`. The honest wallet keeps `ms` at 128 bits (plan D1), and the prototype refuses anything else
   (`b.mjs:18`, `:53`) [R] [A].
5. **"B has the same Groth16 proving time as now."** Confirmed: 1,504.9 vs 1,525.0 ms on one core, with overlapping
   ranges [M].

---

## 3. The table

**Setup.**

- **Machine.** i5-1235U (12 threads), Node v22.22.1, snarkjs 0.7.6, CPU governor `powersave`.
- **Runs.** 15 runs after 1 warm-up, medians. The options ran round-robin on one credential, so drift hits all of
  them equally.
- **One core.** `taskset -c 2` plus the repo's single-thread snarkjs shim (`bench-single-thread.mjs`).
- **Parsing.** It is excluded from every verifier time.
- **Machine state.** Not isolated: desktop apps were running, and the load was about 1.2–1.5 before the runs.

Raw files: `scratch/leg-c-decision/results/bench-*.json` [M].

| | Option 0 | 0 + combined check | A1 | A2 | B |
|---|---|---|---|---|---|
| **Circuit constraints** (repo flags) | 7,288 | 7,288 | **1,125** | not built | 7,288 |
| …with `--O2` | 1,674 | 1,674 | 504 | | 1,674 |
| **Wallet, one core (ms):** legs / witness / Groth16 / self-check / **total** | 104.5 / 59.6 / 1,525.0 / 10.7 / **1,701.3** | same as 0 | 96.2 / 37.8 / 400.5 / 10.5 / **540.2** | | 97.5 / 50.1 / 1,504.9 / 10.8 / **1,673.1** |
| p05–p95 of the total | 1,680–1,713 | | 530–558 | | 1,657–1,681 |
| **Wallet, 12 threads (ms):** Groth16 / total | 332.1 / 492.3 | same as 0 | 94.1 / 225.3 | | 328.2 / 478.0 |
| **Verifier, one core (ms):** legs / Groth16 / **total** | 97.5 / 10.2 / **107.8** | 34.4 / 12.4 / **47.3** ¹ | 69.3 / 12.2 / **81.3** | | 82.2 / 10.4 / **92.8** |
| **Verifier, 12 threads (ms):** total | 102.8 | 46.6 | 78.6 | | 94.2 |
| **Login size, binary** | 2,640 B | 2,640 B | **1,136 B** | | 1,584 B |
| **Proving key** (repo flags / `--O2`) | 5,200,634 / 1,334,895 B | same | 785,948 / 394,395 B | | same as 0 (same key) |
| **New key and ceremony?** | no | no | yes (snarkjs as is) | yes, plus new tooling | no |

¹ In "0 + combined", "legs" means all the multi-scalar multiplications plus the non-crypto checks. "Groth16" means
one 5-pair pairing product that also covers Leg A's pairing.

**What the login sizes are made of** [M] [R]:

| Option | Leg A | Groth16 A, B, C | Other |
|---|---|---|---|
| 0 | 656 B | 192 B | 7 publics 224 B + Leg C 1,568 B |
| A1 | 656 B | 192 B | `D`, `T_D`, `z_v` 128 B + 5 publics 160 B |
| B | 656 B | 192 B | 7 publics 224 B + Leg C 512 B |

**With `--O2` keys** (no protocol change; `results/bench-*-o2.json`) [M]:

| | Option 0 | 0 + combined | A1 | B |
|---|---|---|---|---|
| Wallet, one core: Groth16 / total (ms) | 503.4 / 685.9 | same | 269.2 / 415.1 | 498.5 / 673.0 |
| Wallet, 12 threads: Groth16 / total (ms) | 112.2 / 273.4 | same | 69.5 / 213.6 | 120.2 / 276.7 |
| Verifier, one core: total (ms) | 114.8 | 48.7 | 86.3 | 98.6 |

- Option 0's one-core self-check median under `--O2` (23.7 ms, against about 11 ms everywhere else) looks like noise.
  It was not rerun [M] [N].
- **New finding.** Compiling today's circuit with `--O2` alone cuts its Groth16 proving about 3× (1,525 → 503 ms on
  one core) [M]. That would need a new key, and an R1CS-level check that `--O2` keeps every constraint, which was
  not done [N]. The O2 circuit does reject `ms + ℓ_J` at witness level [M].

**The task's guesses, tested** [M]:

| Guess | Result |
|---|---|
| A1 has about 505 constraints | Only with `--O2` (504). At repo flags it has 1,125 |
| A1's login is about 1,136 B | Confirmed: 1,136 B |
| B's login is about 1,584 B | Confirmed: 1,584 B |
| B keeps the same Groth16 time | Confirmed |

**Where verifier time goes.** A profile of today's verifier on one core gives 102.4 ms for `verifyLogin` [M]:

| Part | Time |
|---|---|
| Leg A | 68.0 ms, of which 2 noble pairings take 19.2 ms |
| Leg C | 20.2 ms |
| Transcript recomputation | about 14 ms |
| `groth16.verify` (separate) | 11.3 ms |

Leg A dominates verification in every option. The combined check is a verifier-only change that applies to every
option [A]. A1 plus the combined check was not measured [N].

---

## 4. Security of each option (step 2)

### 4.1 Option 0 (today)

- **Soundness.** It comes from the circuit's range check `Num2Bits(129)`, plus the no-wrap condition
  `2^251 + 2^145 < ℓ_J` (true [M]) and an `R·λc = 128`-bit challenge space [R].
  - Alone, Leg C is only about 2^-8 sound: the rational-witness attack, G-7, `test/legc-rational-witness.test.mjs`
    [R].
  - The SNARK has been mandatory and fail-closed since PQ Phase 1a (`verifyAuth` returns `Cbj-snark-missing`) [R].
- **Privacy.** The §5.9 rows hold as written, including the 2^-103 statistical term from Leg C's `z_i`
  (λs = 106, R = 8) [R] [A].
- **Tests.** The real `wallet-sdk/e2e-halp.mjs` passes all 18 rejection cases (RUNS=1) [M].

### 4.2 Option 0 + combined check (`lib/combined0.mjs`)

- **What it does.** It folds all G1 equations into one MSM, all Jubjub equations into one MSM, and Leg A's pairing
  plus Groth16 into one 5-pair product. Each uses 128-bit random weights drawn after the proof arrives [R].
- **Soundness.** A false equation survives with probability ≤ 2^-128 per group, if every point is in the
  prime-order subgroup [A]. Points are checked on parse, and `C_bj` and `T_bj` get `isTorsionFree` [R].
- **Privacy.** Unchanged: the wallet sends the same bytes [A].
- **Tests** (`tests-c0.mjs`, 10 of 10 pass; each case is also run through the real verifier, and both must agree)
  [M]:
  - Controls: two honest holders pass, and the original login passes again at the end.
  - A Leg A over a forged signature is caught only by the pairing (`batch-pairing`).
  - The wrong issuer key is rejected.
  - A Groth16 proof from another login is rejected, both with its own publics and with this login's publics.
  - A swapped `pi_b` is rejected.
  - Jubjub and Leg A responses changed by one are rejected.

### 4.3 A1: Groth16 with `ms` as a committed public input (`lib/a1.mjs`, `circuits/halp-auth-a1.circom`)

**The protocol.**

- **Circuit.** `P = Poseidon(ms, nonce, dh)`, `Nf = Poseidon(ms, dh)`, plus dummy squares. The public inputs are
  [P, Nf, ch, dh, nonce, ms], with `ms` last, so `IC_ms = IC[6]` [R].
- **Wallet.**
  - It draws fresh `v` and `ρ_v`.
  - It sets `D = ms·IC_ms + v·δ1` and `T_D = ρ_ms·IC_ms + ρ_v·δ1`, where `ρ_ms` is Leg A's own nonce for `ms`.
  - It hashes the context, issuer key, `dh`, the revealed attributes, Leg A's commitments, `D`, `T_D`, `P`, `Nf` and
    the nonce into `c = sha512(...) mod q` and `ch`.
  - It finishes Leg A with `c` and sets `z_v = ρ_v + c·v`.
  - It proves with the pinned prover (with the self-check) and sends `C' = C − v·G1` [R].
- **Verifier.**
  - It checks Leg A, which gives `sMs`.
  - It checks the link `sMs·IC_ms + z_v·δ1 = T_D + c·D`.
  - It checks `e(A,B) = e(α,β)·e(IC_0 + Σ others + D, γ2)·e(C', δ2)`. This is snarkjs 0.7.6's verify math with one
    term changed [R].
- **Why `C'` works.** `C'` is correct only because `γ2 = g2`: then `e(v·δ1, g2) = e(v·G1, δ2)` [A]. Our key has
  `γ2 = g2` [M]. Crescent's arkworks fork also fixes γ = 1 in its random setup and shifts C along the G1 generator
  [R, §6].

**Soundness** [A].

1. Rewind the Fiat–Shamir challenge. From two accepting transcripts with the same first message, Leg A's special
   soundness gives `ms_A` with `sMs = ρ_ms + c·ms_A`.
2. The link equation then gives `D = ms_A·IC_ms + v·δ1`. Leg A and `D` share the same response, so `D`'s `ms` is
   Leg A's `ms`.
3. Then `(A, B, C' + v·G1)` is an ordinary Groth16 proof for public inputs `[P, Nf, ch, dh, nonce, ms_A]`, because
   `e(v·δ1, g2) = e(v·G1, δ2)` holds for the real `δ1`.
4. Groth16 knowledge soundness then says the circuit holds for `ms_A`.

- **Assumptions:**
  - Groth16 knowledge soundness for γ = 1 keys, the same setting HALP relies on today (references not opened [N]);
  - special soundness of the Schnorr AND-proof under Fiat–Shamir, in the random-oracle model;
  - the verifier's `δ1` is the key's real `δ1`.
- **What it removes.** There is no range check, no no-wrap condition, no aliasing, and no second curve. `ms` may
  have any size below q: a 255-bit `ms` login verifies [M].
- **Open point.** This is a sketch, not a written proof in the AGM. Groth16 is not simulation-extractable. Replaying
  another user's proof is stopped by `ch`, which binds the verifier's challenge, and reusing their `D` needs `ms`
  [A]. A written proof should confirm this [N].

**Privacy** (overview §5.9 rows) [A]:

| §5.9 row | Under A1 |
|---|---|
| Leg A | Unchanged |
| `C_bj`, `P_bls` | Gone. `D` takes their place: a Pedersen commitment, perfectly hiding when `δ1 ≠ 0`, which is checked at key load |
| Leg C `z_i` (2^-103) | Gone, so the statistical term disappears |
| Groth16 proof | `A` and `B` are uniform when `δ1` and `δ2` are non-zero, whatever the query elements are. `C'` is fixed by the verification equation, so the proof leaks nothing once it verifies. This holds for any key that passes the δ checks and the self-check |
| `T_D`, `z_v` (new) | Perfect HVZK: `z_v` is uniform from `ρ_v`, and `T_D` is fixed by the check |
| `Nf`, `P` | Unchanged: computational, Grover |

Against an unbounded adversary, every value except `P` and `Nf` hides `ms` perfectly [A].

**Bad keys (G-15, R-3).**

- **`δ1` is not in the vk, so it must be pinned and checked.** `a1VerifierKey` refuses a key unless the vk matches
  its pin, `γ2 = g2`, `δ1` is a valid non-zero G1 point, `e(δ1, g2) = e(g1, δ2)`, and `IC_ms ≠ 0` [R].
- **Why the `δ1` check matters.** A positive-control test gave the verifier `δ1' = IC_ms`. The **mix-and-match
  forgery was then accepted**: holder X logs in with X's credential, but with the circuit run on a fresh `ms'`, so
  with a fresh nullifier. That is ban evasion. Under the pinned `δ1` the same forgery is rejected (`link-D`) [M].
- **Tampered proving key** (`zkey-query-tamper` style; the L entry for wire 11 = `ms` + constant).
  - It passes both the pin and the well-formedness check [M].
  - Without the self-check, `C'` would carry a tag that is the same for one holder at two domains and different for
    another holder [M].
  - `openPinnedProver` refuses the key and returns nothing [M].
- **Zeroed `δ1` in the zkey.** It is refused, although the pin passes [M].

**New ways to fail.**

1. **snarkjs's `publicSignals` contains `ms`** inside the wallet [R].
   - The prototype builds the message from an explicit field list and drops `publicSignals` [R].
   - A search for `ms` across the full JSON and binary messages finds nothing. It searched decimal, hex, big- and
     little-endian at 32 and 16 bytes, base64, `−ms mod q`, `ms·h1`, `ms·G_J`, `ms·G1` and `ms·IC_ms` [M].
   - Positive control: a message that includes `publicSignals` is caught [M].
   - The real verifier API takes `publicSignals` from the request today (`auth-checks.ts`), so the migration must
     remove that field. The server should then refuse any request that still carries it [R] [A].
2. **A wrong `δ1`** at the verifier allows ban evasion. See above [M].
3. **Reusing `v` or `ρ_v`.** Two logins with the same `v` and `ms` have equal `D` (linkable). Reusing `ρ_v` under two
   challenges reveals `v`. The prototype draws both fresh with `randQ()`. `ρ_ms` is Leg A's nonce, which is already
   single-use (G-10, `proveHiddenFinish` throws on reuse) [R] [A]. No reuse test was written for `ρ_v` [N].
4. **Custom Groth16 verify code.** It is about 25 lines, written by reading snarkjs's `groth16_verify` [R], and it is
   not independently reviewed [N].
5. **Logging.** Whether snarkjs or `openPinnedProver` can log `publicSignals` in a debug mode was not checked [N].

**Binding of domain, purpose, challenge, issuer key, `P`, `Nf` and `sessionNonce`.**

- All of them are in the transcript behind `c` and `ch`. `dh`, the nonce and `ch` are also SNARK publics [R].
- The verifier checks `challengeId`, purpose and `dh` against its own values [R].
- Tests that changed each one, splices of `D`, `T_D`, `z_v`, `C'`, `A` and `B` from another login (including the
  same holder's other login), and "transcript says X, SNARK proves the true value" cases are all rejected [M].

**Tests.** `tests-a1.mjs` passes 42 of 42 (`results/tests-a1.json`) [M].

- **Existing-style cases:**
  - splice of Leg A;
  - P tamper;
  - wrong domain, and forged domain with a control at `d_fake`;
  - replay;
  - `Nf + q`;
  - purpose;
  - wrong issuer;
  - unpinned keys;
  - malformed zkey.
- **New cases:**
  - `ms` in the circuit ≠ `ms` in the link (`groth16`);
  - `ms` in `D` ≠ `ms` in Leg A (`link-D`);
  - the splices;
  - changed `Nf`, `P`, domain, nonce and challenge;
  - Leg A over a forged signature;
  - four wrong `δ1` values refused, and the true one accepted;
  - the `δ1` forgery and its control;
  - the tampered key;
  - the `ms` search and its control.
- **Repeats across two domains.** Only fixed or revealed fields repeat: the wire version tag `v: 'a1'`, the purpose
  and the revealed attributes [M].

### 4.4 A2: LegoGroth16

**Not built**, for two reasons.

- **A1 did not fail.** It failed no security step and no test [M].
- **A2 has no clear advantage over A1** [A]. From Dock's source code [R, §6]:
  - LegoGroth16 keys carry extra elements, `eta_gamma_inv_g1` in the vk and `eta_delta_inv_g1` in the proving key.
  - Its generator samples η and also random G1 and G2 generators in one process.
  - It has no MPC support.

  snarkjs's phase 2 neither creates nor updates η. So **our snarkjs ceremony plan (R-3) cannot produce A2 keys**
  without new ceremony tooling. This matches your expectation [A].
- **Porting.** Dock is Rust and HALP is TypeScript, so A2 would also need a port or a wasm build [A].
- **A1 is the same idea.** It is the "η = δ" special case that Crescent uses, so A2's extra key elements buy nothing
  here [A].

### 4.5 B: Leg C with 2 rounds and 64-bit challenges (`lib/b.mjs`)

**The protocol.**

- Parameters `t = 128`, `λc = 64`, window [2^192, 2^250), `R = 2`, circuit bound 129 bits.
- `k_i` is uniform on [0, 2^250). The wallet sends only if both `z_i` are in the window. Otherwise it marks the Leg A
  state finished, zeroes its nonces, and redoes the commit step of Legs A and C with all new nonces (G-10). The
  verifier checks the same window [R].
- The prototype's parameter guard checks:
  - `2^250 + 2^(129+64) < ℓ_J`;
  - `t + λc ≤ 192`;
  - `R·λc ≥ 128`;
  - `t ≤ 129` [R].

**Soundness (G-7 redone).**

- **Alone, Leg C is weaker than today's.** A rational witness with denominator 2 passes with probability 2^-R = 2^-2
  per first round, against 2^-8 for Option 0 [A]. Measured: the forgery was accepted after 1 attempt. The two
  committed integers differ and are both ≥ 2^129 [M].
- **With the circuit's range check**, the forgery fails: `Num2Bits(129)` rejects the attacker's only opening [M].
- **Why the full system is sound.**
  - `ms` in `C_bj` is an integer below 2^129, from Groth16 knowledge soundness.
  - The verifier's window gives `z < 2^250`.
  - `2^250 + 2^193 < ℓ_J`, so the Jubjub equation holds over the integers.
  - The BLS equation with the same `z` gives the same `ms`.
  - The error is 2^-128 from 2 × 64-bit challenges [A].
- **Boundary tests.** 2^192 − 1 and 2^250 are rejected, and 2^192 and 2^250 − 1 are accepted. In all four cases a
  verifier copy without the window confirms that the equations hold [M].
- **So B's soundness has the same structure as today's.** It rests entirely on the circuit's range check [A].

**Privacy.**

- **`z_i` is exactly uniform.** For honest `ms < 2^128` and `c_i < 2^64`, `c_i·ms < 2^192`. So, given that the
  wallet does not abort, `z_i` is exactly uniform on the window, whatever `ms` and `c_i` are [A].
- **The rest of Leg C is perfectly hidden.** `zRho` and `zTau` are uniform, and the `T` values are fixed by the
  checks [A].
- **The §5.9 rows.** The Leg C row improves from 2^-103 to zero. The other rows are unchanged [A].
- **Aborting leaks nothing.** An abort happens with probability exactly 2^-58 per repetition for every `ms` and `c`,
  so how often the wallet restarts reveals nothing [A].
- **Aborted attempts never leave the wallet** [M].
- **The circuit's bound is not enough for privacy.** A 129-bit `ms`, which the circuit allows, would make the
  distribution depend on `ms`. So B's wallet must enforce `ms < 2^128`, and B cannot move to a 255-bit `ms` [A].

**Bad keys.** The key is the same as today's, so G-15 and R-3 are unchanged [A].

**New ways to fail.**

- **A restart that reuses any nonce leaks `ms`.**
  - Forced restarts (a `kMs = 0` hook for attempts 1–2) took 3 attempts, and the login verified.
  - All 39 Leg A nonces across the attempts were distinct, including `ρ_ms`.
  - Every attempt had new first rounds and a new `c`.
  - Aborted states throw if they are finished later.
  - Nothing aborted is in the package [M].
  - Positive controls: reusing Leg A's nonces recovers `ms`, and reusing Leg C's `k_i` recovers `ms` over ℤ [M].
- **Restart limit.** The loop gives up after 64 restarts [R].
- **The real abort rate was never seen.** At about 2^-57 per attempt, a natural abort was never observed [N].

**Binding.** It is the same as today's, with transcript tag `HALP_AUTH_B_PROTO`. Tests changed `Nf`, `P`, the nonce
and the challenge, ran three `ms` mismatch variants and the forged domain twice, and swapped in a SNARK of another
login. All were rejected [M].

**Tests.** `tests-b.mjs` passes 41 of 41 (`results/tests-b.json`). One of the 41 rows only restates the abort
formula and is not an experiment [M]. `tests-o2.mjs` passes 3 of 3: an honest B login verifies on the O2 key, and the
O2 circuit rejects `ms + ℓ_J` [M].

### 4.6 Which options pass step 2

All of them pass. None was dropped [A].

| Option | Soundness | Privacy |
|---|---|---|
| A1 | Rests on standard assumptions only | Perfect except `P` and `Nf` |
| B | Rests on the circuit's range check, as today | Perfect except `P` and `Nf` |
| 0 | Rests on the circuit's range check | Keeps the 2^-103 term |

---

## 5. Decision, in the order you gave

1. **Security.** A1 ≥ B > 0.
   - A1 removes a whole component and its conditions (range check, no-wrap, aliasing, statistical masking). It adds
     one pinned value (`δ1`) and one changed verify term. Both new failure modes were attacked, and the checks hold
     [M] [A].
   - B is perfectly private but keeps the range-check structure, and alone it is weaker (2^-2 against 2^-8). That
     does not matter while the SNARK stays mandatory [A].
2. **Setup and ceremony.**
   - B needs no new key.
   - A1 needs a new phase 2 and must publish and pin `δ1`. But the R-3 ceremony has not been run, the current key is
     dev-only, and the ceremony has to happen either way. A1's circuit is 6.5× smaller, and snarkjs is used unchanged
     [R] [A].
   - Small advantage to B, only if a ceremony had already been run.
3. **Wallet time.** A1 is 3.1× faster than B on one core (540 vs 1,673 ms) and 2.1× faster with 12 threads (225 vs
   478 ms). With `--O2` keys it is still 1.6× faster on one core (415 vs 673 ms) and 1.3× with 12 threads (214 vs
   277 ms) [M].
4. **Verifier time.** A1 81 ms, B 93 ms, 0 108 ms on one core. The combined check, which any option can use, brings
   0 to 47 ms. A1 plus the combined check was not measured [M] [N].
5. **Size.** A1 1,136 B, B 1,584 B, 0 2,640 B [M].
6. **Amount of code to change** [R] [A].
   - **B is small.** It changes parameters, the window check and a restart loop in the orchestrator; the prototype
     is 189 lines. The circuit, key and verifier service stay.
   - **A1 is larger.**
     - It needs a new circuit, a new key and pin format, and a committed-input verify in the verifier service.
     - It deletes `crossgroup-bounded.ts`, `crossgroup-eq-bits.ts` and `jubjub-noble.ts`, together 1,257 lines.
     - About 27 files mention Leg C, `C_bj` or Jubjub.
     - The prototype is 256 + 37 lines.
7. **Effect on the paper.** A1 removes Leg C as a contribution, and the claims must be rewritten (§6.3). B keeps it
   [A].

**Result.** Points 1 and 3–5 favour A1. Points 2, 6 and 7 favour B. Security comes first and the wallet gap is large,
so **A1** [A].

---

## 6. Comparison with existing work (step 5)

### 6.1 Table

Each row says how it was read. "Not stated" means the source was read and does not say. "Not read" means it could
not be read.

| System | Whole system or part | Credential | Issuer sees the secret? | Website ID | Ban per website | Website name checked | IDs survive a later quantum computer | Code |
|---|---|---|---|---|---|---|---|---|
| **HALP today (0)** [R] | Whole (prototype) | BBS+ on BLS12-381; CFRG BBS planned | No (blind issuance) | `Nf = Poseidon(ms, dh)`, `P = Poseidon(ms, nonce, dh)` in Groth16 over the BLS12-381 scalar field | Yes: the verifier looks `Nf` up in its own list (model A) | Yes: the verifier derives `dh` from its own domain and checks it in the transcript and the SNARK | Computational (Poseidon, Grover ~2^64 per person); other values hidden up to 2^-103 | This repo (public release [N]) |
| **HALP + A1** [A] | Same | Same | Same | Same | Same | Same | Computational; every other value perfectly hidden | — |
| **HALP + B** [A] | Same | Same | Same | Same | Same | Same | Computational; every other value perfectly hidden | — |
| **EL PASSO** (PoPETs 2021; PDF read) | Whole SSO: setup, sign-on, multi-device, optional accountability | PS signatures, BLS12-381 | No (blinded `s`) | `ζ = H*(domain)^s` | Not provided (blacklisting only in related work) | Yes: the RP computes `H*(domain)` | No: a DL pseudonym that a DL solver links [A] | GitHub link in the paper (not opened) |
| **Mayrhofer–Lehmann–shelat**, arXiv 2510.05419 (full text) | Part (a note) | mdoc or SD-JWT with a generic ZKP, or BBS | Holder-generated (BBS: blind commitment) | `PRF_pns(scp‖idx)` (HMAC) or `H(scp‖idx)^pns` | No; rate limit via `idx ≤ l` | Recommended (FQDN, TLS info), not specified | Says Hash-DH pseudonyms become linkable; the PRF variant's status is implied | None stated |
| **Semaphore v4** (docs) | Part | Identity commitment in a Poseidon Merkle tree; Baby Jubjub EdDSA key; Groth16 | No issuer: user-generated | Nullifier = hash(scope, secret) (exact hash not stated on the pages read) | Not provided (removal from the group is global) | The app chooses the scope; no check described | Not stated | Yes |
| **World ID** (docs) | Product (enrolment not read) | Not stated on the pages read | Not stated | From (World ID, app, action); formula not stated | Not stated (the RP stores (nullifier, action) for uniqueness) | The RP signs the request over the action; verification is per `rp_id` | Not stated | SDKs |
| **zk-creds**, ePrint 2022/878 (OpenAlex abstract + code) | Part (toolkit) | Existing documents (passport) → commitment in a Merkle tree; Groth16 BLS12-381 + Poseidon (code) | Not stated | In the code: `PRF_s(0)`, the same for every site; a rate-limited multishow per epoch | None in the code | No | Not stated | Yes |
| **U2SSO**, ePrint 2025/618 (preprint PDF via UniSC) | Whole SSO proof of concept: register, derive, authenticate, revoke; CLI + website | Self-issued master identity in an Ethereum registry anonymity set. SRS variant: Semaphore/Circom BN254, Poseidon3; CRS variant: secp256k1 | No issuer (self-issued; Sybil-resistant registry onboarding) | `nul = Hash(sk, v_l)`, Poseidon3 in the SRS variant | Yes: each SP keeps a nullifier list, allows one pseudonym per SP and can revoke it; no master revocation | Yes: `v_l` is a service name plus origin recorded in the registry | Not discussed in the text read | Yes (GitHub `BoquilaID/U2SSO`, not opened) |
| **Crescent**, ePrint 2024/2013 (README + code; paper not read) | Part (library + sample app) | Existing JWT or mDL; Groth16 on BN254 (arkworks fork, γ fixed to 1) | n/a (existing credentials) | None found | None found | A presentation message binds a verifier challenge | Not stated | Yes (MIT) |
| **Dock crypto** (code) | Library | BBS/BBS+ on BLS12-381, linked to LegoGroth16 (Circom) through `EqualWitnesses` | [N] | The README mentions a verifier-local linkability test (not verified) | [N] | [N] | Not stated | Yes (Apache-2.0) |
| **ShadowPath**, arXiv 2608.19937v2 (most of the HTML) | Part (private status check) | BBS+ (BLS12-381) bound to Groth16 on BN254 by opening `C = mG + aH` inside the circuit; 237,655 constraints including a P-256 signature | Sees `VCid`, not the link secret | None (one per credential) | Issuer revocation, not per site | Verifier challenge and epoch bound | Not established; PQ is future work | Anonymous artifact link |
| **SNARKBlock**, ePrint 2021/1577 (OpenAlex abstract + README) | Part (federated blocklisting) | Not stated in the abstract | Not stated | Not stated | Yes: blocklists, mergeable across sites; aggregated Groth16 | Not stated | Not stated | Yes |
| **Vision**, ePrint 2025/1981 (summary page only) | Framework: commitment + signature + NIZK | Not read | Not read | Not read | Not read | Not read | Not read | Not stated |
| **FAB**, arXiv 2511.03486v2 (HTML sections) | Whole scheme (Register, Auth, Verify, Block, Unblock) + MLS app | Schnorr-on-JubJub signature on `H(x)`; Groth16 BLS12-381; Poseidon | The issuer signs `H(x)` directly; not blind | `ps = PRF_x(s_R)` (Poseidon), one per realm | Yes, per realm, federated: non-membership in the SNARK, hidden pseudonym for trusted realms | The verifier checks the proof with its own `s_R` | No claim | Yes (GitHub `SDABIS/mls_fab`) |
| **CFRG BBS pseudonyms -07** (datatracker) | Spec (part) | BBS | Blind, with the blind draft | From `context_id`: `OP = hash_to_curve(context_id)` with `nym_secrets` (DL) | Not stated | The verifier supplies `context_id` | "Limited everlasting": unlinkable for up to N contexts, DL beyond that | Spec (our baseline implements -05) |
| **skopos** (README) | Library | Keyed-verification (CMZ-style) on P-256 | [N] | NPR PRF per scope | Yes, per scope, until the epoch ends | App-level strings | No (the README says so) | Yes |

**Searched but not read beyond metadata:**

- **Nowhere Man** (device binding for PQ anonymous credentials, ePrint 2026/2472, accepted at IEEE S&P 2027): only
  its Zenodo record [N].
- **Everlasting Anonymous Rate-Limited Tokens** (ASIACRYPT 2025): metadata only [N].
- **ALPACA** (anonymous blocklisting, IEEE S&P 2025): title only [N].
- **NACRE** (ePrint 2026/3203) and **ePrint 2026/1373**: not found this session [N]. An earlier session's note
  describes NACRE as fully post-quantum with per-scope pseudonyms, at abstract level only. **Read it before the paper
  says anything about post-quantum pseudonyms.**

### 6.2 The three questions

**Which system is closest as a whole?**

**U2SSO (SRS variant)** is the closest whole login system [R] [A]. It has a complete SSO flow, a per-service
`Poseidon(sk, v_l)` nullifier inside a SNARK, a ban at each service by nullifier, and the service name and origin
recorded. What is different:

1. **Credential.** U2SSO has no issuer and no attributes: the master identity is self-issued into an on-chain
   anonymity set. HALP has a blind-issued BBS+ attribute credential with selective disclosure, verified natively.
2. **Proof cost.** U2SSO proves membership in an anonymity set of size N. HALP's credential proof does not grow with
   the number of users.
3. **When the proof is made.** U2SSO uses the nullifier at registration and then logs in with a per-service key.
   HALP proves at every login.
4. **Curve.** U2SSO runs on BN254, HALP on BLS12-381.
5. **Quantum.** U2SSO has no quantum analysis in the text read. HALP claims PQ unlinkability.

**The closest cryptographic core is FAB.** It uses Groth16 on BLS12-381 with a Poseidon PRF per realm and per-realm
bans. It is not blind, has no attribute credential, puts the ban inside the SNARK, and makes no quantum claim [R].

**EL PASSO** is the closest on the credential side: blind-issued attribute credentials for SSO. But it uses DL
pseudonyms and has no per-site ban [R].

**Which options change that answer, and which only change a building block?**

- **Neither changes the closest system** [A]. A1 and B leave everything a website sees unchanged: the same IDs, ban,
  name check, credential and PQ claim.
- **A1 changes a building block.**
  - HALP's link becomes the committed-input technique in Crescent's code [R], the same idea as Dock's BBS+ ↔
    LegoGroth16 linking.
  - It moves HALP away from ShadowPath's design, which opens a commitment inside a BN254 circuit for 237,655
    constraints, and away from the cross-group line (OKMZ, "Beyond the Circuit", IACR CiC 2025).
- **B changes only Leg C's parameters.**

**What can the paper still claim as new?**

The starting point is the claims in `docs/related-work-study.md` §11.3.

*After A1:*

1. **Claim 1 stays and gets cleaner** [A]: per-website nullifiers for blind-issued BBS credentials that stay private
   against a quantum computer, for any number of websites, at constant cost.
   - Every login value except `P` and `Nf` is now perfectly hiding.
   - This holds for any key that passes the δ checks and the self-check.
   - Frame it as a combination: U2SSO, FAB and Semaphore already have hash nullifiers, and NACRE may already have
     post-quantum pseudonyms [N].
2. **Claim 2 changes. The new wording replaces Leg C** [A]:
   - BBS is verified natively, and one shared Schnorr response links it to a committed `ms` in a Groth16 circuit over
     the same field;
   - the circuit has 1,125 constraints, the link costs 0 constraints and 128 B, and the login is 1,136 B.

   The technique is Crescent's and LegoSNARK's, so credit it. What is HALP's: applying it to a BBS hidden message
   with a shared response, and the key rules it needs (`δ1` pinned against `δ2`, `γ2 = g2`, `IC_ms ≠ 0`). The
   measured attack shows that an unpinned `δ1` allows ban evasion. Whether Crescent or Dock already state this rule
   was not checked [N].
3. **Claim 3 is unchanged** (per-domain ban). U2SSO and FAB also ban per site, so it is part of the combination, not
   a new idea [R].
4. **Claim 4 becomes a measured design-space result** [M] [A]. It compares three ways to link a BBS hidden message to
   Groth16:
   - the cross-group bounded proof: 6,163 constraints and 1,568 B;
   - the shortened form B: 512 B;
   - the committed input: 0 constraints and 128 B.

   It keeps the finding that the bounded proof alone is only 2^-8 sound, now as the reason for the change.
5. **Claim 5 is unchanged** (implementation and measured costs).

*After B:* the list is unchanged. Leg C stays as a component and a contribution, and the analysis adds B's window
and abort argument and the redone G-7 (2^-2 alone, sound with the circuit) [A].

**The draft's contribution bullets that A1 replaces** [A]:

| Draft bullet | Under A1 |
|---|---|
| 1. "A cross-group equality proof links…" | "bound by one Fiat–Shamir challenge and a shared Schnorr response to a committed SNARK input" |
| 3. "…a fresh Baby Jubjub commitment…" | Drop that sentence |
| 4. The bounded-response analysis | The three-way link analysis above |

### 6.3 What was searched

- **arXiv HTML:** 2510.05419 (full); 2608.19937v2 (about 180 k of 213 k characters, including §7.2, §8.1, App. B and
  E); 2511.03486v2 (§4.1, §5, §6, Table 1).
- **Papers as PDF**, with text extracted locally:
  - PoPETs 2021 EL PASSO;
  - the U2SSO preprint PDF from the UniSC repository;
  - a Bern bachelor thesis on U2SSO, fetched but not used.
- **Documentation:** docs.semaphore.pse.dev (proofs, glossary, circuits, contracts) and docs.world.org (overview,
  integrate, concepts, signatures).
- **Code on GitHub:**
  - `microsoft/crescent-credentials` (`creds/src/{lib,groth16rand,prep_inputs}.rs`,
    `forks/groth16/src/{generator,prover}.rs`, README);
  - `docknetwork/crypto` (`legogroth16/src/{data_structures,generator,lib,prover,verifier}.rs`, the Circom README,
    and `proof_system` statements);
  - `rozbb/zkcreds-rs` (`pseudonymous_show.rs`, `revealing_multishow.rs`, `link.rs`, `com_tree.rs`);
  - the skopos README.
- **IETF datatracker:** draft-irtf-cfrg-bbs-per-verifier-linkability-07.
- **OpenAlex API:**
  - targeted searches: zk-creds, U2SSO, SNARKBlock, Vision, Everlasting tokens, Nowhere Man, NACRE, ALPACA,
    2026/1373;
  - free searches: "anonymous credential nullifier Poseidon Groth16 pseudonym", "privacy-preserving single sign-on
    zkSNARK pseudonym blocklist", "post-quantum unlinkable pseudonym anonymous credential" (2025–2026).
- **Web searches:** four, for BBS/Groth16 pseudonym systems, PQ pseudonyms, Vision, U2SSO and "Beyond the Circuit".
- **ePrint** (eprint.iacr.org) returned 403 for every paper, so no ePrint text was read directly.

---

## 7. Migration steps for A1

This is a plan only. Do not start it without the user's OK.

1. **Circuit** (`circuits/halp-auth.circom`).
   - Remove `JubjubPedersenCommitment`, `commitmentX`/`Y` and `blindingFactor`.
   - Make `masterSecret` the last public input. Keep the dummy squares and keep bans out (model A).
   - Choose `--O1` or `--O2`: `--O2` needs an R1CS-level review first.
   - Update `test/circuit-bounds.test.mjs` and `test/circomlib-bls12381.test.mjs`. The ptau power could drop from 15
     to 11 [A].
2. **Keys and `VK_SHA256`.**
   - Run a new phase 2 (and HALP's own phase 1, since the BLS12-381 port), then publish and pin a new `VK_SHA256`
     **and `δ1`**. For example, make the pin cover the canonical vk plus `vk_delta_1`.
   - `export-keys.js` and `vk-pin.ts` must refuse keys where:
     - `γ2 ≠ g2`;
     - `δ1` fails `e(δ1, g2) = e(g1, δ2)`;
     - `IC_ms = 0`.

     Port `a1VerifierKey` for this.
   - Keep `openPinnedProver` and its self-check unchanged.
   - Update `setup-provenance.json` and the R-3 ceremony plan: the ceremony must output `δ1`.
3. **Transcript version.**
   - `HALP_AUTH_V3` becomes `HALP_AUTH_V4`. Drop `C_bj`, `P_bls`, `T_link` and the Leg C repetitions; add `D` and
     `T_D`.
   - `HALP_SNARK_BIND_V1` becomes `V2`.
   - Reduce `c` mod q.
4. **Wire format.**
   - Remove `legC` and `commitmentX`/`Y`. Add `D` and `T_D` (compressed G1) and `z_v`. Send `C'` in place of `C`.
   - **Stop sending `publicSignals`.** The verifier rebuilds the 5 publics from the package. The server refuses any
     request that still carries the field.
   - Bump the version and update `parseAuthPackage`'s size limits. The binary size formula in `bench-nym.mjs:231`
     becomes `legA + 192 + 128 + 5·32`.
5. **Orchestrator and verifier.**
   - `proveAuth` computes `D`, `T_D`, `z_v` and `C'`.
   - `verifyAuth` and `verifyLogin` check the D-link. The mandatory SNARK check becomes the committed-input verify.
   - `verifier-service/src/services/auth-checks.ts` replaces `snarkjs.groth16.verify` with it and keeps the order:
     consume challenge → parse → nonce → verify → ban.
6. **Delete:**
   - `crossgroup-bounded.ts`;
   - `crossgroup-eq-bits.ts`, which `auth-orchestrator.ts:43` still imports, so check its use;
   - `jubjub-noble.ts`, unless R-2 keeps a Jubjub commitment at issuance;
   - their tests.
7. **Tests.**
   - Port the 42 A1 cases into `wallet-sdk/test`: the δ1 cases, the δ1 forgery and its control, the
     tampered-zkey-on-an-internal-wire case, the `ms` search and its control, and the splices.
   - Update `e2e-halp.mjs`: keep the 18 rejection cases that still apply, and add "wrong δ1" and "ms in message".
   - Update `nonce-reuse-extraction` (add `ρ_v`), `single-use-state`, `wire-format`, `domain-binding`, `vk-pin` and
     `zkey-query-tamper`, whose wire index changes.
   - Retire `legc-rational-witness`, the `crossgroup-*` tests and `jubjub-noble`.
8. **CFRG Phase 6.** In `docs/pq-migration-plan.md`, replace "Leg C `proveCommit(ms, ρ_ms = m~_ms)`" with the D-link,
   and remove risk row 576.
9. **Docs.**
   - `HALP_SYSTEM_OVERVIEW.md`: the leg description, §5.6–§5.8 (remove the Leg C rows and notes; add `D`, `T_D` and
     `z_v`), §5.9 (rows per §4.3) and §5.10 (costs). Keep the §0–§10 numbers.
   - `docs/pq-claim.md`: the λs term goes, and condition 3 adds the `δ1` pin.
   - `docs/defect-remediation-plan.md`: G-7 is closed by removal.
   - `TODO.md:103` and `:184`.
   - `docs/r2-identity-bound-ms.md`, which needs a new issuance link.
   - A note in `docs/leg-b-curve-migration.md` §8.
10. **Paper tables.** Regenerate with `wallet-sdk/gen-paper-tables.mjs`, `bench-nym.mjs`, `bench-verifier.mjs` and
    `bench-emit-csv.mjs`. Rewrite the contribution bullets per §6.2.

---

## 8. What would change the decision

- **The paper must keep the cross-group proof as a contribution**, and that matters more than about 1.1 s of wallet
  time and 448 B per login → B.
- **The multi-party ceremony is run on today's circuit before the migration** → B avoids a second ceremony.
- **R-2 is adopted in its Baby JubJub threshold-OPRF form**, which relies on `C_bj` and Leg C at issuance → A1 needs
  a new issuance link, while B keeps Jubjub.
- **`--O2` passes an R1CS-level review** → A1's wallet lead shrinks to 1.6× on one core and 1.3× with 12 threads. I
  would still pick A1, for its simpler security and its size, but less strongly [A].
- **A written AGM proof of A1 finds a gap** (for example, it needs simulation-extractability), or a reference shows
  committed inputs with `δ1` blinding are unsafe for γ = 1 keys → B.
- **HALP moves to a SNARK without a trusted setup** (no `δ`) → A1 does not carry over directly.
- **A 255-bit `ms` is chosen** (plan D1) → this strengthens A1. B cannot support it.

---

## 9. Not checked

- The `--O2` builds at R1CS level: only witness-level tests and benchmarks were run.
- A written proof of A1 in the AGM. The γ = 1 Groth16 references (e.g. BGM17) were not opened.
- Which setup function Crescent's own code calls (the fork has both a fixed-γ path and a γ-parameter path), whether
  Crescent's verifier checks `δ1` against `δ2`, and the Crescent paper itself.
- A2 (not built). Dock's `legogroth16/src/link/` and `proof_system` prover and verifier code were not read.
- A1 plus the combined check (verifier time), and the verifier-service HTTP path for A1 and B. Only the library-level
  verifiers ran.
- The real `e2e-halp.mjs` ran only for Option 0. A1 and B ran their own scratch suites.
- Reuse of `ρ_v` in A1 (argued, not tested). Whether snarkjs can log `publicSignals` in a debug mode.
- B's restart at its natural rate (about 2^-57): it was forced with a hook only.
- The prototype's committed-input verifier was not independently reviewed against snarkjs's code.
- Benchmark isolation: desktop apps were running and the governor was `powersave`. The options ran round-robin, so
  comparisons are fair, but absolute numbers may shift.
- Literature:
  - ePrint returned 403, so zk-creds, SNARKBlock and U2SSO were read through other routes (U2SSO's PDF via UniSC).
  - Vision: summary page only.
  - Everlasting tokens, Nowhere Man and ALPACA: metadata or title only.
  - NACRE and 2026/1373: not found.
  - World ID's nullifier formula: not stated in the docs read.
  - Not opened: Semaphore's circuit source, the EL PASSO and U2SSO code, and the last ~33 k characters of
    ShadowPath.
  - Dock's per-verifier ID and ban features.

---

## 10. Files and how to rerun

All paths are under `scratch/leg-c-decision/`.

| Path | What it holds |
|---|---|
| `circuits/halp-auth-a1.circom` | A1 circuit |
| `circuits/halp-auth-nocommit.circom`, `circuits/count-*.circom` | Counting circuits |
| `build/` | Dev keys for A1 (VK `d9f0410b…`, dev only) and the O2 builds |
| `lib/a1.mjs`, `lib/b.mjs`, `lib/combined0.mjs` | The prototypes |
| `lib/search.mjs` | The `ms` search |
| `lib/common.mjs` | Shared loading of the real `dist/` modules |
| `tests-a1.mjs`, `tests-b.mjs`, `tests-c0.mjs`, `tests-o2.mjs` | Attack suites; results in `results/tests-*.json` |
| `bench.mjs` | The benchmark; results in `results/bench-*.json` |

Run these from `wallet-sdk/` (after `npm run build`):

```bash
node ../scratch/leg-c-decision/tests-a1.mjs
```

```bash
node ../scratch/leg-c-decision/tests-b.mjs
```

```bash
node ../scratch/leg-c-decision/tests-c0.mjs
```

```bash
taskset -c 2 node --import ./bench-single-thread.mjs ../scratch/leg-c-decision/bench.mjs one-core
```

```bash
node ../scratch/leg-c-decision/bench.mjs all-threads
```

Prefix the last two with `O2=1` to use the `--O2` keys.
