# Four checks before replacing Leg C with Crescent's committed-input method

Branch `leg-c-checks` (from `leg-c-decision`). Prototypes, tests and results are in `scratch/leg-c-checks/`
(untracked). Nothing in the real protocol, circuit, keys or services was changed. All keys are development keys.

**Marks.** [M] measured on this machine (the test file and its result file are named). [R file:line] read in
the code. [A] argued. [N] not checked.

## Verdict

All four checks pass, and nothing found blocks the replacement.

- **Check 1:** same field, same value of `ms`: 15 of 15 [M].
- **Check 2:** `ms` stays in the wallet: 18 of 18 [M].
- **Check 3:** δ1 can be exported, validated and pinned, and a wrong one is refused: 30 of 30 [M].
- **Check 4:** every listed attack is rejected: 43 of 43 [M].

Two things must change in the real system if the method is adopted:

1. **The verifier service's request format.** Today the service takes `publicSignals` from the client
   [R `verifier-service/src/services/auth-checks.ts:166`, `:178`, `:186`, `:192`;
   `verifier-service/src/routes/revocation.ts:28`]. Under the method that array holds `ms`. The field must go, and the
   service must rebuild the public inputs itself, as the prototype does.
2. **δ1 must be published and pinned.** It is not in `verification_key.json`, and `VK_SHA256` does not cover it. See
   Check 3.

The earlier report, [leg-c-decision.md](leg-c-decision.md), reached the same results (§2 Q1, §4.3). Each is
confirmed below by new measurements, and the open items in its §9 that concern these checks are now settled.

## 0. Crescent: paper §3.3 against the code

The PDF supplied is the draft dated 2025-03-26. I could not confirm from the PDF that it is ePrint 2024/2013 [N]. The
code was read at `microsoft/crescent-credentials`, commit `c211367` (2026-09-20).

- **The paper counts a committed value twice. You were right.**
  - The paper defines `L̄ = Σ_{i=0..p} w_i·L_i(τ)G1` over *all* outputs (p. 5, after Eq. 1).
  - It sends `π_L̄ = L̄ + z·δG1` and `com_i = att_i·L_i(τ)G1 + z_i·δG1`, and the verifier uses `π_L̄ + Σ com_i` (p. 7,
    steps 2–3 and Verify).
  - Every committed `att_i·L_i` therefore appears twice. The Σ-relation in step 4 has the same problem.
- **The code does not.** [R `creds/src/groth16rand.rs`]
  - `com_hidden_inputs` sums only **Hidden** inputs, plus `z·δ1` (125–128, 156–160).
  - Each **Committed** input gets its own `c_i = r_i·δ1 + in_i·IC_i` (129–150).
  - Revealed inputs are left to the verifier (124).
  - The prover sends `C' = C − (Σr_i + z)·G1` (167–168).
  - The verifier computes `IC_0 + com_hidden + Σ c_i + Σ revealed` (246–279) and runs an ordinary Groth16 pairing check
    (286; fork `verifier.rs:44–66`).
- **HALP's method is the code's Committed path with `r_i = v`.**
  - HALP has no Hidden inputs, so the code's `com_hidden_inputs` would be `z·δ1` alone.
  - The prototype drops it (z = 0). In Crescent that term hides the hidden inputs of a *stored* proof, which is
    re-randomised for each show. HALP makes a fresh Groth16 proof for every login [A].
- **γ = 1 in Crescent too.**
  - The fork's setup fixes `gamma = 1` (`forks/groth16/src/generator.rs:28`) with the standard generators (31–35).
  - Crescent's own setup calls it (`creds/src/lib.rs:230`): one machine, random parameters.
  - The paper's Groth16 description has no γ ("a simplification from [KMSV21]", p. 4).
- **δ1 in Crescent.**
  - The fork adds `delta_g1` to the verifying key (`data_structures.rs:39`).
  - `ShowGroth16::verify` uses it (274, 280), but nothing in the code checks it against `delta_g2` [R].
  - The earlier report left this open (its §9). It is now settled.
- **The transcript.** Crescent's Σ-proof hashes the context, the bases, the commitments `k` and the statements `y`
  (`creds/src/dlog.rs:57–58`, `79–93`).
  - The prototype now also hashes the key fingerprint `VK_SHA256_D1`, which covers `IC_ms`, δ1 and every other base
    [R `scratch/leg-c-checks/lib/a1.mjs:89–95`].
  - That is the only protocol change from the earlier A1 prototype.

**γ2 for our keys.** `vk_gamma_2` is the G2 generator in the real key and in the prototype key. A control confirms
that `vk_delta_2` is not [M `check1-field.mjs`].

## 1. Check 1: is it the same number field?

Result: 15 of 15 [M `check1-field.mjs` → `results/check1-field.json`].

**Field constants.** All seven are the same prime [M]:

`q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` (255 bits).

| Where | Value |
|---|---|
| real circuit `circuits/build/halp-auth.r1cs` header (built with `--prime bls12381`, [R `circuits/build-circuit.sh:132`]) | q |
| prototype circuit r1cs header | q |
| prototype zkey header, Groth16 scalar field `r` | q |
| `FieldOperations.FIELD_MODULUS` [R `wallet-sdk/src/crypto-utils.ts:31`] | q |
| BBS+ message field `ORDER` [R `wallet-sdk/src/bbs-noble.ts:41`] | q |
| noble `bls12_381.fields.Fr.ORDER` | q |
| `POSEIDON_FIELD_MODULUS` [R `wallet-sdk/src/poseidon-constants-bls12381.ts:17`] | q |

Only Leg C uses a second group: Jubjub, whose order is
`ℓ_J = 0xe7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7` (≠ q) [M]. This confirms
leg-c-decision §2 Q1.

**BBS+ signs `ms` itself.**

- The signed vector is `[ms, ...attributes]`, and `ms` is used raw [R `wallet-sdk/src/blind-issuance.ts:56–57`].
- Only the attributes are hashed to scalars, by `messageToScalar` [R `bbs-noble.ts:114–118`,
  `blind-issuance.ts:51–52`].
- The blind commitment uses the same raw `ms` [R `bbs-noble.ts:234–237`].
- The real wallet path feeds the same bigint into the circuit's `masterSecret` [R `wallet-sdk/e2e-halp.mjs:190`, `:215`,
  `:234`].

Measured [M]:

- `fullScalars(ms)[0] === ms`.
- The stored signature verifies over `[ms, …]`.
- **Control:** it does **not** verify over `[messageToScalar(ms bytes), …]`.
- An honest prototype login, with Leg A over message 0, the circuit over `ms` and `D` over `ms`, is accepted. The
  wallet's `Nf = Poseidon(ms, dh)` is the one the circuit proved.
- **Control:** feeding the circuit an encoding of `ms` instead of `ms` itself is rejected (`groth16`).

**What else depends on Jubjub, `C_bj` or `Num2Bits(129)`.** I searched the repo for jubjub, C_bj, Cbj, crossgroup,
Num2Bits, MS_BITS, commitmentX, blindingFactor and ℓ_J, outside node_modules, dist, scratch and build. Besides Leg C
itself (`crossgroup-bounded.ts`, `crossgroup-eq-bits.ts`, `jubjub-noble.ts`, the `auth-orchestrator.ts` paths, the
circuit's commitment block and range checks [R `circuits/halp-auth.circom:133`, `:143`, `:235`]), the dependents
are these [R]:

- **Stored secrets carry `msBits = 128`.**
  - The wallet refuses a stored secret minted under another bound [R `wallet-sdk/src/master-secret-manager.ts:183`].
  - `ms` is drawn below `2^128` [R `crypto-utils.ts:56`, `:77`].
  - Nothing else needs a small `ms`. The method takes any `ms < q`: a 255-bit `ms` logs in [M]. `MS_BITS` can stay 128
    so stored secrets remain valid [A].
- **R-2 (identity-bound `ms`) uses "the existing Leg C" at issuance** [R `docs/r2-identity-bound-ms.md:76`, `:141`].
  - It is a spec only ("design, not implemented", line 3).
  - If Leg C goes, that issuance proof needs its own link. The same committed-input method fits there [A].
- **The PQ documents set Leg C's parameters** [R `docs/pq-migration-plan.md:15`, `:59`; `docs/pq-claim.md:28`].
  - Without Leg C, that row of the PQ privacy claim becomes perfect hiding (§5) [A].
- **Tests that exist only for Leg C.** These would be retired along with the code, which needs your decision. I
  changed none of them.
  - `crossgroup-*.test.ts`, `jubjub-noble.test.ts`, `legc-rational-witness.test.mjs`, `circuit-bounds.test.mjs`,
    `nonce-reuse-extraction.test.ts`.
  - The parts of `wire-format.test.ts`, `auth-orchestrator.test.ts` and `e2e-halp.mjs` that cover `C_bj`.
- **Benchmarks and docs.** `bench-*.mjs`, `gen-paper-tables.mjs`, `paper/halp-eval-tables.tex`,
  `HALP_SYSTEM_OVERVIEW.md`, `README.md`.
- **Not dependents.** `verifier-service/src/services/snark-verifier.ts` still declares `commitmentX/Y` fields, but the
  live path calls only `status()` and `getVerificationKey()` [R `verifier-service/src/app.ts:32`,
  `routes/revocation.ts:105`]. The issuer-service and wallet-service hits are comments about the removed Stack L.

**Do the docs give a reason to keep Leg C?** `docs/option1_hidden_ms_link_proof.md` gives one reason only [R `:136`].
At the time, Leg A was mod the BLS12-381 order and Leg B was mod the BN254 order: "different primes, so 'equal'
isn't even well-defined". Since Leg B moved to BLS12-381, both sides are mod q (table above), so the reason no longer
holds. The other written reasons are the ones in leg-c-decision §2 Q2:

- the LegoGroth16 tooling gaps (about A2, not this method);
- R-2 (above);
- the paper's contribution bullets.

## 2. Check 2: does `ms` stay in the wallet?

Result: 18 of 18 [M `check2-ms-leak.mjs` → `results/check2-ms-leak.json`].

**Where `publicSignals` goes.**

| Step | Where | `ms` reaches it? |
|---|---|---|
| snarkjs builds it from the witness | [R snarkjs 0.7.6 `build/main.cjs:1024–1044`] | yes: `publicSignals[5] = ms` [M] |
| snarkjs logging while proving | logger calls only with a logger passed, progress strings only [R `main.cjs:957–1059`] | no [M: a logger at all levels, 432 lines] |
| snarkjs logging while verifying | `"Public inputs are not valid."`, `"Invalid proof"`, `"OK!"` only [R `main.cjs:1391`, `:1427`, `:1431`] | no [M: passing and failing verify] |
| circom runtime on a failed witness | prints and throws `"Assert Failed."` + template name and line; no values [R `circom_runtime/js/witness_calculator.js:82–101`, `104–106`]. `log()` would print values (107–121), but neither circuit calls it [R] | no [M]. The real e2e log shows the same: template and line only |
| wallet self-check | `openPinnedProver.prove` verifies with `publicSignals` and returns it. Its error text holds no data [R `wallet-sdk/src/vk-pin.ts:246–262`] | no [M: refusal of a tampered key] |
| prototype wallet | builds the message from an explicit field list; `publicSignals` is never read after proving [R `scratch/leg-c-checks/lib/a1.mjs:150–163`] | no [M] |
| **today's verifier service** | `{ challengeId, package, proof, publicSignals }`, with `publicSignals` from the client [R `auth-checks.ts:139`, `:166`, `:178`, `:186`, `:192`; `revocation.ts:21`, `:28`] | **would, if kept: the request format must change** |
| `SnarkVerifier.verify` | logs the first 20 digits of the first two signals [R `snark-verifier.ts:158`, `:181`]. Not on the live path (above) | not today. Do not reuse it with `ms` among the signals |
| storage | the wallet stores `ms` only AES-256-GCM-encrypted [R `master-secret-manager.ts:142–144`]. The verifier stores challenges, nonces, sessions and revocations [R `stores.ts:25` and callers]. Nothing stores `publicSignals` | no [R] |

**The test.**

- **What it searches.** It searches each holder's logins for `ms` in 26 text forms and 10 byte forms:
  - decimal, and the decimal of the little-endian reading;
  - hex without padding;
  - hex, base64 and base64url of the big- and little-endian bytes at 32 B, 16 B and minimal length;
  - `−ms mod q`;
  - the tags `ms·G1`, `ms·h1`, `ms·G_J` and `ms·IC_ms`.
- **Where it searches.**
  - the HTTP body, as JSON text and as its UTF-8 bytes;
  - the binary encoding of every field;
  - everything the wallet and the verifier printed;
  - the object the wallet function returns.
- **Whose logins.** Holder X at two domains, holder Y, and a holder W with a 255-bit `ms`.
- **Error paths searched.**
  - a failed witness;
  - a self-check refusal;
  - four verifier rejections;
  - snarkjs with a logger.
- **Result.** No hit anywhere [M]. Across one holder's logins at two domains, only `v`, `purpose` and the revealed
  attribute repeat [M].
- **Positive controls, all caught** [M]:
  - a body that also carries snarkjs `publicSignals`;
  - each of the 26 text forms injected alone into the JSON body;
  - each of the 10 byte forms appended alone to the binary;
  - little-endian `ms` written into the middle of the binary;
  - `ms` printed through `console.log`;
  - `ms` inside an error message.
- **The results file.** It is searched for all three secrets before it is written.

This confirms leg-c-decision §4.3 "New ways to fail" 1. It also settles that report's open item 5 (logging in debug
mode) [M].

## 3. Check 3: can the website use δ1?

Result: 30 of 30 [M `check3-delta1.mjs` → `results/check3-delta1.json`].

**How to export it.** δ1 lives only in the zkey's Groth16 header. Two independent readers give the same point for the
real key and the prototype key [M]:

- **The repo's own reader**, already used by the wallet's well-formedness check:
  `vkpin.readZkeyDeltas(zkeyBytes).delta1` [R `wallet-sdk/src/vk-pin.ts:132–167`].
- **snarkjs itself**, through the CLI or code:
  - CLI: `snarkjs zkey export json <key>.zkey <out>.json`, then take `.vk_delta_1`.
  - Code: `zKey.exportJson` [R `main.cjs:5962`; header field read at `:508`].

`scratch/leg-c-checks/lib/delta1.mjs` wraps both and builds `verification_key_with_delta1.json`: the snarkjs vk plus
`"vk_delta_1": [x, y, "1"]`, which is snarkjs's own G1 JSON format.

**Validity, real key and prototype key** [M]:

- δ1 is on `y² = x³ + 4`, checked by hand.
- δ1 is in the order-q subgroup (noble `assertValidity`).
- δ1 is not the identity.
- `e(δ1, g2) = e(g1, δ2)`.
- **Control:** the prototype's δ2 does not pair with the δ1 of another setup of the same circuit.

**`VK_SHA256` does not cover δ1.** It is the SHA-256 of the canonical vk JSON [R `vk-pin.ts:40–46`], which has no δ1
field [M].

- A zkey carrying another setup's δ1 still **passes** today's `assertZkeyPinned` [M].
- The wallet is protected today anyway: `assertZkeyWellFormed` checks `e(δ1, g2) = e(g1, δ2)`, and it refuses that
  key [R `vk-pin.ts:173–195`; M].
- The website does not use δ1 today. Under the method it must.

**Proposed pin.** Use both of the following.

1. **Publish `VK_SHA256_D1`.**
   - It is `vkHash(vk + vk_delta_1)`, computed by the existing `vkHash`, written next to `verification_key.sha256` by
     `export-keys.js`.
   - **Website:** load `verification_key_with_delta1.json`, check it against `VK_SHA256_D1`, and fail closed.
   - **Wallet:** rebuild the same object from its zkey (`exportVerificationKey` + `readZkeyDeltas`), check it against
     `VK_SHA256_D1`, then call `openPinnedProver` as today [R prototype `lib/a1.mjs:42–82`].
2. **Run the key checks at load, on both sides:**
   - `γ2 = g2`;
   - δ1 valid, in the subgroup and non-zero;
   - `e(δ1, g2) = e(g1, δ2)`;
   - `IC_ms ≠ 0`.

**Why both.**

- Given the pinned δ2, the pairing equation fixes δ1 uniquely. The map `x ↦ e(x, g2)` is injective on a prime-order G1,
  because the pairing is non-degenerate [A].
- The hash still catches a wrong file early, and it protects a verifier that forgets the check.
- The pairing check catches a pin that was itself computed over a wrong δ1.
- The prototype also hashes `VK_SHA256_D1` into the transcript.

**A wrong δ1 is refused.** Each of nine wrong values is refused both by the `VK_SHA256_D1` pin and, separately, by
the point and pairing checks alone [M]:

- δ1 + g1, 2·δ1, −δ1;
- g1;
- `IC_ms`;
- another setup's δ1;
- the identity;
- a point off the curve;
- a point on `E(Fp)` outside the subgroup (confirmed with `q·P ≠ 0` without noble's validity check).

The true δ1 is accepted by both [M]. The prototype wallet also refuses to prove with a zkey that carries another
setup's δ1 [M].

**Why it matters (positive control).** I gave a website δ1' = `IC_ms` and let it take δ1 on trust. Every value in it
is public. That website **accepts** a login made from holder X's credential and a circuit proof for a fresh `ms'`,
whose nullifier is new: that is ban evasion. Under the pinned and checked δ1 the same login is rejected (`link-D`) [M].
This confirms leg-c-decision §4.3 "Bad keys".

## 4. Check 4: are bad logins rejected?

Result: 43 of 43 [M `check4-rejects.mjs` → `results/check4-rejects.json`].

**What the prototype runs on.** It uses the real Poseidon: the wallet-sdk `PoseidonHash`, and the vendored BLS12-381
circomlib Poseidon in the circuit. It uses the real Leg A: `bbs.proveHiddenCommit`, `proveHiddenFinish` and
`verifyHidden`, the same calls as `auth-orchestrator.ts:279`, `:293`, `:581` [R]. It proves with the real
`openPinnedProver`, including the self-check.

**Controls, all accepted** [M]:

- holder X; holder Y; X again; X at another domain;
- a self-revoke-purpose proof;
- a holder with a 255-bit `ms`.

**The cases you listed, all rejected** (reason in brackets) [M]:

| Case | Rejected by |
|---|---|
| different `ms` in `D` than in the credential: `D` and circuit on `ms'` (fresh `Nf'`), Leg A on `ms_X` | `link-D` |
| …`D` on `ms'`, circuit and Leg A on `ms_X` | `link-D` |
| different `ms` in the circuit than in `D`: circuit on `ms'` with matching `P'`, `Nf'` | `groth16` |
| …circuit on `ms_X + ℓ_J` (the old Jubjub alias); with `D` on it too | `groth16`; `link-D` |
| `Nf`, `P`, `sessionNonce` changed on the wire | `legA` (the transcript changes) |
| `domainHash` changed on the wire | `domain` |
| transcript says a changed `Nf`, `P`, `domainHash` or `sessionNonce`, circuit proves another | `groth16` (all four) |
| `D`, Schnorr (`T_D`, `z_v`), `D` + Schnorr, `C'`, `A,B,C'`, link + Groth16, Leg A + link, each taken from another user / the same user's other login / the same user's login at another domain | all 21 rejected (`legA` or `groth16`) |
| replay under a new challenge value / relabelled to a new record / as captured | `legA`, `legA`, `context` |
| **`C` sent instead of `C'`**: the same proof sent both ways, the messages differ only in `Cp` | `C'` accepted, `C` rejected (`groth16`) |

**Controls showing each payoff exists** [M]:

- `ms'` and `ms + ℓ_J` give a new nullifier.
- `ms + q` gives the same one: every component works mod q, so there is no alias to deny.

**The existing e2e rejection cases** (`wallet-sdk/e2e-halp.mjs:274–450`).

- Today's suite still passes 18 of 18 on this branch [M `results/e2e-option0/e2e-halp.log`].
- Mapped to the method [M]:

| e2e case | Under the method | Result |
|---|---|---|
| spliceLegA, publicValueTamper, wrongDomainRejected, forgedDomainSnarkRejected, forgedDomainTranscriptRejected, replayUnderNewChallengeRejected, nullifierPlusQRejected, purposeMismatchRejected, wrongIssuerKeyRejected, unpinnedKeysRefused, malformedZkeyRefused, taggingZkeyRefused | apply as they are | all rejected or refused |
| spliceLegC | ported: splice of `D`, `T_D`, `z_v` | rejected |
| foreignCbjRejected | ported: a foreign `D` | rejected |
| foreignPublicSignalsRejected | ported: there are no `publicSignals` on the wire, so a Groth16 proof from another session | rejected |
| aliasYieldsNewNullifier | applies as a precondition (`ms + ℓ_J`) | holds |
| aliasKeepsSameCbj | does not apply: there is no `C_bj` | — |
| circuitRejectsAliasedMs | **changes**: the method's circuit accepts the `ms + ℓ_J` witness, since it has no range check, and the `D`-link rejects the login instead (rows above) | as expected |

## 5. Security argument

This section is argued [A] unless marked otherwise.

**Why a valid login means one `ms` in the credential and in `Nf`.**

1. **Rewinding.** Leg A, `D` and `T_D` are hashed into `c`. Rewind the Fiat–Shamir challenge to get two accepting
   logins with the same first messages and `c ≠ c'`.
   - Leg A's special soundness gives the signed message 0, `m₀`, with `ŝ_ms = ρ_ms + c·m₀`.
   - BBS+ unforgeability (q-SDH) says `m₀` was really signed.
2. **The link.** The verifier checks `ŝ_ms·IC_ms + z_v·δ1 = T_D + c·D` with **the same** `ŝ_ms` and `c` as Leg A.
   Subtracting the two transcripts gives `D = m₀·IC_ms + v·δ1`.
   - A second opening of `D` with another value would give `log_{IC_ms} δ1`, which breaks discrete log in G1
     (Pedersen binding).
   - Both points come from secret setup values. For a website that took δ1 on trust, this step fails: δ1' = `IC_ms`
     was forged in Check 3.
3. **The Groth16 step.** With the real δ1 and `γ2 = g2`, `e(v·δ1, g2) = e(v·G1, δ2)`. So `(A, B, C' + v·G1)` is an
   ordinary Groth16 proof for public inputs `[P, Nf, ch, dh, nonce, m₀]`.
4. **The circuit.** Groth16 knowledge soundness gives a witness with `P = Poseidon(m₀, nonce, dh)` and
   `Nf = Poseidon(m₀, dh)`.
5. **No reuse across sessions.** `ch` is a hash of this transcript and a public input. A Groth16 proof made for another
   session therefore does not verify here, and Check 4 measures exactly that.

**Why `D` reveals nothing about `ms`.**

- **`D` itself.** δ1 ≠ 0 is checked, and G1 has prime order. For a uniform `v`, `v·δ1` is uniform, so `D` is uniform and
  independent of `ms`: perfectly hiding, even against an unbounded adversary.
- **The Schnorr part.** `z_v = ρ_v + c·v` is uniform, `T_D` is fixed by the check equation, and `ŝ_ms` is part of
  Leg A, which is perfectly zero-knowledge for hidden messages.
- **The Groth16 part.** snarkjs draws fresh `r` and `s`. With δ1, δ2 ≠ 0, `A` and `B` are uniform whatever the key's
  other elements are. `C'` is then fixed by the verification equation from `A`, `B`, `D` and the public inputs other
  than `ms`.
  - This holds for any key that passes the δ checks, because the self-check makes sure only verifying proofs leave
    the wallet (G-15).
- **Net result.** Only `P` and `Nf` depend on `ms`, and they do so computationally through Poseidon. Every value is
  fresh per login.
- **What breaks it.** Reusing `v` or `ρ_v` would break this (§6).

**Assumptions.**

1. Groth16 knowledge soundness for keys with γ = 1, in the algebraic or generic group model, with an honest setup:
   dev keys here, the R-3 ceremony for production.
2. Discrete log in BLS12-381 G1.
3. q-SDH, for BBS+.
4. Fiat–Shamir in the random-oracle model (SHA-512 for `c`, SHA-256 for `ch`).
5. The website's δ1 is the key's real δ1 (Check 3).
6. snarkjs's `r`, `s` and the wallet's `v`, `ρ_v` are uniform.

**Steps that are not fully proven.**

- **(a) The composition.** Step 3 applies Groth16's extractor to a statement that contains a value extracted by
  rewinding. Groth16 is not simulation-extractable. I have not written a commit-and-prove proof (LegoSNARK-style) for
  this γ = 1 variant [N].
- **(b) γ = 1.** Crescent cites [KMSV21] for the claim that dropping γ "preserves security". I did not open that
  paper [N].
- **(c) The verify code.** The prototype's committed-input Groth16 verify is about 25 lines written from snarkjs's
  verify. Nobody else has reviewed it [N].

## 6. Measurements

These are medians of 15 runs on one core (`taskset -c 2`, snarkjs pinned to one thread), with both systems
alternating in one process on the same credential. Machine: i5-1235U, powersave governor. The load average was 3.9 at
the start, right after the test runs, and 2.5 at the end. The p05–p95 range is within ±5% of each median
[M `bench.mjs` → `results/bench-one-core.json`].

| | Current HALP | Prototype |
|---|---|---|
| Constraints (circom default flags, as `build-circuit.sh`) | 7,288 | 1,125 |
| Proving key | 5,200,634 B | 785,951 B |
| **Wallet, total** | **1,716.8 ms** | **564.1 ms** |
| – Legs (A + C / A + `D`-link) | 110.3 | 98.7 |
| – witness | 51.6 | 39.9 |
| – Groth16 prove | 1,545.3 | 411.4 |
| – self-check | 11.3 | 10.9 |
| **Website, total** | **131.8 ms** | **91.7 ms** |
| – parse the request package | 19.3 | 11.1 |
| – Legs (A + C / A + `D`-link) | 98.4 | 70.0 |
| – Groth16 verify | 12.6 | 10.4 |
| Login, binary (convention of leg-c-decision §3: points compressed, every circuit public input except `ms` once) | 2,640 B | 1,136 B |
| Login, every wire field encoded (ids, purpose, indices, revealed attribute included) | — | 1,224 B |
| HTTP request body as JSON (today: `{challengeId, package, proof, publicSignals}`; method: `{challengeId, package}`) | 6,928 B | 2,693 B |

These agree with leg-c-decision §3, which measured wallet 1,701.3 / 540.2 ms and website without parse 107.8 / 81.3
ms. Here, website without parse is 111.0 / 80.4 ms [M].

## 7. Where this prompt and the code differ

1. **Crescent's code is not exactly "D and C'".** For Hidden inputs it also sends `com_hidden_inputs = Σ hidden + z·δ1`
   and subtracts `r + z` from C. With no Hidden inputs that term is `z·δ1`, and the prototype drops it, because each
   proof is fresh (§0).
2. **The real verifier service receives `publicSignals` from the client.** "It must not reach a request" therefore
   requires changing the service API (§2). This is not done; it is a migration step.
3. **`VK_SHA256` does not cover δ1, but the wallet effectively pins δ1 already.** It runs the pairing check
   [R `vk-pin.ts:194–195`]. What is missing is a published δ1 for the website.
4. **The PDF supplied is the 2025-03-26 draft.** I could not confirm that it is ePrint 2024/2013 [N].
5. **The optional item is cut off** ("Test making one Groth16 proof per"). I did not guess at it.

## 8. Not checked

- The composition proof and the γ = 1 security reference ([KMSV21]) (§5).
- An independent review of the committed-input verify code.
- Reuse of `ρ_v`: argued, no test.
- The verifier service's HTTP path under the method: the service was not changed.
- The real `circuits/build-circuit.sh` / `export-keys.js` flow producing `VK_SHA256_D1`. That flow was not changed;
  the prototype writes it in `setup.mjs`.
- Production keys: none were used.

## 9. Files and how to rerun

From `wallet-sdk/`:

```bash
node ../scratch/leg-c-checks/setup.mjs
```

```bash
node ../scratch/leg-c-checks/check1-field.mjs
```

```bash
node ../scratch/leg-c-checks/check2-ms-leak.mjs
```

```bash
LCC_TMP=/tmp node ../scratch/leg-c-checks/check3-delta1.mjs
```

```bash
node ../scratch/leg-c-checks/check4-rejects.mjs
```

```bash
taskset -c 2 node --import ./bench-single-thread.mjs ../scratch/leg-c-checks/bench.mjs
```

```bash
RUNS=1 BENCH_OUT_DIR=../scratch/leg-c-checks/results/e2e-option0 node e2e-halp.mjs
```

Compile the circuit first, from `scratch/leg-c-checks/`:
`circom circuits/halp-auth-a1.circom --r1cs --wasm --sym --prime bls12381 -l ../../circuits -o build`.

`lib/common.mjs`, `lib/a1.mjs` and the circuit are copies of `scratch/leg-c-decision/`. The changes are marked
`CHANGED`:

- the δ1 pin;
- the key fingerprint in the transcript;
- the attack hooks `sendC`, `alsoWithC` and `circuit.sessionNonce`;
- the binary encoder.

`check3-delta1.mjs` reads one file from `scratch/leg-c-decision/build/` as "another setup".
