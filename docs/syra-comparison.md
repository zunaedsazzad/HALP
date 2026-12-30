# HALP against SyRA

2026-12-30, corrected the same day and on 2026-12-31 (lists at the end). SyRA is Crites, Kiayias, Kohlweiss and Sarencheh, "SyRA: Sybil-Resilient Anonymous Signatures with Applications to
Decentralized Identity", ACM CCS 2025, pages 423–437 (the construction is called SASSI). Read: the whole CCS version (15 pages). The
full version (ePrint 2024/379) has the proofs and some details the CCS paper refers to. Its site refused our download (HTTP 403), so
it was **not** read.

Marks: **[M]** measured here, **[P]** number or statement from the paper, **[R]** read in the authors' code, **[C]** computed,
**[A]** argued, not proved. KB = 1,024 bytes, as in the paper.

## 1. Result

- **SyRA and HALP do different jobs that overlap.** Both give a user a stable ID per site that sites cannot link. SyRA's goal is
  **one key per real person**, without the issuers storing anything. HALP's goal is a **credential with attributes** from an issuer
  that never learns the ID secret.
- **SyRA solves the problem HALP leaves open (R-2).** The key comes from the user's real identity (for example a national ID
  number), always the same one. A banned person who asks for a new key gets the same key, and so the same ID at every site. In
  HALP, a new credential gives a new ID.
- **SyRA has more of the other things too:** threshold issuers (no single point of trust), no trusted setup, and a written
  security proof (UC, static corruption).
- **HALP's privacy is stronger, in two ways:**
  1. **The issuers.** In SyRA, `t` issuers working together hold the key, so they can compute any known person's ID at any site.
     Because the identity has low entropy, they can also try every possible identity (§4). HALP's issuer cannot compute an ID even
     with its whole key.
  2. **A later quantum computer.** With one recorded SyRA signature, a quantum computer recovers **the person's real identity**,
     not only links between sites (§4, [A]). In HALP it must break Poseidon.
- **HALP's credential has attributes; SyRA has none.** SyRA certifies only the identity. Attributes need a second credential (§7 of
  the paper). HALP's issuer signs attributes, but showing them at login is **designed, not finished** (overview §10 item 6).
- **Performance, same machine, same library (arkworks 0.4), same curve (BLS12-381), Rust, one core [M].** The two prove
  **different statements**, so this document gives no ratio between them.
  - **SyRA proves faster:** 13.6 ms; HALP 107.2 ms (HALP's benchmark prototype, circuit witness included).
  - **HALP verifies faster:** 4.7 ms; SyRA 22.7 ms.
  - **HALP's login is smaller:** 1,136 B; SyRA 5,840 B.
- **HALP as shipped (JavaScript) is slower on both:** 571 ms to prove and 103 ms to verify, against SyRA's 13.6 ms and 22.7 ms in Rust.
- **Issuance:** SyRA's grows with the square of the number of issuers. With 150 of 300 issuers it takes 86 s on one core for all
  issuers together [M]; HALP takes 120 ms [M]. It happens once per person.
- **The authors' numbers hold.** The signature size is exactly the paper's (5.703 KB). Login times are within 1.3× of theirs, and
  issuance within 0.9 to 1.2× at every size (§5.5).

## 2. What each system is

**SyRA.** `n` issuers share a key `isk` (Shamir, threshold `t`). A user with identity `s` (a national ID number, for example) runs a
multiparty computation with `t` issuers and gets `usk = g^{1/(isk+s)}` and `usk_hat = ĝ^{1/(isk+s)}`: a Dodis–Yampolskiy VRF of
`s`, in both source groups. No issuer learns `s`, and none stores anything. To sign message `m` at context `ctx`, the user publishes
the pseudonym `T = e(H(ctx), usk_hat)` and a Sigma proof that `usk_hat` is a valid key under `ivk`. The proof uses ElGamal
encryptions of `usk` and `usk_hat` under the issuer's `W`, `Ŵ` (Fig. 9).

**HALP.** The issuer blindly signs a secret `ms` with the attributes (BBS+). At each site the wallet sends
`Nf = Poseidon(ms, domainHash)` and proves that this `ms` is the one in the credential (BBS+ proof, link, small Groth16 proof).

| | HALP | SyRA |
|---|---|---|
| ID per site | `Poseidon(ms, domainHash)` | `e(H(ctx), ĝ^{1/(isk+s)})` [P] |
| Number of sites | Unlimited, constant cost | Unlimited, constant cost [P] |
| Daily IDs | Built | Possible: put the day in `ctx` [A]. The wallet must check the day, as in HALP |
| Where the ID secret comes from | Random `ms`, chosen by the wallet | The real identity `s`, through a VRF keyed by the issuers |
| One ID per person and site | **No:** a second credential gives a second ID (R-2) | **Yes**, if the issuers check the identity [P] |
| A ban survives a new credential | **No** | **Yes:** the key is always the same [P] |
| Losing the key | The IDs are lost | Run issuance again and get the same key back [P §7] |
| Issuers | One | `t` of `n`, threshold [P] |
| The issuers store something per user | No | No [P] |
| Who can compute a user's IDs | Nobody but the user | The user, and any `t` issuers working together (§4) |
| Attributes, selective disclosure | Signed with BBS+; showing chosen ones is designed. Not finished: a login carries only their hashes, with no field for the readable text yet (overview §10 item 6) | **None** [P] |
| Revocation by the issuer | None | Sketched, not built: publish `usk_hat`. This also links all of the user's old signatures [P §7] |
| Trusted setup | **Yes**, Groth16, one per circuit | None: Sigma proofs with Fiat–Shamir [P] |
| Security proof | Arguments only | UC proof, static corruption of up to `t − 1` issuers [P §6] |
| Forgery by a quantum computer | Possible | Possible |
| Privacy against a later quantum computer | Must break Poseidon: search for `ms`, about 2^127 steps for one person | **No:** one signature reveals the identity `s` (§4) [A] |
| Curve, library | BLS12-381, arkworks 0.4 (Rust benchmark); snarkjs and noble (product) | BLS12-381, arkworks 0.4 [R] |

## 3. Limitations of SyRA that HALP addresses

| # | Limitation | Evidence | HALP |
|---|---|---|---|
| 1 | **`t` colluding issuers can identify users.** They hold `isk`, so for any identity `s` they can compute `T` at any site. `s` has low entropy, so they can try them all | Construction (Fig. 9) [P]; footnote 5 says this for one issuer [P]; [A] | The issuer cannot compute `Nf`, even with its whole key |
| 2 | **A later quantum computer recovers the identity** from one recorded signature | §4 [A] | Must break Poseidon |
| 3 | **No attributes** | §7 leaves it to a second credential [P] | BBS+ signs attributes; showing them is designed, not finished |
| 4 | **Larger login, slower to verify** | 5,840 B and 22.7 ms [M] | 1,136 B and 4.7 ms in the Rust benchmark [M] |
| 5 | **Issuance needs `t` issuers online, and grows with `t²`** | 86 s for 150 of 300, one core [M] | One issuer, 120 ms [M] |
| 6 | **Whoever created `W` can link everything.** `W` encrypts `usk`, which is the same in every signature | §4 [R, A] | The login hides `ms` whatever keys the issuer or the setup chose, if the wallet runs its key and proof checks (overview §5.8, §11.5; G-15) |

**About 1.** This is how SyRA is built, not a bug: the issuers are the VRF key holders. The paper protects against fewer than `t`
of them. HALP's claim is stronger: no issuer can link at all.

**About 6.** In the code, the issuer makes `W` and `Ŵ` itself as random points (`setup.rs`, `IssuerPublicKey::new`). An honest
issuer does not know their discrete logs, but users cannot check this. An issuer that chose `W = g^ω` could decrypt
`usk = C2 · C1^{-ω}` from any signature. `usk` does not depend on the site, so the issuer could link every signature of one user.
The paper assumes the discrete logs are unknown (§4). The code's own comment suggests hashing `W` to the curve. **That is a
deployment rule for SyRA, not a flaw in its proof.**

## 4. Limitations of HALP next to SyRA

| # | Limitation of HALP | SyRA |
|---|---|---|
| A | **No Sybil resistance:** a person can get a second credential, and so escape a ban (R-2) | The key is fixed by the real identity; a ban stays |
| B | **One issuer** | `t` of `n` issuers, no single point of trust |
| C | **Trusted setup.** Whoever keeps the setup secret can forge (R-3) | None |
| D | **No written proof** | UC proof |
| E | Losing `ms` loses all IDs | The key can be recovered by running issuance again |
| F | Proving is slower: 107.2 ms in the Rust benchmark, 571 ms in JavaScript | 13.6 ms |

**Why a later quantum computer recovers the identity in SyRA** [A]. The pseudonym is `T = e(Z, ĝ^x)` with `Z = H(ctx)` and
`x = 1/(isk + s)`. With discrete logs (Shor):

1. take `z` from `Z = g^z`;
2. take `z·x` from `T = e(g, ĝ)^{z·x}`, so `x`. `x` is the same at every site, so all signatures of the person are linked;
3. take `isk` from the public `ivk = ĝ^{isk}`. Then `s = 1/x − isk`: the national ID number.

So for SyRA, "record now, link later" becomes "record now, **identify** later". The same holds for every discrete-log pseudonym
built from a real identity. HALP's `ms` is random and not tied to an identity. A quantum computer must find it inside Poseidon.

**Do not use these as differences:**

- *Bans at one site.* Both have them: a site can keep a list of `T` as it keeps a list of `Nf`. SyRA's bans are stronger
  (limitation A).
- *An issuer that stores nothing.* Both issuers keep no per-user state.
- *Unlimited sites at constant cost.* Both have it.
- *Speed in general.* SyRA proves faster. HALP verifies faster and is smaller. Name which one.

**What does separate HALP:** issuers that cannot link, privacy against a later quantum computer, attributes in the credential (showing them is not
finished), and size and verification time (in Rust).

## 5. Performance

### 5.1 What was measured

The paper's acknowledgement credits Lovesh Harchandani with the implementation. It is public: crate `syra` 0.3.0 in
`docknetwork/crypto`, at commit `224f195` (the latest, 2 October 2025; the last change to `syra/` is from 10 August 2025). We ran it
unchanged:

1. **The paper's signature** (`pseudonym.rs`, Fig. 9 and 10). **Check:** it serializes to 9 elements of GT, 2 ElGamal
   ciphertexts, 2 commitments and 7 scalars: 5,840 B = 5.703 KB, **exactly** the paper's Table 1.
2. **A cheaper variant** in the same crate (`pseudonym_alt.rs`). Its own comment says it "doesn't have a security proof yet". It is
   shown only for completeness.
3. **Threshold issuance** (`threshold_issuance.rs`), with the authors' parameters (OT extension with κ = 256, 80-bit statistical
   security). All `t` issuers run in one process, as in their benchmark.
4. **HALP** in the same session: the Rust login of `evaluation/vega/halp-native`, a benchmark prototype, and the wallet SDK. The Rust
   login computes its circuit witness (0.1 ms); on 20 inputs it equals the JavaScript wallet's on every wire
   (`docs/vega-comparison.md` §5.2).

**Tests:** the authors' 5 tests pass. Our harness checks that a signature is refused with another message, another site, a changed
pseudonym, and each changed response. It also checks that the same site gives the same pseudonym and another site a different one,
and that a key fails for another identity.

### 5.2 Login: same machine, same library, Rust, one core [M]

**Same machine, different statements, so no ratio is given.** HALP proves that the ID comes from the secret in a credential of this
issuer; SyRA proves that it comes from the one key of an identity.

| | HALP, Rust prototype | SyRA (paper) | SyRA alt (no proof) |
|---|---|---|---|
| Prove | 107.2 ms | 13.6 ms | 4.5 ms |
| Verify without parsing | 4.0 ms | 14.3 ms | — |
| Verify with parsing | 4.7 ms | 22.7 ms | 8.4 ms |
| Size | 1,136 B | 5,840 B | 1,986 B |

With 12 threads: HALP proves in 37.4 ms, SyRA in 13.8 ms. SyRA gains nothing from threads; verification does not change.

**Why SyRA verifies slowly.** The proof has 9 elements of GT. Parsing checks that each is in the right subgroup, and arkworks 0.4
does this with a full exponentiation: 8.4 ms of the 22.7 [M]. A faster membership test would cut this, but not the 14.3 ms of
pairings and GT exponentiations, which is still more than HALP's 4.0 ms.

**Why HALP proves slowly.** 95 % of HALP's 107.2 ms is Groth16 (102.3 ms). The BBS+ proof and the link take 2.8 ms,
the circuit witness 0.1 ms. SyRA has no
SNARK, because its pseudonym is algebraic. HALP's is a Poseidon hash, which needs one.

### 5.3 HALP as it is built today: JavaScript [M]

| | HALP, wallet SDK, one core | SyRA, Rust, one core |
|---|---|---|
| Prove | 571 ms | 13.6 ms |
| Verify with parsing | 103 ms | 22.7 ms |

**HALP's product is slower than SyRA on both.** The languages differ, so this is not a property of the schemes.
The numbers are from this session; the main evaluation run of 2026-12-28 gives 546 ms and 97 ms (overview §5.10), and the paper
should use those.

### 5.4 Issuance [M]

All `t` issuers in one process, one core, `t = n/2` as in the paper's Fig. 11, issuers know `s` as in the authors' benchmark.
Median of 10 runs (5 for 30-of-60; 3 for 50 and 70; 2 for 150).

| Issuers | Issuers' MPC, all together | Each issuer, approximately [C] | User: combine + check key | One-time base OT setup, 12 threads |
|---|---|---|---|---|
| 5 of 10 | 81 ms | 16 ms | 1.4 + 3.2 ms | 0.2 s |
| 15 of 30 | 0.82 s | 55 ms | 1.4 + 3.2 ms | 1.8 s |
| 30 of 60 | 3.4 s | 0.11 s | 1.4 + 3.2 ms | 7.3 s |
| 50 of 100 | 9.4 s | 0.19 s | 1.5 + 3.1 ms | 19.6 s |
| 70 of 140 | 18.6 s | 0.27 s | 1.5 + 3.2 ms | 39.7 s |
| 150 of 300 | 86.4 s | 0.58 s | 1.7 + 3.2 ms | 191 s |

- "Each issuer" divides by `t`. Each issuer runs a two-party multiplication with each of the others, so its work grows with
  `t`, and the total with `t²`. Network rounds are not included. The size of the messages was not measured.
- With `s` secret-shared (closer to the paper): 0.81 s for 15 of 30, 9.4 s for 50 of 100. The same, because the work is the same.
- **Not in these numbers:** the user's commitments to the shares, the zero-knowledge proof that they share `s`, and the proof of
  personhood (for example an X.509 certificate on `s`, Fig. 6). **The code has none of them** (§6). A proof about a certificate in
  zero knowledge may cost more than everything above.
- **Run it on one core.** With 12 threads the authors' code is 5.4× **slower** (4.5 s for 15 of 30): it spawns many very small
  tasks [M].
- HALP: blind issuance and unblinding, wallet SDK, 120 ms [M]. Do not divide: different languages, and SyRA's numbers include
  many issuers.

### 5.5 The authors' own numbers [P]

MacBook Pro, M3 Max, 16 cores, Rust, BLS12-381. Medians of 10.

| | Paper | Here, one core [M] | Here / paper |
|---|---|---|---|
| Sign | 10.42 ms | 13.6 ms | 1.30 |
| Verify | 11.24 ms | 14.3 ms without parsing, 22.7 ms with | 1.27 (without parsing) |
| Size | 5.703 KB | 5.703 KB (5,840 B) | 1 |
| Issuance, 5 of 10 | 0.0653 s | 0.081 s | 1.24 |
| Issuance, 15 of 30 | 0.889 s | 0.823 s | 0.93 |
| Issuance, 30 of 60 | 2.823 s | 3.40 s | 1.20 |
| Issuance, 50 of 100 | 8.03 s | 9.43 s | 1.17 |
| Issuance, 70 of 140 | 15.73 s | 18.6 s | 1.18 |
| Issuance, 150 of 300 | 73 s | 86.4 s | 1.18 |
| Combining shares, 5 of 10 / 150 of 300 | 1.08 / 1.29 ms | 1.40 / 1.70 ms | 1.3 |

The paper's verification time apparently does not include parsing. Its issuance figure matches the one-core run, not the 12-thread
run. **We reproduce the paper.**

## 6. Weak points of each paper claim

**SyRA:**

- **The code does not enforce Sybil resistance.** Issuance has the multiplication only: no commitments to the shares, no proof
  that they share `s`, no proof of personhood, and none of the checks of `F_mul` (§4 of the paper). A comment in
  `threshold_issuance.rs` (line 118) leaves this for later. With this code a user can send shares of any `s` and get as many keys
  as wanted [R]. The paper's protocol has the checks; the code does not.
- The personhood relation is left open on purpose (§3). Its cost is not in any measurement.
- `W` and `Ŵ` must have unknown discrete logs; in the code the issuer makes them (§3, item 6).
- Static corruption only. Adaptive corruption and forward secrecy are open (§3, §6).
- Revocation is only sketched. It reveals `usk_hat` and so links all old signatures of the revoked user (§7).
- The OT-based multiplication needs a pairwise setup between issuers that grows with `n²`: 191 s for 150 issuers on 12 threads [M].

**HALP:** no written proof, a development setup key, one issuer, no Sybil resistance (R-2), no issuer revocation, and its own BBS+
instead of the CFRG standard.

## 7. What this means for the paper

1. **Cite SyRA as the answer to R-2.** Overview §12 already lists "`ms` derived from the identity by a threshold OPRF (R-2 option 2, as
   SyRA does)". Say plainly that SyRA gives the Sybil resistance HALP lacks, and what it costs: issuers who can link when `t` of them
   collude, and a key that is a discrete-log function of a low-entropy identity.
2. **The quantum difference is real here, and larger than for discrete-log pseudonyms in general:** SyRA's pseudonym leads to the
   *identity*, not only to links. This is HALP's clearest advantage over SyRA.
3. **Do not claim speed.** SyRA proves faster in the same library (13.6 ms; HALP 107.2 ms). HALP's advantages are verification
   (4.7 ms in Rust; SyRA 22.7 ms) and size (1,136 B; SyRA 5,840 B). Give the numbers side by side, without ratios.

### Text the paper may use

> SyRA (Crites et al., CCS 2025) derives a user's key from a real-world identity through a threshold Dodis–Yampolskiy VRF, so
> that each person holds exactly one key and has one pseudonym per context, without issuers keeping state. It provides the Sybil
> resistance that HALP lacks, and needs no trusted setup. The price is privacy: any `t` issuers together can compute the pseudonym
> of a known identity at any context, and because the pseudonym is a pairing value of a low-entropy identity, an adversary able to
> compute discrete logarithms recovers that identity from a single recorded signature. HALP's per-site identifiers are Poseidon
> outputs of a secret that the issuer signs blindly; no issuer can compute them. HALP's credential also carries attributes, which
> SyRA leaves to a second credential; showing them in readable form is designed but not finished in our implementation. The two
> systems prove different statements, so we report their costs side by side and give no ratio. On the same machine and library (arkworks,
> BLS12-381, one core), SyRA signs in 13.6 ms, and a benchmark prototype of HALP, witness generation included, proves in
> 107.2 ms; HALP verifies in 4.7 ms against 22.7 ms, and sends 1,136 B against 5,840 B.

Footnote: HALP's figure is from a Rust benchmark prototype. The JavaScript wallet SDK takes 546 ms to prove and 97 ms to verify
(main evaluation run, overview §5.10).

## 8. How it was measured, and limits

- Code: `evaluation/syra/` (`setup.sh`, then `bench.sh`, 25 minutes; `bench.sh quick` skips 150 of 300). The login
  numbers come from `evaluation/results/bench-syra/2026-12-30-with-witness/`, made with the commands of `bench.sh`. The issuance numbers,
  HALP's 120 ms included, come from the earlier run directly in `evaluation/results/bench-syra/`, whose Rust login had no witness. **Not** part of `evaluation/run-all.sh` or `RESULTS.md`.
- Laptop with an i5-1235U. Logins on one core pinned to CPU 2, medians of 15 after one warm-up. Load about 1.7 for the logins
  and between 2.5 and 2.8 for the issuance, mostly a browser. Run on 30 December 2026: issuance 05:42 to 05:53, logins 06:19 to 06:20.
- On one core the Rust logins agree with the earlier run within 3 %. HALP's JavaScript numbers are 5 to 7 % higher than before.
- **Fairness.** Both use arkworks 0.4 with the same assembly backend and `target-cpu=native`, in one build setup. SyRA's harness
  hashes the site name inside the timed prove and verify; HALP's Rust login computes P, Nf and its circuit witness inside the timed
  prove, but takes the site's `domainHash` as known.
- SyRA's message to sign is a 32-byte nonce, bound by the Fiat–Shamir hash, as in the authors' test.
- Not measured: issuance over a network, the size of issuance messages, memory on a phone, the personhood proof, the
  revocation sketch.

## Corrections

2026-12-30:

- HALP's Rust login now computes and times its circuit witness (0.1 ms). The estimate with the 31 ms JavaScript witness added
  (137 ms) is removed.
- The logins of both systems were measured again in one session. All login numbers use it. Issuance was not repeated: it does
  not depend on this change.
- The JavaScript numbers name their run; the paper text uses the main evaluation run.

2026-12-31, same rules as in `docs/vega-comparison.md`:

- No speed or size ratios between HALP and SyRA any more; they prove different statements. The measured numbers are unchanged.
- §1–§4, §7: showing attributes in HALP is designed but not finished.
- §7: the point asking to fill the SyRA row of overview §13.2 is removed; the row is filled.
