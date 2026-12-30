# HALP against NACRE

2026-12-30, corrected the same day and on 2026-12-31 (lists at the end). NACRE is Barreto, Cardoso, Ray and Simplicio, "NACRE: Non-transferable Anonymous Credentials with optional
anonymity Revocation from supersingular Elliptic-curve isogenies", ePrint 2026/3203, version of 3 December 2026, 79 pages.
Read: §1–§11, Appendix F, and parts of Appendices B and E; not the proofs in Appendices A and C. A preprint, not peer reviewed as far as we know.

Marks: **[M]** measured here, **[P]** number or statement from the paper, **[R]** read in their code, **[C]** computed,
**[A]** argued, not proved. kB = 1,024 bytes, as in the authors' code [R].

## 1. Result

- **NACRE does the same job as HALP, and more.** It has an issuer credential, a stable ID per site, and an issuer that never
  learns the secret behind the ID. FAB, zk-promises, ShadowPath and Vega each lack at least one of these. **It is HALP's
  closest competitor on features.**
- **NACRE is stronger on security and features:** forgery is also meant to resist quantum computers, no trusted setup, issuer
  revocation, hidden statements ("over 18"), hidden expiry, optional non-transferability, and written proofs.
- **HALP's login is much smaller:** 1,136 B [M]; NACRE's is 226 kB [P].
- **Speed: only a lower bound for NACRE can be measured**, because its prover is not public (§5.1). On this laptop, one core,
  both in Rust [M]: HALP's *whole* login, circuit witness included, takes 105 ms in a benchmark prototype; *one part* of NACRE's
  proof already takes 811 ms. HALP proves faster, but the two prove **different statements**, and one side is only a floor, so
  this document gives no ratio between them.
- **Verification: no large gap is shown.** HALP 4.6 ms in Rust; the same part of NACRE 5.3 ms. The paper gives 26 ms for all of
  NACRE, on another machine.
- **HALP as shipped (JavaScript) verifies in 98 ms**, slower than NACRE's published 26 ms.
- **The paper must not present "unlinkable against a quantum computer, for any number of sites" as something only HALP has.**
  NACRE has it too (§4).

## 2. What each system is

**NACRE.** The issuer signs the attributes with a variant of SQIsign, a post-quantum signature. At each site the user sends a
zero-knowledge proof that she holds such a signature, and `nym = H(s, scope)`, where `s` is her secret. The proof system uses
only hashes (a sumcheck, opened with zero-knowledge WHIR).

**HALP.** The issuer blindly signs a secret `ms` with the attributes (BBS+). At each site the wallet sends
`Nf = Poseidon(ms, domainHash)` and proves that this `ms` is the one in the credential (BBS+ proof, link, small Groth16 proof).

The ID is the same idea in both: an algebraic hash of a secret and the site name, checked in zero knowledge.

| | HALP | NACRE |
|---|---|---|
| ID per site | `Poseidon(ms, domainHash)` | `Poseidon2(s, scope)` [P §8.1] |
| Number of sites | Unlimited, constant cost | Unlimited, constant cost [A] |
| Daily IDs | Built | Possible: put the day in `scope` [A] |
| Issuer learns the ID secret | No: blind signature on `ms` | No: signs the commitment `H(s, r)` [P §8.1] |
| Issuer sees the other attributes | Yes | Yes; optional blind issuance hides them [P §8.5] |
| Ban by one site | Built: the site's own list of `Nf` | Not described; a list of `nym` would do the same [A] |
| Revocation by the issuer | **None** | Denylist, 1.6 million entries, no change at issuance [P §8.1] |
| Show chosen attributes | Designed. Not finished: a login carries only their hashes, with no field for the readable text yet (overview §10 item 6) | Yes [P] |
| Prove a statement on a hidden value | **No** | Yes, any circuit [P] |
| Hidden expiry | **No.** Showing the date is designed, not finished; the issuer cannot expire a credential yet (overview §10 item 6, §6.4) | Yes [P §8.1] |
| Against lending a credential | None | Optional: bound to the user's MIKE key [P §8.3] |
| A trusted party can identify a user | Not possible | Optional, visible to the user [P §8.4] |
| Signature | BBS+ on BLS12-381 | SQIsign with Poseidon2 as its hash |
| Trusted setup | **Yes**, Groth16, one per circuit | None [P] |
| Forgery by a quantum computer | **Possible** | Assumed hard; proofs in the classical random-oracle model [P §8.7] |
| Linking by a later quantum computer | Must search for `ms`, about 2^127 steps for one person | Must search for `s`, 326 bits, about 2^163 steps [A] |
| Security proofs | Arguments only | Written proofs, with open points (§6) |

## 3. Limitations of NACRE that HALP addresses

| # | Limitation | Evidence | HALP |
|---|---|---|---|
| 1 | **Large logins** | 226 kB; smallest setting 178 kB [P Tables 5, 6] | 1,136 B |
| 2 | **Slow to prove** | 2.6 s on a server core [P]; at least 0.8 s here [M] | 105 ms in the Rust benchmark, 549 ms in JavaScript [M] |
| 3 | **Revocation has a cost for users**: after each new revocation the user needs a new path | §8.1 [P] | Nothing to fetch; but no issuer revocation either |
| 4 | **Non-transferability needs a public registry** that changes at every enrolment | §8.8 [P] | Not offered |

Only 1 and 2 are real advantages of HALP. In 3 and 4 NACRE pays for something HALP does not have.

What 1 means in practice [C]: at 10 Mbit/s upload a NACRE login needs 185 ms to send, a HALP login 1 ms. A site with one million
logins a day receives 231 GB or 1.1 GB.

## 4. Limitations of HALP next to NACRE

| # | Limitation of HALP | NACRE |
|---|---|---|
| A | **A quantum computer can forge logins and credentials, and so escape bans** | Built on assumptions believed to resist it |
| B | **Trusted setup.** Whoever keeps the setup secret can forge (R-3) | None |
| C | **No issuer revocation, no hidden expiry** | Both, for +0.2 s or a few gates [P] |
| D | **No hidden statements.** The design can only show signed values, and showing them is itself **not finished** (overview §10 item 6) | Any circuit |
| E | **No written proofs** | Theorems for unforgeability, unlinkability, revocation, non-transferability |
| F | Nothing stops lending a credential | Optional binding, 245 kB and 5.7 s [P] |

**Do not use these as differences:**

- *Quantum privacy, or "any number of sites".* Both have it, by the same method. NACRE's is slightly better: a longer secret,
  and no setup key that a malicious party could have built.
- *An issuer that cannot link.* Both have it, even if the issuer works with the sites.
- *Bans.* HALP has them built and tested, but NACRE's `nym` allows the same list.
- *One account per person.* Without extra measures, a second credential gives a second ID in both. NACRE solves it if
  the registry accepts one key per person [P §8.8]; HALP's fix (R-2) is designed but not built.

**What does separate HALP:** size, proving time, and well-studied pairing assumptions instead of recent isogeny ones.

## 5. Performance

### 5.1 What could be measured, and what could not

**NACRE's prototype cannot be run.** One author's fork of `sqisign-rs` contains `nacre-update/`: 3 of the prototype's 15 Rust
files, the circuit among them. The proof system is missing, and the README points to `nacre-software.zip`, which is not there [R].

But the paper builds on two public libraries, so three things can be measured here:

1. **The opening of the proof.** This is the zero-knowledge WHIR step that every NACRE login contains. We run the authors'
   library (`zo0k`, at the commit the paper names) with the paper's field, hash (SHAKE128), table size, code rates and
   128-bit security. **Check:** the library then chooses 86, 54 and 35 queries, and 76, 47 and 30 with grinding. These are
   exactly the paper's numbers (§9.3).
2. **SQIsign** (`sqisign-rs`): what the issuer does, apart from the changed hash.
3. **HALP**, in the same session: the Rust login of `evaluation/vega/halp-native`, a benchmark prototype, and the wallet SDK. The
   Rust login computes its circuit witness (0.1 ms); on 20 inputs it equals the JavaScript wallet's on every wire
   (`docs/vega-comparison.md` §5.2).

The opening is a **floor**: a full NACRE login also builds the witness, runs the sumcheck over the tables, commits a second time
and rebuilds the public tables in the verifier. None of that is in our numbers.

### 5.2 Same machine, same language (Rust), one core [M]

**Different statements, and a whole login next to a part of one, so no ratio is given.**

| | HALP, **whole** login, witness included | NACRE, **opening only** |
|---|---|---|
| Prove | 105 ms | ≥ 811 ms |
| Verify with parsing (no clear gap) | 4.6 ms | ≥ 5.3 ms |
| Size | 1,136 B | ≥ 175.6 kB |

NACRE's other settings do not change the picture:

| NACRE setting | Queries | Opening: prove | Opening: verify | Opening: size | Whole login, paper [P] |
|---|---|---|---|---|---|
| Balanced (default) | 86, 54, 35 | 811 ms | 5.3 ms | 175.6 kB | 226 kB, 2.6 s, 26 ms |
| Balanced, 16-bit grinding | 76, 47, 30 | 954 ms | 4.6 ms | 156.1 kB | 202 kB, 2.9 s, 25 ms |
| Fast | 87, 67, 40 | 638 ms | 5.7 ms | 188.9 kB | 240 kB, 2.0 s, 27 ms |
| Small | 65, 44, 35 | 1,373 ms | 4.2 ms | 151.8 kB | 198 kB, 4.4 s, 24 ms |

Even in the fast setting, the opening alone takes longer than HALP's whole login. In all four settings our opening is 76 to 79 % of the published
size, which fits: the second Merkle tree, the salts, the sumcheck and the column values are missing. **The published sizes are
therefore credible** [C].

### 5.3 HALP as it is built today: JavaScript [M]

| | HALP, wallet SDK | NACRE, opening only, Rust | NACRE, whole login [P], other machine |
|---|---|---|---|
| Prove, one core | 549 ms | ≥ 811 ms | 2.6 s |
| Verify with parsing | **98 ms** | ≥ 5.3 ms | **26 ms** |

HALP's JavaScript prover still takes less time than NACRE's opening. **Its verifier is probably slower than NACRE's.** HALP's Rust login is a
benchmark prototype, not the product. The numbers in this table are from this session; the main evaluation run of 2026-12-28 gives
546 ms and 97 ms (overview §5.10), and the paper should use those.

### 5.4 Issuance

| | Time | Size |
|---|---|---|
| SQIsign key generation, Rust [M] | 8.4 ms | public key 83 B |
| SQIsign signature, Rust [M] | 24.6 ms | 200 B |
| SQIsign verification, not anonymous, Rust [M] | 2.9 ms | |
| HALP issuance, wallet and issuer, JavaScript [M] | 126 ms | |

Do not divide: the languages differ, and NACRE's user also checks the witness at issuance. Both are done once per credential,
and neither is a problem.

### 5.5 The authors' own numbers [P]

One core of a 2.8 GHz Xeon server, level I, no grinding, median of 3. **Do not divide these by HALP's numbers.**

| Login | Size | Prove | Verify |
|---|---|---|---|
| 8 attributes, 2 shown, one hidden range check | 226 kB | 2.6 s | 26 ms |
| + issuer denylist | 226 kB | 2.8 s | 38 ms |
| + non-transferable (MIKE key) | 245 kB | 5.7 s | 51 ms |
| + a manager can identify the user | 375 kB | 77 s | 286 ms |
| 8 attributes, level III | 513 kB | 8.7 s | 81 ms |
| 8 attributes, level V | 863 kB | 15.7 s | 162 ms |

HALP's login discloses one of ten signed messages, as a hash without its readable text, and has no hidden statement. NACRE's login above does more. The extra hidden check
costs NACRE almost nothing, because signature verification dominates.

## 6. Weak points of each paper claim

**NACRE** (all stated by the authors):

- That the circuit accepts only valid signatures is tested, not proved (§11).
- One adaptation in the extraction proof is described but not written out in full (Remark 45).
- Proofs are in the classical, not the quantum, random-oracle model (§8.7).
- Poseidon2 on such large fields has little cryptanalysis (§9.2). HALP's Poseidon has the same kind of gap against quantum attacks.
- MIKE, used for the two optional features, is very recent (§8.4). The basic login does not need it.
- Users must all see the same denylist root, or an issuer can split them into groups (§8.8).

**HALP:** no written proof, a development setup key, no login over HTTP yet, and its own BBS+ instead of the CFRG standard.

## 7. What this means for the paper

1. **Move the claim** from "quantum-safe unlinkability for any number of sites" to that property **at about 1 kB and 0.1 s, on
   pairing-based credentials** (the time is from the Rust benchmark). NACRE gives a stronger guarantee with a 226 kB login.
2. **Explain why privacy first is reasonable:** forging needs a quantum computer at login time, so the system can be replaced
   before that; linking works on old records.
3. **Expect the question "why not NACRE?"** Answer: size and proving time today, on assumptions studied for longer. If a
   site needs quantum-safe forgery protection or issuer revocation now, NACRE is the better choice. Say so.

### Text the paper may use

> NACRE is the closest system in functionality: it derives per-scope pseudonyms by hashing a secret that the issuer never
> learns, and so also gives cross-site unlinkability that does not rest on discrete logarithms, for any number of sites. Its
> guarantees are stronger than ours: its unforgeability rests on assumptions believed to resist quantum attacks, it needs no
> trusted setup, and it supports issuer revocation and predicates on hidden attributes. HALP offers neither, and showing
> readable attributes is designed but not finished in our implementation. HALP occupies a different point: it
> protects privacy, but not unforgeability, against quantum adversaries, and in exchange a login is 1.1 kB instead of 226 kB.
> NACRE's prover is not public, so we measured only the opening of its proof, using the authors' library and parameters. On the
> same core and in the same language, that part alone takes 811 ms, against 105 ms for a whole HALP login in our
> Rust benchmark, witness generation included. The two prove different statements, so we give no ratio.

Footnote: HALP's figure is from a Rust benchmark prototype; the JavaScript implementation takes 546 ms to prove and 97 ms to
verify (main evaluation run, overview §5.10).

## 8. How it was measured, and limits

- Code: `evaluation/nacre/` (`setup.sh`, then `bench.sh`, 2 minutes). Every measured number above comes from
  `evaluation/results/bench-nacre/2026-12-30-with-witness/`, made with the commands of `bench.sh`. The files directly in `bench-nacre/`
  are the earlier run, whose Rust login had no witness. **Not** part of `evaluation/run-all.sh` or of `RESULTS.md`.
- Laptop with an i5-1235U, one core pinned to CPU 2, medians of 15 after one warm-up, load about 1.6. The openings
  agree with the earlier run within 3 %, except with grinding, which is a random search: 954 ms now, 843 ms before.
- **Our part of the NACRE measurement:** the glue between the two libraries, and the encoder for the codes (a standard radix-2
  transform). Tests pass for the field and the codes; proofs are refused for a changed value, a changed point and 40 changed
  bytes.
- **Is the floor fair?** Our multiplication takes 57 ns, against 48 ns when the library is called directly. If all the time were
  multiplications, a perfect version would take about 677 ms [C], still longer than HALP's whole login. A better encoder could
  lower it further. This is a floor for the published parameters, not for every possible implementation.
- `zo0k` is a reference implementation. The authors use their own modified copy.
- The version of `sqisign-rs` is from 15 December; the paper names none.
- Not measured: a whole NACRE login, memory (3.5 GB for its largest statement [P]), 12 threads, phones, the network.

**To replace the floor by real numbers:** ask the authors for `nacre-software.zip`. The published scripts then run every
statement of the paper.

## Corrections

2026-12-30:

- HALP's Rust login now computes and times its circuit witness (0.1 ms). Before, the text called it a whole login although the witness
  was missing. The estimate with 31 ms added is removed.
- NACRE's opening and HALP were measured again in one session. All measured numbers use it.
- The JavaScript numbers name their run; the paper text uses the main evaluation run.

2026-12-31, same rules as in `docs/vega-comparison.md`:

- No speed or size ratios between HALP and NACRE any more; they prove different statements. The measured numbers are unchanged.
- §2, §4, §5.5, §7: showing attributes and expiry dates in HALP is designed but not finished.
