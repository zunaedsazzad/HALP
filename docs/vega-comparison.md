# HALP against Vega

2026-12-30, corrected the same day (list at the end). Vega is Kaviani and Setty, "Vega: Low-Latency Zero-Knowledge
Proofs over Existing Credentials", IEEE S&P 2026, pp. 1951–1969, read in full. Code: `github.com/microsoft/vega-prover` at `d983f09`.

Marks: **[M]** measured here, **[P]** number or statement from the paper, **[R]** read in their code, **[C]** computed,
**[A]** argued, not proved.

## 1. Result

- **They answer different questions.** Vega: "does this person hold a valid government ID that says over 18?" HALP: "which
  account is this at my site, and have I banned it?"
- **HALP adds** a stable ID per site (one per credential) and bans by the site. Vega has neither.
- **Vega adds** four things HALP lacks: it works with driving licences that already exist, needs no trusted setup, is bound
  to the phone's secure hardware, and proves "over 18" without showing a value. **The paper must say so.**
- **Cost, same laptop, both in Rust, one core** [M]: HALP takes 106 ms to prove and 4.7 ms to verify, with a login of
  1,136 B. Our reconstruction of Vega's circuit takes 308 ms and 55.2 ms, with a proof of 94,703 B. The two prove
  **different statements**, so this document gives no ratio between them.
- **HALP as it is built today takes longer than that**: the wallet SDK is JavaScript and needs 553 ms to prove and 97 ms to
  verify. The Rust login is a benchmark prototype. Always name the language next to a time.
- HALP's credential was designed for this proof; Vega proves things about a credential that nobody designed for it. Our
  reconstruction of Vega's circuit has about 968,000 constraints, HALP's circuit 1,125 (HALP checks its credential
  outside the circuit). HALP is **not** "a better Vega".
- **Vega's figures measured here come from our reconstruction of Vega's circuit.** The authors published the prover, not the
  credential circuits (§5.1).

## 2. What each system is

**Vega.** The holder has an ordinary mobile driving licence (mDL), signed by the state with ECDSA. The wallet proves in zero
knowledge: the signature is valid, the licence has not expired, the holder is old enough, and the phone's key signed this
website's nonce. Two ideas make it fast. *Fold and reuse*: work that depends only on the licence is done once and
re-randomised for each website, and the 32 SHA-256 blocks are folded into one. *Lookups*: the circuit reads fields from
the licence bytes without parsing the format.

**HALP.** The issuer blindly signs a secret `ms` together with the attributes (BBS+). At each site the wallet shows
`Nf = Poseidon(ms, domainHash)` and proves that this `ms` is the one in the credential. The website uses `Nf` as the account
and looks it up in its own ban list.

| | HALP | Vega |
|---|---|---|
| Question answered | Who is this at my site? Banned here? | Valid ID? Old enough? |
| Credential | New: BBS+ with a hidden secret | Existing: mDL, ECDSA P-256 and SHA-256 [P] |
| Issuer must change | Yes | No [P] |
| ID per website | Yes, stable (or daily), one per credential | None |
| Ban by a website | Yes | None |
| Issuer revocation | None | Not built; named as a possible extra check (§5.2) [P] |
| Expiry | Designed: the wallet shows the date. Not finished: a login carries no readable date yet, and the issuer cannot expire a credential yet (overview §10 item 6, §6.4) | Proved, date stays hidden [P] |
| Attributes | Designed: shows chosen values. Not finished: a login carries only their hashes, with no field for the readable text yet (overview §10 item 6) | Proves a statement; value stays hidden [P] |
| Two visits to one website | Linkable by design | Unlinkable [A] |
| Two different websites | Unlinkable [A] | Unlinkable [A] |
| Issuer works with the websites | Covered: it never sees `ms` [A] | Covered: the proof carries nothing that repeats [A] |
| Bound to the phone's secure hardware | No | Yes; the paper used a mock device [P] |
| Setup | Groth16, one ceremony per circuit | None [P] |
| Proof system | Groth16 and a Schnorr proof, BLS12-381 | Spartan and NeutronNova with Hyrax, T-256 |
| Constraints | 1,125 | about 968,000: 32 × 29,554 + 22,374 (our reconstruction) [M] |
| Work before the first login | None | One precomputation per credential |
| Formal evidence | Arguments only | An intuition for zero knowledge, citing a lemma for the folding step (§6.2) [P] |

## 3. Limitations of Vega that HALP addresses

| # | Limitation | Evidence | What HALP does |
|---|---|---|---|
| 1 | **No account.** A website cannot recognise a returning user or limit one account per credential | The public values are the issuer key, a fresh nonce digest, the date and the age limit (Fig. 9) | `Nf` is the same at every login at one site |
| 2 | **A website cannot ban.** A blocked person comes back with a new proof from the same licence | Same: nothing in the proof can go on a list | Each site keeps its own list of `Nf`. The ban holds for that credential |
| 3 | **Large messages** | 108 kB [P]; 94.7 kB in our reconstruction [M] | 1,136 B |
| 4 | **Work for every website** | 23 ms on 16 threads [P]; 55.2 ms on one core here [M] | 4.7 ms on one core in our Rust benchmark; 97 ms in JavaScript [M] |
| 5 | **Precomputation and memory** | 491 ms once per credential; peak 407 MB [M], 562 MB in the paper [P] | No precomputation; peak 209 MB for the whole JavaScript test [M] |

**No. 1 and 2 are goals Vega never set.** Write "does not provide", not "fails to".

**HALP's accounts and bans belong to a credential, not to a person.** A new credential has a new `ms`, so it gives a new ID and
escapes a ban. Nothing but the issuer's policy limits this (overview §6.4, R-2).

## 4. Limitations of HALP next to Vega

| # | Limitation of HALP | Vega |
|---|---|---|
| A | **No issuer uses this credential today.** Somebody must start to issue BBS+ with a blind `ms` | Works with licences already issued |
| B | **Trusted setup for the circuit.** Whoever keeps the setup secret can forge logins (R-3) | None |
| C | **Not bound to hardware.** Whoever copies `ms` and the credential can log in | A key in the secure element signs each nonce |
| D | **No hidden statements.** The design can only show signed values: "over 18" if the issuer signed exactly that, or else the birth date. Showing values is itself **not finished**: the login carries only hashes (overview §10 item 6) | Any check can be added to the circuit |
| E | **No hidden expiry.** Showing the date is designed but not finished, the issuer cannot expire a credential yet, and there is no issuer revocation (overview §6.4) | Expiry yes; revocation not built |
| F | One website can link all visits of one ID (daily IDs limit this to a day) | No ID to link by |

**Do not use these as differences** [A]:

- *Quantum privacy.* Vega makes no claim. But its commitments hide perfectly and it shows no ID, so its privacy plausibly
  survives a quantum computer too. Forgery is possible against both. This point separates HALP from discrete-log
  pseudonyms, not from Vega.
- *Issuer collusion.* Both hold up as long as there is no ID. What happens when Vega gets one depends on how it is added (§6).
- *Zero-knowledge proof on paper.* Neither has a complete written proof.

## 5. Performance

### 5.1 Why we had to reconstruct Vega's circuit

The public repository holds the prover and a benchmark that proves **SHA-256 only**, with an empty core circuit. It has no
ECDSA, no field lookups and no age check [R]. Quoting that benchmark as "Vega" would make Vega look cheaper than it is.
We therefore reconstructed the circuit for the full statement from Figs. 4–9 and ran it on the authors' unmodified prover.

How close is our reconstruction of Vega's circuit? 1,920-byte licence, VegaMC:

| | Paper [P] | Our reconstruction, here [M] | Authors' SHA-256 benchmark, here [M] |
|---|---|---|---|
| Machine | Azure F16as_v7, 16 vCPUs | i5-1235U laptop | i5-1235U laptop |
| Prove, one thread | 237 ms | 308 ms | 227 ms |
| Prove, 4 threads | 105 ms | 171 ms | — |
| Prove, all threads | 92 ms (16) | 152 ms (12) | 126 ms (12) |
| Precompute, one thread | 390 ms | 491 ms | 381 ms |
| Verify, one thread | 57 ms | 55.2 ms with parsing | 52.8 ms |
| Proof | 108 kB | 94.7 kB | 96.6 kB |
| Proof, 896-byte licence | 83 kB | 86.6 kB | 86.9 kB |
| Growth of the proof, 896 → 1,920 bytes [C] | +25 kB | **+8.1 kB** | +9.7 kB |
| Proving key | 464 kB | **13.6 MB** | not measured |

What agrees and what does not:

- **Agrees roughly:** verification on one thread, and the size of one proof at each length (12 % smaller than the paper's at
  1,920 bytes, 4 % larger at 896 bytes [C]).
- **Does not agree: how the proof grows.** The paper's grows by 25 kB, ours by 8.1 kB, so the two single sizes look closer than
  the constructions are. Our 896-byte run did use fewer SHA-256 step circuits: 16 (14 for the licence, 2 for the birth
  date) against 32 (30 and 2) [M]. A too large bound is therefore not the reason. The authors' own SHA-256 benchmark also
  grows by only 9.7 kB from 16 to 32 steps [M]. The reason for the difference is not confirmed.
- **Does not agree: the proving key**, 13.6 MB against 464 kB, about 29× [C]. §5.4 lists what ours contains.
- **Proving is slower here.** The CPU differs, and our circuit may also be less efficient than theirs; we cannot separate
  the two.

**The SHA-256 benchmark is a floor for Vega on this machine**, because it proves strictly less.

### 5.2 Same machine, same language [M]

Both in Rust, medians of 15 logins, one session. **Same machine, different statements, so no ratio is given.** HALP's column
is a login in Rust: P and Nf, the circuit witness, BBS+ proof, link, Groth16 and the wallet's self-check. It is a **benchmark
prototype** in `evaluation/vega/halp-native/`, not the product, and the overview does not describe it.

| | HALP, Rust prototype | Our reconstruction of Vega's circuit, authors' Rust prover |
|---|---|---|
| Statement | This ID comes from the secret in a credential of this issuer | Valid licence, not expired, old enough, right phone |
| Prove, one core | 106 ms | 308 ms |
| Prove, 12 threads | 36 ms | 152 ms |
| Verify with parsing, one core | 4.7 ms | 55.2 ms |
| Verify with parsing, 12 threads | 4.3 ms | 35.0 ms |
| Message | 1,136 B | 94,703 B |
| Once per credential, one core | none | 491 ms |
| First login, one core [C] | 106 ms | 799 ms |

**The witness is included on both sides.**

- *HALP:* 0.1 ms of the 106 ms. It is two Poseidon hashes and three squares; **there is no range check** (overview §2.4,
  `circuits/halp-auth.circom`) [R]. On 20 inputs the Rust witness equals the JavaScript wallet's on all 1,130 wires, P and Nf
  included [M]. In JavaScript the same step takes 32 ms [M]. The site's `domainHash` is taken as known.
- *Vega:* the paper's proving time includes it (Fig. 10 names witness generation as part of the serial work) [P]. So does our
  308 ms: the authors' `prove` builds the part that depends on the website (device signature check, lookups, dates) [R]. The
  part that depends only on the licence is in the 491 ms of precomputation [R]. Outside both, on our side: the mock phone's
  signature on the nonce (0.14 ms) and the plain SHA-256 chain of the licence (0.001 ms) [M].

**Why HALP checks its credential outside the circuit.** The reasons are message size, verification cost (in Rust) and a small
circuit. "A whole credential in the circuit is too slow" is **not** a valid reason: Vega does it in 237 ms on one thread
(paper, Fig. 10) and in 308 ms with our reconstruction, while HALP's JavaScript takes 553 ms. "It needs one circuit per
issuer" is not valid against Vega either: the issuer key is a public input there (Fig. 9), so one circuit can serve many issuers.
Do not claim faster proving without naming the language.

### 5.3 HALP as it is built today: JavaScript [M]

| | HALP, wallet SDK (JavaScript) | Our reconstruction of Vega's circuit, authors' Rust prover |
|---|---|---|
| Prove, one core | 553 ms | 308 ms |
| Prove, 12 threads | 226 ms | 152 ms |
| Verify with parsing, one core | 97 ms | 55.2 ms |
| Message | 1,136 B | 94,703 B |

**Which run.** 553 ms and 97 ms come from the Vega session of 2026-12-30
(`evaluation/results/bench-vega/2026-12-30-with-witness/halp-one-core.txt`). The earlier
Vega session of the same day gave 543 ms and 95 ms (`bench-vega/halp-one-core/`). The main evaluation run of 2026-12-28 gives
546 ms and 97 ms with parsing (overview §5.10). **Outside the Vega table the paper should use 546 ms and 97 ms.**

Where HALP's time goes, one core. Both columns are HALP, so ratios are fair here:

| Part | JavaScript | Rust | Ratio |
|---|---|---|---|
| Circuit witness | 31.7 ms | 0.1 ms | 305× |
| BBS+ proof and link | 97.4 ms | 2.7 ms | 36× |
| Groth16 proof | 404 ms | 101 ms | 4.0× |
| Self-check | 20.8 ms | 1.9 ms | 11× |
| **Prove, total** | 553 ms | 106 ms | 5.2× |
| Verify with parsing | 97 ms | 4.7 ms | 21× |

The Rust witness also computes P and Nf; the JavaScript wallet does that before its 553 ms (about 1 ms). So most of HALP's
time is the language, not the protocol. This is also the clearest engineering gain open to HALP.

### 5.4 Files

| | HALP | Vega, paper [P] | Our reconstruction of Vega's circuit [M] |
|---|---|---|---|
| Proving key | 0.79 MB | 464 kB | 13.6 MB, or 0.74 MB with gzip |

What our 13.6 MB contains, every byte counted (`evaluation/vega/key-parts.py`) [M]:

| Part | Bytes | Share |
|---|---|---|
| Constraint matrices of the SHA-256 step circuit (185,081 entries) | 8,189,872 | 60.0 % |
| Constraint matrices of the core circuit (111,778 entries) | 5,257,752 | 38.5 % |
| Matrices of the small verifier circuit, stored in two forms | 125,408 | 0.9 % |
| Commitment keys (2,049 and 33 points) | 68,738 | 0.5 % |
| Digest of the verifier key | 32 | 0.0 % |

In the two large parts, 9.5 MB are the values (32 bytes each), 2.4 MB column numbers and 1.6 MB row pointers (8 bytes
each). We do not know why the paper's key is smaller. The repository has no code that reports the size of the key [R], and the
paper does not say how it was counted. Do not call HALP's or Vega's key smaller than the other.

### 5.5 The authors' own numbers [P]

Azure F16as_v7. **Do not divide these by HALP's numbers.**

| System | Threads | Setup | Precompute | Prove | Verify | Proof |
|---|---|---|---|---|---|---|
| VegaMC | 16 | 51 ms | 65 ms | 92 ms | 23 ms | 108 kB |
| VegaMC | 1 | 210 ms | 390 ms | 237 ms | 57 ms | 108 kB |
| VegaSC | 16 | 606 ms | 158 ms | 155 ms | 40 ms | 91 kB |
| Crescent | 16 | 106 s | 25.7 s | 182 ms | 89 ms | 16 kB |
| Longfellow | 1 | 5.6 s | — | 501 ms | 244 ms | 325 kB |

Their "5.4× lower proving latency" than Longfellow compares 16 threads with one. On one thread the paper says 2× (§8.1) [P];
our calculation from 501 / 237 is 2.1× [C].

**Two sources for Crescent.** The row above is the Vega authors' measurement: 182 ms and 16 kB, 16 threads. The overview (§13.2)
gives about 1 s and 1–15 KB from another source. The two must be cited separately, each with its source.

## 6. What if Vega added a site ID?

**A reviewer will ask this, and the honest answer is: it looks possible, at moderate cost, and also without telling the issuer the
secret** [A]. This whole section is our argument. It is not in the paper, not built and not measured. The per-site ID itself,
`HMAC(secret, website)`, is known for ECDSA credentials (Mayrhofer–Lehmann–shelat 2025, `HALP_SYSTEM_OVERVIEW.md` §13.3).

Two ways to put a secret under the issuer's signature [A]:

1. **A plain secret field.** The issuer writes a random secret into the licence. Then the issuer knows it and can compute
   that holder's ID at every site.
2. **A hidden secret.** In the paper (Fig. 1) the wallet already sends its device public key and the issuer signs it. In the same
   way the wallet could send a hiding hash commitment, `SHA-256(secret, randomness)`, and the issuer would sign that. Vega's
   circuit would open the commitment and compute the site ID from the secret. The issuer does not see the secret, and **no blind
   signature is needed**.

**Both change what the issuer signs**, also the plain field. So Vega would lose "no issuer change" in both cases.

**Extra SHA-256 work** [A]:

| | Plain field | Hidden secret |
|---|---|---|
| Hash of the new data item in the licence | 2–3 blocks | 2–3 blocks |
| Opening the commitment (32-byte secret, 32-byte randomness) | — | 2 blocks |
| HMAC with a 32-byte website hash | 4 blocks | 4 blocks |
| Total | 6–7 blocks | 8–9 blocks |

The prover pads the number of step circuits to a power of two [R]. With 32 step circuits, 8–9 extra blocks and 2 for the birth
date leave 21–22 blocks for the licence, that is up to about 1,330–1,400 bytes [C]; up to that size the cost should hardly
change. A 1,920-byte licence would need 40–41 step circuits, padded to 64. We did not measure 64. The changes to the core
circuit would come on top.

So what can HALP claim? **HALP is a built and measured design for this problem, with a small login message and a low
verification cost in our Rust benchmark** (1,136 B and 4.7 ms; 97 ms in today's JavaScript). An issuer-blind site ID in Vega is
plausible. Do not present issuer-blind IDs as something that HALP alone can do.

**The two also fit together** [A]: a person proves an existing licence once with Vega to a HALP issuer, receives a HALP
credential, and then logs in with HALP. This removes limitation A of §4. One credential per person would need an extra,
issuer-visible identifier, because Vega's proof hides who the person is. Not designed in detail and not built.

## 7. How it was measured, and limits

- Code: `evaluation/vega/` (`setup.sh`, then `bench.sh`, 2 minutes; `bench.sh authors <name>`, 2 minutes). Every measured number
  above, unless marked otherwise, comes from one session: `evaluation/results/bench-vega/2026-12-30-with-witness/`. The files
  directly in `bench-vega/` are the earlier run, whose Rust login had no witness. **Not** part of `evaluation/run-all.sh` or of
  `RESULTS.md` yet.
- One laptop, medians of 15 logins (5 runs for the precomputation), one core pinned to CPU 2, or 12 threads. A desktop was running (load in `run.txt`). On one
  core the new run is within 2 % of the earlier one for Vega's precomputation, both proving times and both verification times.
- **Our reconstruction of Vega's circuit has not been checked by the authors.** 8 tests pass: honest licences of six lengths are accepted; a
  wrong issuer, wrong phone, reused nonce, changed licence, too young, expired and planted field are refused.
- Where our reconstruction differs from the paper, besides the key size and proof growth of §5.1 [R]: the zeros between the end of the message and its length are not checked;
  curve additions are incomplete; the licence is synthetic (real field encodings, random filler). None of these
  should change the cost much. It is for measuring, not for use.
- **The Rust HALP login is a benchmark prototype, not the product**, and the overview does not describe it. It follows overview
  §5.4–5.5, with a new session nonce and a new circuit challenge at every login. It refuses a wrong nonce and every changed
  point, scalar and public value that was tried. Differences from the product: a shorter transcript and a test key.
- Not measured: VegaSC, Vega with a site ID (§6), any phone, the network, a secure element, the HALP ban lookup.

## 8. Text the paper may use

> Vega proves statements about existing government credentials, such as age from a mobile driving licence. It needs no trusted
> setup and no change by the issuer, binds the proof to the phone's key, and keeps both the predicate's input and the expiry
> date hidden. It reveals nothing that repeats, so by design a site gets neither an account nor a value it could ban. HALP
> addresses this complementary problem: each site sees a stable pseudonym for each credential, derived from a secret the
> issuer never learns, and enforces its own bans. A ban holds for a credential, not for a person: a new credential gives a
> new pseudonym, which only issuer policy limits. In exchange, HALP needs a new credential type and a circuit-specific
> trusted setup, and offers neither device binding nor hidden predicates nor hidden expiry; showing readable attributes and
> expiry dates is designed but not finished in our implementation. The two systems prove different statements, so we report
> their costs side by side and give no ratio. On one core of the same laptop, a benchmark prototype of the HALP login in
> Rust, witness generation included, takes 106 ms to prove and 4.7 ms to verify, and the login is 1.1 kB. Our
> reconstruction of Vega's circuit on the authors' Rust prover takes 308 ms and 55 ms, after 491 ms of precomputation
> per credential, with a proof of 95 kB. HALP's current JavaScript implementation takes 553 ms and 97 ms in the same
> session.

Add a footnote: the authors' credential circuits are not public, so we use our reconstruction of Vega's circuit. It gives a
13.6 MB proving key against 464 kB in the paper, and its proof grows by 8.1 kB from 896 to 1,920 bytes against 25 kB. Asking
the authors for their circuits before submission would remove this weak point.

## Corrections

2026-12-30:

- Rust login: the circuit witness is now computed and timed; the text no longer mentions a range check, which does not exist.
  HALP and Vega were measured again in one session, and all tables use that session.
- No speed or size ratios between HALP and Vega any more; they prove different statements.
- §5.1 and §5.4: the differences between our reconstruction and the paper (key size, proof growth) are stated, and the parts of
  our key are listed.
- §6: an issuer-blind site ID in Vega does not need a blind signature. The old "defensible claim" is withdrawn.
- §2, §4, §8: shown attributes and expiry are designed but not finished.
- §5.2: "a full credential in the circuit is too slow" is not used as an argument.
- §3: accounts and bans are per credential.
- §5.3: the runs behind the JavaScript numbers are named. §5.5: 2× is the paper's number, 2.1× is ours; two sources for Crescent.
- §8: rewritten to match.

## Open points for OVERVIEW (not changed there)

- §13 has no entry for Vega.
- §11.1 does not list device binding, hidden predicates or the need for new issuers among the things HALP does not meet.
- §12 ("Where the credential is checked") and §13.4 ("Why not just put the credential in the SNARK?") argue from constraint
  counts and from one circuit per issuer or format. Vega weakens both arguments (§5.2).
- §13.2 gives other Crescent numbers than the Vega paper, so each needs its own source (§5.5).
- The Rust login benchmark is not described, although the SyRA row in §13.2 refers to "HALP's Rust login".
