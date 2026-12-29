# HALP against ShadowPath

2026-12-29. ShadowPath is Herbke et al., "ShadowPath: Lookup-Private Credential Status Verification over Authenticated
State", arXiv 2608.19937v2 (2 December 2026), read in full. Its artifact (`anonymous.4open.science/r/shadowpath-5097`,
snapshot of 1 December 2026) was read in part, in the browser; their code was not run.

Marks: **[M]** measured here, **[P]** number or statement from the paper, **[R]** read in their code, **[C]** computed,
**[A]** argued, not proved.

## 1. Result

- **They answer different questions.** ShadowPath: "has the issuer revoked this credential?", without showing which
  credential it is. HALP: "which account is this at my site, and have I banned it?", without other sites learning it.
- **HALP adds** what a login needs and ShadowPath does not have: a stable ID per site, bans by the site, and privacy when
  the issuer works together with the sites.
- **ShadowPath adds** what HALP does not have: hidden revocation by the issuer, device binding, and tests in a real wallet
  and on ten phones. **HALP has no issuer revocation at all.** The paper must say so.
- **Cost, same machine and prover** [M]: a whole HALP login proves in 541 ms, ShadowPath's status proof alone in 4,230 ms
  (7.8×). The status proof verifies faster (14.7 against 94.9 ms) and is smaller (352 against 1,136 B), but it does not
  check any credential. With one attached, that advantage disappears (§5.2).
- HALP is **not** "a faster ShadowPath". It is cheaper because it proves less: two hashes instead of a 50-level tree path.

## 2. What each system is

**ShadowPath.** The issuer publishes a list of revoked credentials as a tree, with one root per epoch. The wallet downloads
the list and finds its own place locally. It then proves in Groth16: "my hidden credential is not marked as revoked under
the root you chose". The website learns neither the position nor the path, and nobody asks the issuer. There are two trees:
sparse Merkle (50 hash levels) and Verkle (5 KZG openings). The paper finds Merkle faster to prove (372 ms against 2,110 ms) [P].

**HALP.** The issuer blindly signs a secret `ms` together with the attributes. At each site the wallet shows
`Nf = Poseidon(ms, domainHash)` and proves that this `ms` is the one in the credential. The website uses `Nf` as the account
and looks it up in its own ban list.

| | HALP | ShadowPath |
|---|---|---|
| Question answered | Who is this at my site? Banned here? | Is the credential still valid? |
| ID per website | Yes, stable (or daily) | None |
| Who can exclude a user | The website, at that website | The issuer, everywhere |
| Two visits to **one** website | Linkable by design | Meant to be unlinkable (status part only) |
| Two **different** websites | Unlinkable [A] | Status part unlinkable under an assumption [P] |
| Issuer works with the websites | Covered [A] | Excluded [P] |
| Issuer learns the hidden identifier | No, `ms` is signed blindly | Yes, the wallet sends `VCid` to the issuer [P] |
| Attributes | Selective disclosure (BBS+) | Only in the composed wallet profiles |
| Wallet keeps up to date | Nothing | The revocation list, every epoch |
| Bound to the phone's secure hardware | No | Yes, P-256 key in the Secure Enclave [P] |
| Circuit | 1,125 constraints | 15,303 (Merkle), 85,341 (repaired Verkle), 237,655 (BBS+ wallet) [P] |
| Curve of the SNARK | BLS12-381 | BW6-761; BN254 in the wallet |
| Security against a quantum computer | Privacy argued, forgery not prevented | Future work [P]; see §4 |
| Formal evidence | Arguments only | Lean proofs of the hand-written status relation, not of the compiled circuit or of unlinkability [P] |
| Runs as | In-process; HTTP login not connected | Modified EUDI wallet, iPhone 13 Pro [P] |

## 3. Limitations of ShadowPath that HALP addresses

| # | Limitation | Evidence | What HALP does |
|---|---|---|---|
| 1 | **No account.** A website cannot recognise a returning user, limit one account per person, or count uses | The public values are `(R, e, c, r, β)`, new each time (§5) | `Nf` is the same at every login at one site |
| 2 | **A website cannot ban.** Only the issuer can revoke, and then everywhere | The status is one list per issuer (§4.1, §5) | Each site keeps its own list; a ban at one site does not touch the others |
| 3 | **Issuer and websites together can link** in the core protocol | "An issuer sharing VCid lets a verifier link that credential's presentations" (§7); issuer–verifier collusion is excluded (§4.3). In our port, an issuer that kept `VCid` named the credential behind 10 of 10 presentations [M] | The issuer never sees `ms`, so it cannot compute any `Nf` or `P` |
| 4 | **Unlinkability covers only the status proof**, two presentations, contexts fixed in advance | §4.3, Appendix G. "We do not establish a full wallet unlinkability theorem" (Appendix E) | The game covers the whole login, many logins and sites, chosen adaptively, with issuer and registry colluding. **Argued, not proved** |
| 5 | **Other parts of the credential can still link** | With a W3C credential the verifier linked two visits through the unchanged issuer signature (§9.1) | The credential proof is re-randomised at each login; only `Nf` and shown attributes repeat |
| 6 | **The wallet must download and maintain the list** | 94 MB for 10^5 revocations; rebuilding at 10^4 takes 427 s (Verkle) or 23 s (Merkle); without fresh state the wallet cannot prove (§9.3) | The wallet downloads nothing; the website looks up one value. HALP pays for this with limitation A in §4 |
| 7 | **Download traffic can show when a credential is used** | Outside the guarantee (§4.2) | No download. But HALP's registry sees `(Nf, site, time)` of every login |
| 8 | **Large circuit in the composed wallet** | 237,655 constraints: tree path, P-256 signature and opening of a BLS12-381 commitment on BN254 (Appendix E) | `ms` is a committed public input, so the link adds no constraints |

How to read this table:

- **No. 1 and 2 are goals ShadowPath never set.** Write "does not provide", not "fails to".
- **No. 3 holds for the core relation** (Merkle and Verkle). The BBS+ wallet profile sends a hiding commitment and a hash with
  a secret salt instead of `β` [P], so this direct attack does not apply there [A]. The paper proves nothing for it.
- **No. 6 is a trade.** 94 MB is their Verkle format. Their own benchmark counts 23 B per revocation for a bare Merkle leaf
  list, 2.3 MB for 10^5 [R], and a synchronised wallet needs 7 KB and 0.24 s for 100 new revocations [P].

## 4. Limitations of HALP next to ShadowPath

| # | Limitation of HALP | ShadowPath |
|---|---|---|
| A | **The issuer cannot revoke or expire a credential.** A lost or wrongly issued one works until every website bans it | Its main function |
| B | A banned person who gets a new credential gets a new ID; only issuer policy slows this (R-2) | Same gap after re-issuance [A]; the paper does not discuss it |
| C | Not bound to hardware: whoever copies `ms` and the credential can log in | P-256 key in the Secure Enclave |
| D | One website can link all visits of one ID (daily IDs limit this to a day) | No ID to link by |
| E | No phone measurements, no HTTP login, no wallet integration | Ten phones, 540 wallet presentations |
| F | No machine-checked or written proof | Lean proofs for the relation; a conditional privacy argument |

**Do not use these as differences** [A]:

- *Quantum privacy.* ShadowPath makes no claim, but its public values are also Poseidon hashes and hiding commitments, so its
  privacy against outsiders plausibly survives too. The safe sentence is that HALP states and argues it.
- *The assumption.* Both need Poseidon to behave like a pseudorandom function. ShadowPath says openly that this is not
  established for its construction; HALP's PRF assumption is just as unproved.
- *The link to BBS+.* ShadowPath's BBS+ profile already ties the hidden BBS+ message to a commitment with a **shared Schnorr
  response** (`bbsplus_link/src/lib.rs`) [R]. HALP's D-link does the same. The difference is on the SNARK side: ShadowPath
  opens the commitment inside the circuit; HALP uses it as a committed public input (from zk-creds and Crescent). **Cite
  ShadowPath for this.**
- *Trusted setup.* Both use Groth16 with development keys.

## 5. Performance

### 5.1 Same machine, same prover [M]

i5-1235U laptop. We ported the authors' Merkle relation to HALP's stack: same hashes, order, tags and depth; 15,012
constraints against their 15,303.

| | HALP, whole login | ShadowPath, status proof only | Ratio |
|---|---|---|---|
| Constraints | 1,125 | 15,012 | 13× |
| Prove, one core | **541 ms** | 4,230 ms | HALP 7.8× faster |
| Prove, 12 threads | **216 ms** ¹ | 879 ms | HALP 4.1× faster |
| Verify with parsing, one core | 94.9 ms | **14.7 ms** | ShadowPath 6.5× faster |
| Message, binary | 1,136 B | **352 B** | ShadowPath 3.2× smaller |
| Proving key | 0.79 MB | 12.1 MB | 15× |

¹ From the main evaluation of 2026-12-28; every other value is from this session. On one core that run gave HALP 546 ms.

**The SNARK alone, both circuits on both provers:**

| Circuit | snarkjs, one core | Rust, one core | Rust, 12 threads |
|---|---|---|---|
| HALP | 394 ms | 98 ms | 33 ms |
| ShadowPath, Merkle | 4,175 ms | 993 ms | 233 ms |
| Ratio | 10.6× | 10.1× | 7.0× |

### 5.2 Why the verify and size columns mislead

HALP's row contains a credential proof; ShadowPath's does not. A ShadowPath proof with HALP's BBS+ proof and link would
cost about [C]:

| | HALP | ShadowPath + BBS+ and the link |
|---|---|---|
| Prove, one core | 541 ms | about 4,320 ms (4,230 + 93) |
| Verify, one core | 95 ms | about the same: the same BBS+ work and one Groth16 check |
| Message | 1,136 B | 1,136 B (352 + 656 + 128) |

This version was not built, and it favours ShadowPath: their own wallet opens the commitment inside the circuit. So for
equal credentials the difference is **proving time only**, about 8×.

### 5.3 The authors' own numbers [P]

Other machines. **Do not divide these by HALP's numbers.**

| Variant | Machine | Prove | Verify | Proof |
|---|---|---|---|---|
| Merkle, Groth16 (v3) | M2 Pro | 372 ms | 3.70 ms | 388 B |
| Verkle, Groth16 (v3) | M2 Pro | 2,110 ms | 7.55 ms | 484 B |
| Verkle, Groth16 (repaired, v5) | ARM64 Mac, 4 workers | 3,554 ms | 7.30 ms | 484 B |
| Verkle, Groth16 (v3) | iPhone 17 Pro | 3,110 ms | 5.31 ms | 484 B |
| BBS+ wallet, 237,655 constraints | iPhone 13 Pro; verifier M2 Pro | 2,160 ms; 2,258 ms from request to decision | 28.3 ms | 1,966 B JSON |

- Their Merkle proof takes 372 ms on an M2 Pro in Go. **"HALP proves faster than ShadowPath" is therefore true only with
  "on the same machine and prover".**
- Only v3 compares the two trees. The repaired v5 circuit is slower, and was not measured for Merkle or on phones.
- The BBS+ wallet circuit includes a P-256 signature that HALP does not have, so 237,655 against 1,125 is not a fair ratio.

### 5.4 Costs outside the login

| | HALP | ShadowPath |
|---|---|---|
| Wallet, per epoch | 0 | Merkle, 100 new revocations: 7 KB, 0.24 s [P] |
| Wallet, new phone or lost state | 0 | Merkle, 10^4 revocations: 23 s rebuild [P] |
| Website, per login | One ban lookup | One root per epoch, no lookup |
| Growth with exclusions | Website's list | Wallet's list; proof stays constant |

## 6. The two can be combined

The systems fill each other's gaps. HALP could add hidden issuer revocation as an option [A]:

1. The issuer signs a revocation handle as one more hidden BBS+ message.
2. The Merkle relation runs on that handle, linked by a second committed input, as `ms` is today.
3. `β` is not needed, because the login transcript already binds the proof. So the issuer cannot link logins, although it
   knows the handle.

Estimated extra proving time: about 4.2 s on one core and 0.9 s on 12 threads with snarkjs, or 1.0 s and 0.23 s with the
Rust prover [C]. The wallet would then also have to follow the list. This would close limitation A. It is not designed in
detail and not built.

## 7. Text the paper may use

> ShadowPath lets a holder prove that the issuer has not revoked a credential, without revealing its position in the
> registry. It gives a verifier no stable identifier, so a site can neither keep an account nor ban a user on its own, and
> its unlinkability argument covers two status proofs and excludes collusion between issuer and verifiers. HALP addresses
> this complementary problem: each site sees a stable pseudonym derived from a secret the issuer never learns, and enforces
> its own bans. HALP does not provide issuer-side revocation, which ShadowPath does. On the same machine and prover, a
> complete HALP login takes 0.54 s to prove, against 4.2 s for ShadowPath's sparse-Merkle status relation alone (1,125
> against 15,012 constraints in our port). The status proof is smaller and faster to verify, but does not authenticate a
> credential.

## 8. How it was measured, and limits

- Code: `evaluation/shadowpath/` (`build.mjs`, `test.mjs`, `bench.mjs`; about 3 minutes). Results:
  `evaluation/results/bench-shadowpath/`. It is **not** part of `evaluation/run-all.sh` or of `RESULTS.md` yet.
- 15 HALP logins and 9 status proofs per setting, medians after one warm-up. The same Rust prover as for zk-promises.
- 9 tests pass before measuring: honest credentials accepted; revoked ones, foreign paths and every changed value refused.
- Choices that favour ShadowPath: full `--O2` simplification (HALP uses `--O1`); no time counted for the list or the path.
- **The port is ours and the authors have not checked it.** It runs on BLS12-381, theirs on BW6-761. Their curve is needed
  for the Verkle tree, not for Merkle, so moving it does not slow Merkle down.
- Not measured: the authors' Go code (needs Go and 5 GB of disk), the Verkle tree, the BBS+ wallet circuit, any phone.
- The paper is an arXiv preprint and its artifact is still changing. Check for a newer version before submission.
