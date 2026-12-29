# HALP against zk-promises: results

2026-12-29. zk-promises is Shih, Rosenberg, Kailad and Miers, "zk-promises: Anonymous Moderation, Reputation, and
Blocking from Anonymous Credentials with Callbacks", USENIX Security 2025; code `github.com/moshih/zk-promises` at
`1fa9628`.

Machine: i5-1235U laptop, one core unless said. Tables in `evaluation/results/tables/RESULTS.md`, figure
`evaluation/results/figures/fig_zkpromises`. zk-promises was measured one day after the rest of the evaluation; HALP was
measured again in the same session and was within 2 % (prove 557 against 546 ms, verify 87.6 against 85.8 ms).
Marks: **[M]** measured, **[C]** computed from measured medians, **[R]** read in the code or paper, **[A]** argued.

## 1. Result

- **They do different jobs (§2). No row below is "the same task for less".**
- **Proving: HALP is cheaper** [M]. A HALP login takes 546 ms in JavaScript. The zk-promises step for one post ("show")
  takes 1,262 ms in Rust, and 4,799 ms on HALP's prover.
- **Verifying and size: zk-promises is cheaper** [M]. The website needs 2.3 ms in Rust, or 14.7 ms on HALP's stack,
  against 96.8 ms for HALP. The message is 640 B against 1,136 B.
- **The reason is the circuit** [M]: 26,403 constraints for a show and 49,265 for a scan, against 1,125 for HALP. On the
  same prover HALP's SNARK is 12–13× faster than a show and 21× faster than a scan, in JavaScript and in Rust alike.
- zk-promises also has work after the login: each callback must be scanned later, 2.1 s each, or 1.2 s in batches of 16 [M].
- The authors' code does not enforce bans, neither on GitHub nor in the version the paper measured (§5). The GitHub README
  says it is for performance testing only.

## 2. What each system does

| | HALP | zk-promises |
|---|---|---|
| What the website sees | One stable ID per person (or one per day) | Nothing that links two actions, also at the same website |
| Bans | The website looks the ID up in its own list | The website calls a callback; the user must apply it to their own record before acting again |
| Reputation, rate limits | The website can keep them per ID; not built into HALP | Yes, inside the proof, without an ID |
| Attributes from an issuer | Yes, selective disclosure | Not in the measured application |
| State the user must keep | One secret and the credential | The current record and all open callbacks |
| Shared infrastructure | None at login | A bulletin board (signatures of a central server, or Merkle trees) |
| Privacy against a later quantum computer | Yes, computational (Poseidon) [A] | Plausibly also yes, computational (Poseidon) [A] |
| Soundness against a quantum computer | No | No |

- zk-promises gives **more privacy**: HALP's website can link all actions of one ID, zk-promises' website cannot.
- HALP gives the website an **account**, which a login needs, and attributes.
- **The paper must not say that privacy against a later quantum computer sets HALP apart from zk-promises** [A]:
  Groth16 is zero-knowledge, the commitments are Poseidon with fresh randomness, and the serial numbers are random. The
  authors make no such claim, and we have not proved it.
- The two can be combined: a HALP ID shown once at sign-up, zk-promises afterwards (`docs/pq-feasibility-report.md` §8).

## 3. One step

"show" = `ShowAuthorizedForEditAndMakeCallbacks`: prove that you may post, and hand over a ban and a reputation callback.
"scan" = `Incremental Scan`: check one callback and apply it. "central" = the signature board; "tree" = Merkle trees.

| Step | Constraints | Prove, same stack | Prove, Rust published | Prove, Rust tuned | Verify, same stack | Verify, Rust | Message |
|---|---|---|---|---|---|---|---|
| **HALP, whole login** | 1,125 | 546 ms | — | — | 96.8 ms | — | 1,136 B |
| show, central | 26,403 | 4,799 ms | 1,280 ms | 1,262 ms | 14.7 ms | 2.26 ms | 640 B |
| show, tree 2^32 | 27,520 | 5,767 ms | 1,518 ms | 1,434 ms | 14.5 ms | 2.11 ms | 608 B |
| scan, central | 49,265 | 8,044 ms | 2,183 ms | 2,069 ms | 15.1 ms | 2.41 ms | 480 B |
| scan, tree 2^32 | 53,278 | 9,847 ms | 2,568 ms | 2,458 ms | 14.1 ms | 2.06 ms | 384 B |
| show without callbacks, central | 16,749 | 4,167 ms | 1,081 ms | 1,034 ms | 13.9 ms | 1.95 ms | 384 B |

Verify includes parsing. The last row is in the code but not in the paper.

**The SNARK alone, both circuits on both provers** [M]. This is the only comparison free of the language difference:

| Circuit | snarkjs, one core | snarkjs, 12 threads | Rust, one core | Rust, 12 threads |
|---|---|---|---|---|
| **HALP** | 389 ms | 94 ms | 98 ms | 35 ms |
| show, central | 4,799 ms | 1,014 ms | 1,262 ms | 339 ms |
| scan, central | 8,044 ms | 1,744 ms | 2,069 ms | 603 ms |

HALP's login is more than its SNARK: the BBS+ proof and the link add 98 ms for the wallet and 73 ms for the website, in
JavaScript. That part was not measured in Rust. It is also why HALP verifies more slowly: checking HALP's SNARK alone
takes about as long as checking theirs.

On 12 threads a whole HALP login takes 216 ms in JavaScript and a show 339 ms in Rust (371 ms published).

## 4. Whole use

Each show makes two callbacks, and each must be scanned once: one post costs 1 show + 2 scans [R].

| Posts a day at one website | HALP, one login a day | HALP, one login per post | zk-promises, scans one by one | zk-promises, batches of 16 |
|---|---|---|---|---|
| 1 | 0.5 s | 0.5 s | 5.4 s | 3.7 s |
| 10 | 0.5 s | 5.5 s | 54 s | 37 s |
| 50 | 0.5 s | 27 s | 270 s | 187 s |

Wallet proving time, one core, HALP in JavaScript and zk-promises in Rust (tuned, central) [C]. "One login a day" assumes
a session after the login, which zk-promises cannot use, because a session would link the posts.
Scans can run in the background; only the show must finish before the post. On 12 threads the times are 3–4× lower.

**Batches** (central, Rust tuned) [M]:

| Callbacks in one proof | Constraints | One core | Per callback | 12 threads | Proving key |
|---|---|---|---|---|---|
| 1 | 49,265 | 2.07 s | 2.07 s | 0.60 s | 27 MB |
| 4 | 150,010 | 5.97 s | 1.49 s | 1.79 s | 88 MB |
| 16 | 554,050 | 19.7 s | 1.23 s | 6.36 s | 332 MB |

HALP's proving key is 0.79 MB. A batch that is not full costs as much as a full one.

**Website** [C]: one core checks about 440 shows a second in Rust, or about 10 HALP logins a second in JavaScript. For a
busy website this is HALP's weak point.

**Storage** [R]: the paper gives 2.09 MB of records and 8.39 MB of callbacks for 2^16 entries, plus 12.58 MB of signatures
in the central setting. HALP stores one list entry per ban.

## 5. What the authors' code does not enforce

Tested on two unmodified versions, 8 of 8 tests pass on each: GitHub at `1fa9628`
(`evaluation/zkpromises/native/tests/published.rs`) and the authors' archive of January 2025, Zenodo record 14728077
(`evaluation/zkpromises/archive/tests/archive.rs`). All six gaps are in both. The GitHub README says the software is for performance testing only, and in every case the paper's own relation is correct [R].
**These are gaps of the code, not of the scheme.**

1. **A ban is lost when the scan finishes.** The final step overwrites the new ban with the old value.
2. **A show accepts a banned record.** The comparison with the time is reversed, so it also refuses honest users later on.
3. **The rate-limit counter and the time of the last post are not in the commitment**, so the user can reset them.
4. **The callback's encryption key is not bound to the list entry**, so a penalty can be skipped by using another key.
5. **Central board: the scan accepts another callback** than the one that was listed. The tree version refuses.
6. **Central board: a called callback can be passed off as never called.**

Effect on the numbers: the missing checks would make the circuits larger, so the measured times favour zk-promises.

**The two versions.** The archive is the version of the paper: all eight show and scan circuits have exactly the size
given in Table 2 [M]. It keeps three reputation scores with weights; the GitHub code keeps one. That is why every GitHub
show is 1,100 constraints smaller (3–5 %) and every scan 6,170 (8–12 %). Our tables use the GitHub code, so they
favour zk-promises a little. With 12 threads the archive needs 1–8 % more time (§6).

**Not yet reported to the authors.** Tell them before a paper or a public repository mentions this.

## 6. Our run against the paper's

The paper used an i9-11900KB with 8 cores and a multi-threaded client. Ours: authors' code, 12 threads.

| | Show: paper | Show: archive | Show: GitHub | Scan: paper | Scan: archive | Scan: GitHub |
|---|---|---|---|---|---|---|
| central | 337 ms | 400 ms | 371 ms | 571 ms | 684 ms | 646 ms |
| tree 2^16 | 316 ms | 366 ms | 347 ms | 535 ms | 635 ms | 601 ms |
| tree 2^32 | 372 ms | 426 ms | 414 ms | 638 ms | 753 ms | 734 ms |
| tree 2^64 | 558 ms | 668 ms | 660 ms | 972 ms | 1,184 ms | 1,152 ms |

The same circuits as in the paper (archive) are 14–22 % slower on our laptop chip, with the same shape, so the run
reproduces the paper. The archive was timed separately, after the main run (`evaluation/results/zkpromises-archive/`). Verify: 2.81 ms in the
paper, 3.07 ms here in the authors' way of measuring (one core), 2.0 ms with a prepared key.
The paper also reports 268 requests a second for its whole server, and one proof for show and scan together (909 ms
central). That combined circuit is in neither version, so we could not measure it.

## 7. How it was measured

| Variant | What it is |
|---|---|
| published | the authors' crate, unchanged |
| tuned | Poseidon constants computed once instead of for every hash, batch size as a parameter, `target-cpu=native`; same constraints (tested) |
| same stack | the authors' exact constraint systems, exported and proved with snarkjs; points decoded by noble, as in HALP |
| HALP's circuit in Rust | HALP's constraint system and one real witness, proved with the same Rust prover |

- Choices that favour zk-promises: the same-stack times count Groth16 only (no witness, no hashing), and HALP's row is the
  whole login. No time is counted for fetching the board or the tree paths.
- A choice that does not: their constraint system is used unchanged. A rewrite in circom could be smaller; for FAB it
  almost halved the circuit (7,766 to 4,090).
- Runs: 15 HALP logins; 9 per Rust step (3 for batches of 8 and 16); on snarkjs 9 per show and 5 per scan, 5 on 12 threads.
- Rerun: `evaluation/run-all.sh`, or `wallet-sdk/bench-zkpromises.mjs` alone. The archive is separate: `evaluation/zkpromises/archive/setup.sh`.

## 8. Limits

- HALP's BBS+ part was not measured in Rust, so there is no native time for a whole HALP login.
- No network, no HTTP, no phone. The day in §4 is computed, not run.
- Signing in to a website has no counterpart in zk-promises; the comparison takes "one post" as its unit.
- The proving keys are development keys in both systems.

## 9. Sentence the paper may use

> zk-promises solves a harder privacy problem: two actions of one user stay unlinkable even at the same website, and bans
> and reputation still work. This needs a circuit of 26,403 constraints per action and 49,265 per callback, against 1,125
> for a HALP login. With the same Groth16 prover, HALP's proof is 12 to 21 times faster to make. In return zk-promises
> verifies faster (2.3 ms in Rust; 15 ms against 97 ms on our stack) and sends 640 instead of 1,136 bytes. HALP is the
> lighter choice where the website needs an account and issuer attributes; zk-promises where it must not see an account.
