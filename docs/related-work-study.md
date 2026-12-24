# HALP and its closest related work: a study guide

Prepared on 2026-12-18 to help write the related-work and comparison parts of the HALP paper. It explains
seven recent systems from HALP's point of view. For each one it covers:

- what the system does;
- which HALP part each of its parts corresponds to;
- where it is close to HALP and where HALP differs;
- which problem HALP solves that it does not, and the reverse.

**How sure is each fact?**

- The facts come from the sources in §13. I read them on 2026-12-18 or earlier in the same research session.
- ePrint refused automated access. So for SyRA, U2SSO, Crescent, Longfellow and Argo et al. I read publisher
  records, abstracts, the authors' code and documentation, and third-party write-ups, not the paper PDFs.
- **[check]** marks a fact that I could not confirm from a primary source, or that is my own reading. Read the
  paper before you put it in yours.
- Some statements say what a quantum computer could do to another system, for example "a CRQC links SyRA
  pseudonyms". Those are my analysis of the published formulas, not claims by those papers' authors. They
  are marked as such.
- The cost numbers come from different machines and implementations. Compare their orders of magnitude, not
  their exact values.

Legend used in tables: ✓ yes · ✗ no · ~ partly · ? not verified · — not applicable.
CRQC = cryptographically relevant quantum computer.

## Contents

0. [The short version](#0-the-short-version)
1. [HALP in one page (the reference frame)](#1-halp-in-one-page-the-reference-frame)
2. [The comparison axes](#2-the-comparison-axes)
3. [SyRA](#3-syra--sybil-resilient-anonymous-signatures)
4. [U2SSO / Anonymous Self-Credentials](#4-u2sso--anonymous-self-credentials-for-single-sign-on)
5. [zk-promises](#5-zk-promises--anonymous-moderation-with-callbacks)
6. [Crescent](#6-crescent--zero-knowledge-presentations-for-existing-credentials)
7. [zkLogin](#7-zklogin--per-app-identities-from-an-openid-login)
8. [Longfellow ZK](#8-longfellow-zk--anonymous-credentials-from-ecdsa-without-a-trusted-setup)
9. [Argo et al. (post-quantum baseline)](#9-argo-et-al--practical-post-quantum-signatures-for-privacy)
10. [Also read: the pseudonym note by Mayrhofer, Lehmann and shelat, and others](#10-also-read-other-work-close-to-halp)
11. [Synthesis: the problem HALP solves](#11-synthesis-the-problem-halp-solves)
12. [Writing the paper: outline, reviewer questions, checklist](#12-writing-the-paper)
13. [Sources](#13-sources)

---

## 0. The short version

**HALP's problem.**

- One issuer gives a person one credential, and the person uses it to sign in to many independent services.
- Every service needs a stable identifier for the person. With it the service can keep an account, refuse
  a second account from the same credential, and ban.
- Services must not be able to link one person across services, even if they collude.
- That must stay true later too, once a quantum computer can analyse logins recorded today ("harvest now,
  link later").
- All of this must hold for any number of services, at a cost that does not grow with that number.

**HALP's answer.** The credential is a BBS signature on attributes and on a master secret `ms`. The issuer
signs `ms` without seeing it. At each login the wallet proves three things, bound by one Fiat–Shamir
challenge:

1. It holds a valid credential (Leg A, a BBS proof).
2. Two values were computed from that credential's `ms`: the per-service nullifier
   `Nf = Poseidon(ms, domain)` and the per-session pseudonym `P = Poseidon(ms, nonce, domain)`. It also
   proves that `Nf` is not banned (Leg B, a Groth16 proof).
3. The `ms` inside the two proofs is the same number (Leg C, a cross-group equality proof).

**The seven systems in one line each.**

| Group | System | What it is to HALP |
|---|---|---|
| Same goal | **SyRA** (ACM CCS 2025) | Same per-context identity, built from pairings. Sybil-proof even across re-issuance. Not quantum-private, and colluding issuers can link |
| | **U2SSO** (ePrint 2025/618) | Same application (anonymous single sign-on, one account per service) with self-issued identities. Its SNARK version uses HALP's nullifier idea |
| | **zk-promises** (USENIX Security 2025) | Richer bans and reputation for anonymous users of one service. Anonymous, not pseudonymous |
| Same architecture | **Crescent** (Microsoft Research, ePrint 2024/2013) | Same idea of gluing a SNARK to commitments with Σ-proofs, over existing JWT and mDL credentials. No per-service identifier, no bans |
| | **zkLogin** (ACM CCS 2024) | A per-app identifier from an existing OpenID login. 1.1M-constraint circuit. A salt service can link, and there are no bans |
| | **Longfellow ZK** (IACR CiC 2026) | No trusted setup, hash-based, about 300 KB proofs over existing ECDSA credentials. No per-service identifier |
| Post-quantum baseline | **Argo et al.** (ACM CCS 2024) | Fully post-quantum anonymous credentials under 80 KB. No per-service identifier or bans found |
| Must cite as well | **Mayrhofer–Lehmann–shelat** note (arXiv 2510.05419) | Proposes PRF pseudonyms per scope and warns that DL-based pseudonyms are quantum-linkable. The closest *idea* to HALP's claim (§10.1) |

**What HALP combines that no system above has** (§11):

- an issuer-vetted credential in the BBS family, with selective disclosure;
- one stable identifier per service, for unlimited services at constant cost;
- per-service banning built into the login proof;
- cross-service unlinkability that survives a quantum adversary;
- no third party (issuer, salt service, registry) able to link.

**What HALP pays for it** (§11.5):

- a Groth16 trusted setup;
- classical-only soundness and revocation;
- a prover of about 1 s;
- new BBS issuers instead of existing JWT or mdoc ones;
- bans that a re-issued credential can escape today (R-2).

---

## 1. HALP in one page (the reference frame)

Every system below is explained by mapping it onto these pieces, so learn this section first. Details:
[HALP_SYSTEM_OVERVIEW.md](../HALP_SYSTEM_OVERVIEW.md), [pq-claim.md](pq-claim.md),
[implementation-record.md](implementation-record.md).

### 1.1 Actors

| Actor | Role | Holds |
|---|---|---|
| Issuer | Vets the person's attributes in the clear and blind-signs a credential | BBS signing key |
| Holder (wallet) | Logs in | `ms` (128-bit, uniform, never leaves the wallet) and the credential |
| Verifier (one domain) | Accepts logins; keeps accounts keyed by `Nf`; bans | Single-use challenges, sessions, an Ed25519 key for writing bans |
| Registry | Keeps one ban tree per domain | Indexed Merkle trees of banned `Nf` values, plus a hash-chained audit log |

### 1.2 Issuance (once per credential)

- The wallet picks `ms`. It sends the commitment `C = s'·h0 + ms·h1` with a proof of knowledge.
- The issuer checks the attributes and signs `[ms, attr_1, …, attr_L]` without learning `ms`. The commitment
  is perfectly hiding, so even an unbounded issuer learns nothing about `ms`.
- **Nothing in the credential depends on the verifiers.** There is no list of services and no bound on their
  number. CFRG pseudonyms (N fixed at issuance) and U2SSO-CRS (L fixed at key generation) both have one.

### 1.3 Login at domain `d` (every session)

```
 wallet                                                          verifier (domain d)
   |  <── challengeId, challenge, d, registryRoot(d) ─────────────────|
   |  Leg A  BBS proof: "I hold a credential on [ms, attrs]" (ms hidden, re-randomised)
   |  Leg C  "the ms in Leg A = the ms in C_bj" (C_bj fresh Pedersen commitment on Jubjub)
   |  Leg B  Groth16: C_bj opens to ms < 2^129
   |                  Nf = low252(Poseidon(ms, H(d)))     same at every login to d
   |                  P  = Poseidon(ms, nonce, H(d))       new every login
   |                  Nf is NOT in d's ban tree (root = registryRoot)
   |  all three under one Fiat–Shamir challenge (transcript binds d, challenge, root)
   |  ── proofs, P, Nf, C_bj, revealed attributes ────────────────────>|
   |                                                verify; account = Nf; ban = add Nf to d's tree
```

| Leg | Proof system and curve | Size |
|---|---|---|
| A: credential | BBS(+) proof on BLS12-381 | 656 B |
| B: identity and revocation | Groth16, circuit `HalpAuth(20,129)` with about 19.8K constraints. Committed code: BN254 with Baby JubJub. Port of 2026-12-17 (uncommitted): BLS12-381 with Jubjub | 1,384 B (BN254) or 1,695 B (BLS12-381) as snarkjs JSON; 384 or 448 B in binary |
| C: link | Bounded-response cross-group equality, 8 repetitions | 1,568 B |

### 1.4 What a verifier sees, and what it can do with it

| Value | Linkable? |
|---|---|
| Leg A, Leg C, `C_bj`, Groth16 proof | No: re-randomised or freshly blinded at every login |
| `P` | No: new every login |
| `Nf` | **Yes, inside one domain only.** This is the account identifier, and it is what makes banning possible |
| Revealed attributes | As linkable as their values (outside the claim) |

The verifier can:

- keep one account per credential;
- refuse a second account from the same credential, because it carries the same `Nf`;
- ban an account: a signed write puts `Nf` into the domain's tree, and from then on the holder cannot prove
  non-membership;
- require attributes.

The verifier cannot:

- link `Nf` at `bank.example` with `Nf` at `shop.example`;
- learn `ms`.

### 1.5 What HALP claims, and what it does not ([pq-claim.md](pq-claim.md))

- **Claim:** post-quantum *computational* cross-verifier unlinkability, for an unlimited number of
  verifiers. Every login value hides `ms` perfectly or statistically except `P` and `Nf`, which are Poseidon
  outputs. Linking therefore needs a Poseidon preimage. With 128-bit `ms` that is about 2^64 Grover steps
  per targeted holder. State the multi-target caveat: about √(2^128/T) to hit any one of T holders.
- **Not claimed:**
  - everlasting unlinkability (one `Nf` determines `ms` information-theoretically);
  - post-quantum soundness;
  - post-quantum revocation;
  - same-verifier unlinkability;
  - unlinkability of revealed attributes;
  - network-level privacy.

### 1.6 Cost and maturity (laptop i5-1235U, Node 22, snarkjs; [implementation-record.md](implementation-record.md) §9.2, §13.3)

| | BN254 (committed) | BLS12-381 port (2026-12-17, dev key, uncommitted) |
|---|---|---|
| Prover total (Legs A+C, witness, Groth16) | 0.76–0.78 s | 1.05 s |
| Verifier total | about 112–115 ms (Groth16 about 11 ms) | about 112 ms |
| Envelope (JSON) | 3,608 B | 3,919 B |
| One-time issuance | about 125 ms | about 126 ms |

Prototype limits:

- HTTP issuance and login are not wired yet (they answer 501). Logins are measured in-process.
- The Groth16 key comes from a single-party development setup.
- CFRG-compatible issuance and Leg A are planned (PQ plan Phases 5–6), not done.
- R-2 (a re-issued credential means a new `ms`, so bans can be escaped) is only mitigated by policy.

### 1.7 Prior building blocks HALP uses (credit them, do not claim them)

- BBS / BBS+ signatures and their proofs (CDL16 style), and the CFRG BBS drafts.
- Groth16.
- Poseidon.
- A Semaphore-style hash nullifier per scope (§10.2).
- Indexed Merkle trees for non-membership.
- Cross-group equality proofs: Chase–Ganesh–Mohassel (CRYPTO 2016), ZKAttest, and the bounded-response
  technique of OKMZ (IACR CiC 2025).
- Commit-and-prove composition, as in LegoSNARK.

HALP's contribution is the combination and its analysis (§11.3), not these parts.

---

## 2. The comparison axes

Each system is judged on these axes.

| # | Axis | The question to ask |
|---|---|---|
| A1 | Credential source | Who vouches for the user: an issuer that vets attributes, the user themselves, or an existing JWT or mdoc issuer? |
| A2 | Per-verifier identifier | Does a verifier get a value that stays the same for one user? How is it computed? |
| A3 | Number of verifiers | Bounded (fixed at setup or issuance) or unbounded? Does the cost grow with it? |
| A4 | Sybil resistance | (a) One account per credential per verifier? (b) Can a banned person come back with a fresh identity (re-issuance)? |
| A5 | Banning and revocation | Can a verifier ban an account? Is the mechanism global or local? |
| A6 | Who else can link | Can the issuer, a registry, a salt service or a proving service link a user across verifiers? |
| A7 | Privacy against a CRQC | Can recorded transcripts be linked across verifiers later, once a quantum computer exists? |
| A8 | Soundness assumptions | What must stay hard for forgeries to stay impossible? Is soundness post-quantum? |
| A9 | Trusted setup | None, universal, or circuit-specific? |
| A10 | Cost | Prove time, verify time, size (machines differ) |
| A11 | Maturity | Venue, code, audits, standardisation |

---

## 3. SyRA — Sybil-resilient anonymous signatures

**Paper.** E. Crites, A. Kiayias, M. Kohlweiss, A. Sarencheh. *SyRA: Sybil-Resilient Anonymous Signatures
with Applications to Decentralized Identity.* ACM CCS 2025, pp. 423–437, DOI 10.1145/3719027.3744806. Also
IACR ePrint 2024/379.

**Code.** A Rust crate, `syra` 0.3.0, in Dock's `docknetwork/crypto` repository. The pages do not say
whether the authors wrote it. The formulas below come from that crate's documentation, which follows the
paper. The paper's notation may differ **[check]**.

### 3.1 The problem it solves

Decentralised identity wants "one person, one identity" (Sybil resistance) without a central database. It
also wants pseudonymous use in many contexts.

In SyRA a person proves a legacy identity, or a personhood identifier, to a group of issuers once. After
that, they can sign in any context under a pseudonym that:

- is the same every time in that context;
- cannot be linked across contexts.

The issuers are **stateless**: they keep no record of whom they served.

### 3.2 How it works (two levels of VRF)

1. **Issuer key.** A secret `sk` is shared t-of-n among the issuers with Shamir secret sharing.
2. **User key (level 1).** For the user identifier `s`, which comes from the vetted identity, the issuers
   jointly compute `usk = (g^{1/(sk+s)}, ĝ^{1/(sk+s)})`.
   - This is a Dodis–Yampolskiy VRF output.
   - It is also a weak Boneh–Boyen signature on `s`.
   - `g` and `ĝ` are generators of the two pairing groups.
3. **Pseudonym in context `ctx` (level 2).** `T = e(H(ctx), ĝ^{1/(sk+s)})`, an element of the pairing
   target group GT. The crate has two variants that put `H(ctx)` in G1 or in G2. Its documentation says the
   alternative variant has no security proof yet.
4. **Signature.** A signature is `T` plus a Fiat–Shamir Σ-proof that `T` was computed from a valid `usk` for
   some hidden `s`.

`usk` depends only on `s` and `sk`, so a person always gets the same key, however often they ask. That is
Sybil resistance at issuance, with no issuer state.

### 3.3 SyRA in HALP terms

| HALP | SyRA |
|---|---|
| `ms`: chosen by the holder, hidden from the issuer | `usk`: fixed by the issuers' key and the identity `s` |
| Blind BBS issuance | Threshold VRF evaluation on `s` |
| `Nf = Poseidon(ms, domainHash)` | `T = e(H(ctx), ĝ)^{1/(sk+s)}` |
| Leg A + Leg B + Leg C | One pairing-based Σ-proof (no SNARK, no link proof needed) |
| Attributes with selective disclosure | None described **[check]** |
| Per-domain ban registry | Not described **[check]**. A context can refuse a known `T` |
| R-2 issuance policy (one live credential per identity) | Determinism: same identity, same key, same pseudonyms |

### 3.4 Where it is close to HALP

- `T` means the same as `Nf`:
  - it is the same for one person and one context;
  - it cannot be linked across contexts;
  - any number of contexts work;
  - the cost does not depend on the number of contexts.
- It has the same use: Sybil resistance per context, and a context can refuse a known pseudonym.
- **SyRA's issuance is HALP's R-2 "option 2"** ([r2-identity-bound-ms.md](r2-identity-bound-ms.md)): derive
  the user's secret from the identity with a threshold PRF, so that re-issuance gives the same secret.

### 3.5 Where HALP differs

1. **Re-issuance (Sybil at issuance): SyRA is better.**
   - A banned SyRA user who enrols again gets the same key and the same pseudonyms.
   - A banned HALP holder who gets a new credential gets a new `ms` and new nullifiers everywhere.
   - HALP only rate-limits this today: one live credential per vetted identity, and a cool-down (R-2
     option 1).
   - SyRA also gives "one account per *person* per context". HALP gives "one account per *credential* per
     domain".
2. **Who can link: HALP is better.**
   - The SyRA issuers handle `s`: in the crate's threshold protocol each party computes on `sk_i + s`.
   - So t colluding issuers know `sk` and the identities they vetted. They can recompute every person's
     pseudonym in every context **[check the paper's trust model]**.
   - HALP's issuer never sees `ms` and cannot compute any `Nf`.
   - The R-2 option-2 spec accepts the same trade for HALP if it is ever built (its §5).
3. **Quantum adversary: HALP is better.** (My analysis; SyRA does not discuss quantum adversaries.)
   - `T = b_ctx^x`. The base `b_ctx = e(H(ctx), ĝ)` is public, and `x = 1/(sk+s)` is the same in every
     context.
   - A CRQC that computes discrete logarithms in GT gets `x` from any one pseudonym, so it links all of one
     person's pseudonyms.
   - With `sk`, a discrete log of the public key, it even recovers `s`, which is the identity.
   - HALP's `Nf` is a Poseidon output, and linking it needs a preimage search.
4. **Attributes: HALP is better.**
   - HALP carries issuer-vetted attributes with selective disclosure (age, country, …).
   - SyRA, as described, certifies only "this is a unique person".
5. **Banning infrastructure: HALP is better.**
   - HALP has per-domain ban trees, verifier-signed writes, an audit log, and non-membership proven inside
     every login.
   - The SyRA descriptions I read do not cover revocation.
6. **Cost and setup: SyRA is better.**
   - SyRA needs no SNARK and no trusted setup.
   - HALP needs Groth16 and a ceremony.
   - The paper reports an implementation and an evaluation, but I could not read its numbers **[check]**.

### 3.6 Problem HALP solves that SyRA does not, and the reverse

- **HALP, not SyRA:**
  - cross-context unlinkability that survives a CRQC;
  - identifiers that no party can recompute (the issuer is blind);
  - attribute credentials in the BBS family;
  - integrated revocation.
- **SyRA, not HALP:**
  - permanent Sybil resistance across re-issuance, without issuer state;
  - no trusted setup;
  - probably much cheaper **[check]**.

### 3.7 How to position it (notes, not final text)

> SyRA derives one pseudonym per context from a threshold VRF of the user's legacy identity, with stateless
> issuers. Re-enrolment therefore cannot create a fresh identity. Its pseudonyms are pairing-group elements
> that share one exponent per person. Anyone able to compute discrete logarithms links them, and a threshold
> of colluding issuers can recompute them. HALP's identifiers are hash outputs of a secret the issuer never
> sees. HALP does not prevent re-issuance yet; SyRA-style identity derivation is the model for our
> threshold-OPRF extension (R-2).

### 3.8 Check in the paper before citing

- The named assumptions and the model (the abstract mentions a UC functionality, "SASSI").
- The exact pseudonym formula and its group.
- Whether `s` is hidden from the issuers.
- Revocation and blocklisting, any attribute extension, and the performance numbers.

---

## 4. U2SSO — Anonymous Self-Credentials for single sign-on

**Paper.** J. Alupotha, M. Barbaraci, I. Kaklamanis, A. Rawat, C. Cachin (University of Bern, Yale, Pompeu
Fabra). *Anonymous Self-Credentials and their Application to Single-Sign-On.* IACR ePrint 2025/618, April
2025.

- **Status:** preprint. I found no peer-reviewed venue. One earlier search result showed a sixth author;
  two records list these five **[check]**.
- **Code:** `github.com/BoquilaID/U2SSO`, which calls itself an IC3 hackathon project.
- **Thesis:** a 2025 Bern BSc thesis (Y. Berger) builds an OpenID Connect version of the CRS construction.

### 4.1 The problem it solves

In single sign-on today, an identity provider such as Google sees every site a user signs in to. U2SSO
removes the identity provider:

1. Each user creates their own **master identity**.
2. They publish it in a public **identity registry** (a smart contract).
3. They register with each service anonymously, as "some member of the registry", with **one account per
   service**.

### 4.2 How it works: one flow, two constructions

The common flow:

1. **Setup.** The user creates a master secret key `msk` and a master identity, and adds the identity to the
   registry. The registry is the anonymity set.
2. **Registration at service `v`.**
   - The user proves in zero knowledge "I own one of the master identities in the registry".
   - The user reveals the **per-service nullifier** for `v`.
   - The service stores the nullifier and refuses it a second time, so each master identity gets one account
     per service.
   - The user also registers a service-specific public key.
3. **Login.** A signature with the service-specific key. No zero-knowledge proof is needed.

**ASC-CRS** (secp256k1; the `crypto-dbpoe` library):

- **Master identity.** A multi-value Pedersen commitment `Φ = g0^{msk} · Π_{i=1..L} g_i^{nul_i}`.
  - Each `nul_i` is a SHA-256-derived scalar of `msk` and the service list.
  - The L services are **fixed when `Φ` is created**.
- **Registration proof.** A one-out-of-many style membership proof over N = n^m identities.
  - The code's size formula is `33·(4+m) + 32·(2 + L + m·(n−1))` bytes, so each service in the list costs 32
    bytes.
- **Service key.** `csk = SHA-256(msk ‖ name)` and `spk = csk·G`.
- **Numbers.** The machine is not stated.

  | Source | Prove | Verify | Size |
  |---|---|---|---|
  | Repo CSV, L = 100 | 0.03–1.0 s | 0.01–0.12 s | 3.6 KB (N = 8) to 4.0 KB (N = 1024) |
  | Repo CSV, L = 400 | 0.1–1.3 s | 0.04–0.15 s | 13.2–13.6 KB |
  | Thesis | 70 ms (N = 10) to 2.7 s (N = 1000) | 19–304 ms | — |

**ASC-SRS** (the `crypto-snark` folder; circom and snarkjs; a Semaphore circuit):

- **Identity.** `Poseidon(Ax, Ay)` of a Baby JubJub public key derived from `secret`. It is a leaf of a
  binary Merkle tree.
- **Nullifier.** `Poseidon(scope, secret)`.
  - `scope` (the service) is a public input and can take any value.
  - So the number of services is unbounded. That is my reading of the circuit; the README does not say it.
- **Numbers (repo CSV).**
  - The proof is 384 B at every group size.
  - Proving takes 273 ms for a group of 8 and 532 ms for a group of 1024.
  - Verifying takes about 10 ms.

### 4.3 U2SSO in HALP terms

| HALP | U2SSO |
|---|---|
| `ms` | `msk` (CRS) or `secret` (SRS) |
| Issuer with a blind BBS credential | None: identities are self-issued, and the registry is the only source of legitimacy |
| Leg A: credential proof. The anonymity set is every credential holder, implicitly, through a signature | Registry membership proof. The anonymity set is an explicit list; the cost grows with N (CRS) or log N (SRS) |
| Leg B: `Nf = Poseidon(ms, domainHash)` | CRS: `nul_l`, committed inside `Φ`. SRS: `Poseidon(scope, secret)`, the same idea as `Nf` |
| A proof at every login | A proof once, at registration. Later logins are plain signatures |
| Ban registry with non-membership | The service's own list of seen nullifiers (it refuses duplicates). Banning is not described **[check]** |

### 4.4 Where it is close to HALP

- The same application and the same per-service meaning: one account per service, and no linking across
  services.
- ASC-SRS's nullifier is HALP's `Nf`, with `scope` in place of `domainHash`.
- Both use Groth16-style SNARKs with Poseidon and a Baby JubJub-family curve.

### 4.5 Where HALP differs

1. **Who vouches for a user.**
   - U2SSO has no issuer: anyone with a registry entry is a legitimate user.
   - So Sybil resistance *across people* depends on who may add registry entries. In the thesis
     proof-of-concept anyone can register **[check the paper's assumption]**.
   - HALP has an issuer that vets each person once and binds attributes. Services can demand "over 18" or
     "resident of X", and the issuer's policy limits credentials per identity.
2. **The anonymity set.**
   - U2SSO proves membership in an explicit list. That list must be stored, fetched and proven against.
     The CRS proving time grows linearly with N (70 ms at N = 10, 2.7 s at N = 1000, per the thesis), and
     its proof size grows with log N.
   - HALP's anonymity set is "everyone who holds a credential from this issuer". A signature proves it, the
     cost does not depend on the number of users, and there is no global tree of users.
3. **The number of services.**
   - ASC-CRS is bounded. L is fixed when the identity is made, and a new service needs a new master
     identity. The CFRG pseudonym draft has the same kind of limit with its N.
   - ASC-SRS is unbounded, like HALP.
4. **Login cost: U2SSO is cheaper after registration.**
   - U2SSO logs in with one signature. HALP runs a proof of about 1 s.
   - HALP proves at every login because each login re-checks the credential, the current ban root, the
     verifier's challenge and the origin.
   - Reviewers may ask about this (§12.2, Q7).
5. **Banning.**
   - HALP has a ban path: verifier-signed registry writes, non-membership in every login, and
     self-revocation.
   - In U2SSO a service can refuse a known nullifier and drop an account key. Nothing more is described
     **[check]**.
6. **Quantum adversary.** U2SSO does not analyse this **[check]**. By its construction (my analysis):
   - ASC-SRS is in the same position as HALP's Leg B: a hash nullifier inside a perfectly zero-knowledge
     Groth16 proof.
   - The ASC-CRS service keys are `SHA-256(msk‖name)·G`. A CRQC learns `csk`, but it still needs a SHA-256
     preimage to link two of them.
   - **So do not claim** that HALP is the only scheme whose per-service identifiers are hash-based. Claim it
     for issuer-signed BBS credentials with attributes and revocation.
7. **Setup.** ASC-CRS needs no trusted setup, only generators. ASC-SRS needs a Groth16 setup, as HALP does.

### 4.6 Problem HALP solves that U2SSO does not, and the reverse

- **HALP, not U2SSO:**
  - issuer-vetted attributes and accountability at issuance;
  - no global anonymity set to maintain, and proofs that cost the same whatever the number of users;
  - integrated per-service banning;
  - an explicit post-quantum privacy analysis.
- **U2SSO, not HALP:**
  - no issuer to trust at all;
  - logins that are one signature after registration;
  - a construction with no trusted setup (CRS).

### 4.7 How to position it (notes)

> U2SSO lets users self-issue a master identity in a public registry and register once per service with an
> anonymous membership proof that reveals a per-service nullifier. Its SNARK instantiation uses the same
> hash-nullifier idea as HALP's Leg B. HALP differs in where legitimacy comes from: an issuer vets each
> holder and signs attributes, so the anonymity set is implicit (all credential holders) rather than a
> registry that must be maintained and proven against. HALP adds per-service banning to every login, and its
> number of services is not fixed in advance, unlike U2SSO's CRS construction.

### 4.8 Check in the paper before citing

- Who may add identities to the registry (the Sybil assumption).
- Whether ASC-SRS uses Semaphore's trusted setup or its own.
- Whether master identities can be removed or banned.
- The per-service key in ASC-SRS.
- The final author list and the venue.

---

## 5. zk-promises — anonymous moderation with callbacks

**Paper.** M. Shih, M. Rosenberg, H. Kailad, I. Miers (University of Maryland). *zk-promises: Anonymous
Moderation, Reputation, and Blocking from Anonymous Credentials with Callbacks.* USENIX Security 2025,
pp. 4995–5014.

- **Code:** `github.com/moshih/zk-promises` (Rust, arkworks).
- You have read this paper, so this section only maps it onto HALP. The facts checked against the PDF are in
  [pq-feasibility-report.md](pq-feasibility-report.md) §8.

### 5.1 The problem it solves

Anonymous platforms such as forums need moderation:

- ban an abusive poster;
- lower the reputation of downvoted users;
- rate-limit new users.

But the posts are anonymous and unlinkable, so the server has no account to act on. Earlier anonymous
blocklisting schemes (BLAC, PEREA, SNARKBlock) support bans only, or make the user prove things about a list
that keeps growing.

### 5.2 How it works

1. **State.** The user's state (a ban flag, reputation, counters …) lives in a *zk-object*.
   - The object is a commitment on a public bulletin board.
   - The user proves, inside the SNARK, that its commitment is a member of a Merkle tree.
2. **Updates.** Every update reveals the old object's serial number (a nullifier, so an old state cannot be
   reused) and appends a new commitment.
3. **Callbacks.** Each action leaves a *callback* ticket with the server.
   - Later the server can call the ticket, for example "ban the author of post 17" or "−5 reputation".
   - It does so by posting the call on a bulletin board.
4. **Scanning.** The client scans for called callbacks, applies them to its object, and proves that it did.
5. **Authentication.** At each authentication the client proves two things: a predicate on its state (not
   banned, reputation ≥ k), and that it scanned recently (the abstract's example is within the last 24 h).
6. **Implementation.** Groth16, Poseidon and Schnorr over Jubjub (BLS12-381 inferred).
   - Client: 316–558 ms ("show authorized", tree-based) or 337 ms (signature-based); 535–972 ms with an
     incremental scan.
   - Server: 2.81 ms.
   - Machine: an 8-core i9-11900KB (their Table 1).

### 5.3 zk-promises in HALP terms

| HALP | zk-promises |
|---|---|
| A per-domain account (`Nf`) | No account: every interaction is unlinkable |
| Ban: add `Nf` to the domain's tree; each login proves `Nf ∉ tree` | Ban: call the callback; the user must apply it and prove `banned = false` |
| The ban list is held by the registry | The state is held by the user (the zk-object); proofs enforce its updates |
| One credential, many independent domains | One platform |
| Issuer credential with attributes | An object created at enrolment; no issuer attributes |

### 5.4 Where it is close to HALP

- Both let a server punish a user it cannot identify.
- Both use Groth16 with Poseidon and a Jubjub-family curve.
- Both cost a few hundred milliseconds of proving per interaction.

### 5.5 Where HALP differs

1. **Pseudonymous vs anonymous.**
   - All of a holder's HALP logins at one domain carry the same `Nf`. They are linkable inside the domain, by
     design.
   - zk-promises makes every interaction unlinkable, even at the same service. **Inside one service it gives
     more privacy.**
2. **What can be expressed.**
   - zk-promises supports bans, reputation and reputation-based rate limits; any state machine can be
     programmed.
   - HALP supports a binary ban per domain.
3. **Liveness.**
   - zk-promises users must scan and update their state regularly.
   - HALP holders keep no per-domain state, and a ban takes effect at the next login automatically.
4. **Scope.**
   - zk-promises serves one platform.
   - HALP's central property is unlinkability across many independent services that accept one credential.
5. **Sybil resistance.**
   - zk-promises bans attach to an object. A banned user who enrols a new object escapes unless enrolment is
     gated. *Checked 2026-12-23 in the USENIX PDF:* §1 (p. 4996) names the problem ("preventing banned users
     from making new accounts") and gives two answers: one account behind robust (e.g. real-world) identity
     checks, which it says anonymous credentials such as zk-promises can support, or StackExchange-style
     reputation and rate limits for new accounts, which zk-promises builds. The prototype's server handles
     "user registration" (p. 5006), and the paper does not say how it is gated.
   - HALP's `Nf` gives one account per credential per domain.
   - [pq-feasibility-report.md](pq-feasibility-report.md) §8 proposes HALP as zk-promises' enrolment gate:
     show `Nf` once, at enrolment.
6. **Quantum adversary.**
   - zk-promises does not discuss quantum adversaries; a text search of the PDF found nothing.
   - Its objects are Poseidon commitments, which are computationally hiding. Its status is open.
7. **Cost of the ban check.**
   - HALP's non-membership is a 20-level path inside the circuit, at constant cost.
   - zk-promises' cost depends on how many callbacks there are to scan.

### 5.6 Problem HALP solves that zk-promises does not, and the reverse

- **HALP, not zk-promises:**
  - one credential across many services, with unlinkability across them that survives a CRQC;
  - issuer attributes;
  - one account per credential per service;
  - no client state to keep fresh.
- **zk-promises, not HALP:**
  - unlinkable interactions inside a service;
  - reputation and rate limits, not only bans.

### 5.7 How to position it (notes)

> zk-promises is the most expressive way to moderate anonymous users of one service: callbacks update a
> user-held state object, so bans and reputation apply to unlinkable posts. HALP addresses a different
> layer: pseudonymous accounts at many independent services from one issuer credential, with cross-service
> unlinkability that holds against a quantum adversary. The two compose. HALP's per-domain nullifier can
> gate enrolment into a zk-promises object, so that a banned user cannot simply enrol again.

### 5.8 Check before citing

- ~~What the paper assumes about enrolment and Sybil attacks.~~ Checked 2026-12-23: see §5.5 item 5.
- ~~Whether it discusses multiple services.~~ Checked 2026-12-23: no. One service provider with one bulletin
  board or trusted server (p. 4997); SNARKBlock is cited for federated blocklists only.
- Its Groth16 curve and proof size. Still open: the PDF names Groth16, Poseidon, Schnorr over Jubjub and
  Arkworks (p. 5006), but no pairing curve and no proof size.
- Also found 2026-12-23: it assumes users hide their IP, e.g. with Tor Browser (p. 4998); clients keep a list
  of their non-expired callbacks, so a seized client reveals recent actions (p. 5000); the Wikipedia case
  study requires a scan every 24 h and expires accounts after a year of inactivity (p. 5007); no mention of
  quantum adversaries.

---

## 6. Crescent — zero-knowledge presentations for existing credentials

**Paper.** C. Paquin, G.-V. Policharla, G. Zaverucha (Microsoft Research). *Crescent: Stronger Privacy for
Existing Credentials.* IACR ePrint 2024/2013, December 2024, marked as a draft.

- **Talks:** Real World Crypto 2025 and NorthSec 2025. I found no peer-reviewed venue.
- **Code:** `github.com/microsoft/crescent-credentials` (MIT licence, version 1.0). Its README says the code
  is not audited and is not for production. There is a Microsoft Research blog post dated 2025-08-26.

### 6.1 The problem it solves

JWTs (OpenID) and mobile driving licences (mDL, ISO 18013-5) are already issued at scale. Showing one
reveals the issuer's signature, which is the same at every use, so the uses can be linked. Crescent adds
unlinkable, selectively disclosing presentations **without changing the issuers**.

### 6.2 How it works

1. **Prepare, once per credential.** A Groth16 proof that the credential's RSA or ECDSA signature verifies,
   and that the attributes parse.
   - The curve is BN254: `ark-bn254` in `creds/Cargo.toml`, and circom is run with `--prime bn128`.
   - The setup is circuit-specific, once per token issuer and proof specification.
2. **Show, at every presentation.**
   - The Groth16 proof is re-randomised.
   - The hidden public inputs are moved into Pedersen commitments.
   - Σ-proofs tie the commitments to the revealed or hidden attributes.
   - Range proofs cover expiry and "age over 18".
   - Optional device binding is a Spartan proof of the device's signature on the verifier's challenge, on the
     curve Tom-256 (per the eid-privacy write-up).
3. **Formats.** JWT RS256 (also selective-disclosure and device-bound variants) and mDL with ECDSA.
4. **Numbers.** These come from a third-party evaluation (eid-privacy, November 2025) on a Xeon W-2133. The
   README itself gives none.

   | Step | Time | Size |
   |---|---|---|
   | Prepare (once) | 20–26 s for a JWT; about 140 s for an mDL | Parameters of 593 MB (JWT) to 1.1 GB (mDL); about 40 KB of stored proof per credential |
   | Show | about 1 s | 1–15 KB per presentation |
   | Verify | under 1 s | — |

### 6.3 Crescent in HALP terms

| HALP | Crescent |
|---|---|
| Leg A: a native BBS proof (the credential leg) | The Groth16 proof that the RSA or ECDSA credential is valid, made once and re-randomised per show |
| Leg C: cross-group equality that glues the legs by a shared committed `ms` | Pedersen commitments plus Σ-proofs that glue the re-randomised Groth16 proof to the attributes |
| Leg B: nullifier, pseudonym, ban | **None** |
| One circuit for all issuers and attribute sets (attributes stay in BBS) | One circuit and one setup per issuer and proof specification |

### 6.4 Where it is close to HALP

The architecture. Both keep the expensive, credential-specific work apart from the per-presentation work.
Both join a SNARK to other values through commitments and Σ-proofs (commit-and-prove). HALP joins native BBS
to a small Groth16 circuit. Crescent joins a large Groth16 circuit to Pedersen-committed attributes.

### 6.5 Where HALP differs

1. **Credential source: Crescent is better for deployment.**
   - Crescent works with RSA and ECDSA credentials that exist today.
   - HALP needs issuers that sign BBS credentials.
2. **Per-verifier identity and banning: HALP has them, Crescent does not.**
   - Neither the README nor the blog mentions them.
   - The eid-privacy authors state that the Crescent paper never mentions revocation.
3. **Where the SNARK cost goes.**
   - Crescent checks RSA or ECDSA plus parsing inside Groth16. That makes prepare heavy, at about 20–140 s
     and gigabyte-scale parameters.
   - HALP verifies BBS natively, so its SNARK is about 20K constraints, with a 10–14 MB proving key.
   - The comparison is fair only with this caveat: HALP saves because it chose a pairing-friendly credential
     format, not through a better algorithm.
4. **Setup scope.** Both use circuit-specific Groth16.
   - Crescent needs one setup per issuer and proof specification.
   - HALP needs one setup in total, because attributes are handled by BBS outside the circuit.
5. **Curve.**
   - Crescent is on BN254, which the Ethereum Foundation advisory of 2026-12-06 says to treat as insecure
     ([leg-b-curve-migration.md](leg-b-curve-migration.md)).
   - HALP's Leg B has been ported to BLS12-381 (uncommitted).
6. **Quantum adversary.**
   - Crescent's presentations are re-randomised and their commitments are Pedersen, so they reveal no stable
     value. But Crescent offers no stable per-verifier identifier, so its users have nothing to keep an
     account with.
   - Its soundness is classical, as HALP's is.

### 6.6 Problem HALP solves that Crescent does not, and the reverse

- **HALP, not Crescent:**
  - per-verifier identifiers with Sybil resistance and bans;
  - a small, issuer-independent circuit.
- **Crescent, not HALP:**
  - works with existing JWT and mDL issuers;
  - range proofs and device binding today.

### 6.7 How to position it (notes)

> Crescent shows how to give existing JWT and mDL credentials unlinkable presentations. It proves the
> issuer's signature once in Groth16, then re-randomises the proof and links it to Pedersen-committed
> attributes with Σ-proofs. HALP uses the same commit-and-prove pattern in the other direction: the
> credential is a native BBS signature, and the SNARK carries only the per-verifier logic. That keeps the
> circuit at about 20K constraints, and it adds per-verifier nullifiers and revocation, which Crescent does
> not provide.

### 6.8 Check before citing

- The paper's own timing table and machine (the numbers above are third-party).
- Whether the final version adds revocation or pseudonyms.

---

## 7. zkLogin — per-app identities from an OpenID login

**Paper.** F. Baldimtsi, K. Chalkias, Y. Ji, J. Lindstrøm, D. Maram, B. Riva, A. Roy, M. Sedaghat, J. Wang
(Mysten Labs and others). *zkLogin: Privacy-Preserving Blockchain Authentication with Existing Credentials.*
ACM CCS 2024, DOI 10.1145/3658644.3690356; arXiv 2401.11735.

- **Deployment:** on the Sui blockchain since 2023.

### 7.1 The problem it solves

Blockchain users must manage private keys, which is hard. zkLogin lets a user control a blockchain address
by signing in with Google, Apple and similar providers. It hides which OpenID account owns which address,
even from the blockchain.

### 7.2 How it works

1. **Address.**
   `addr = Blake2b(flag, iss, Poseidon_BN254(sub-claim name, sub value, aud, Poseidon_BN254(salt)))`.
   - A different `aud` (application) gives a different address.
   - Without the salt, the address cannot be linked to `sub`.
2. **Session.**
   - The wallet makes an ephemeral key pair.
   - It puts `nonce = Poseidon(eph_pk, max_epoch, randomness)` into the OpenID login.
   - The provider returns a JWT, signed with RSA, that contains this nonce.
3. **Proof, once per session.** Groth16 on BN254. The circuit has about 1.1M constraints: SHA-2 about 66%,
   RSA about 14%, JWT parsing about 20%. It proves:
   - the JWT is valid under the provider's current key;
   - it contains the nonce;
   - the address is derived from its claims.
4. **Transactions.** Signed with the ephemeral key until `max_epoch`.
5. **Salt.** Kept by the user, or returned by a salt service that computes `salt = PRF(seed, sub‖aud‖iss)`
   inside an enclave or by MPC.
   - Losing the salt locks the account.
   - A leaked salt links `sub` to the address.
6. **Numbers.**
   - Proving: 2.1 s with rapidsnark on 16 vCPUs (2.78 s for the whole proving service).
   - Verifying: 2.04 ms on an M1 Pro.
   - Signature: about 1.3 KB in base64.
7. **Ceremony.** 111 contributions in September 2023. Phase 1 is the Perpetual Powers of Tau.
8. **Revocation.** None. Sessions expire at `max_epoch`, and the validators track the providers' key
   rotation.

### 7.3 zkLogin in HALP terms

| HALP | zkLogin |
|---|---|
| Issuer signs a BBS credential | The OpenID provider signs a JWT (RSA). Nothing new is issued |
| `ms`, the holder's secret | `salt` (the secret that makes the identifier unlinkable) |
| `Nf = Poseidon(ms, domainHash)` | `addr = H(iss, sub, aud, salt)`, per app |
| Leg A + C: credential validity outside the SNARK | Credential validity inside the SNARK (RSA, SHA-2, JWT parsing) |
| Leg B: Groth16 with Poseidon | Groth16 with Poseidon (BN254) |
| Challenge binding through `challenge` and `sessionNonce` | The nonce binds an ephemeral key |
| Bans | None |

### 7.4 Where it is close to HALP

- A per-app identifier that is stable and unlinkable across apps.
- Groth16 with Poseidon.
- Proofs bound to a fresh session.
- It is the deployed, peer-reviewed example of "ZK login with per-relying-party identifiers".

### 7.5 Where HALP differs

1. **Who can link.**
   - In zkLogin the salt service (or whoever holds the salt) can link, together with anyone who knows `sub`.
   - The OpenID provider sees which app the user signs in to, because `aud` is in the JWT, and when.
   - A delegated proving service sees the JWT and can break unlinkability.
   - In HALP no third party holds a secret that links: the issuer never sees `ms`.
2. **Banning.** zkLogin has none (an address is a blockchain account). HALP has per-domain bans.
3. **Circuit size.**
   - zkLogin has about 1.1M constraints, because RSA, SHA-2 and JWT parsing are in the circuit.
   - HALP has about 19.8K, because BBS is checked outside it. That is about 55× fewer.
   - The caveat: HALP needs a pairing-friendly issuer format to get this.
4. **Credential source: zkLogin is better for deployment.** It works with existing OpenID providers. HALP
   needs BBS issuers.
5. **Attributes.** zkLogin hides the JWT claims. HALP can disclose vetted attributes selectively.
6. **Quantum adversary** (my analysis).
   - zkLogin's address is a hash of claims and a salt, so it is in the same "computational, hash-based"
     position as `Nf`.
   - But its privacy rests on the salt holder. HALP's rests on the holder's own `ms`.
   - The paper does not discuss quantum adversaries **[check]**.
7. **Curve.** zkLogin uses BN254, which the 2026-12-06 advisory applies to. HALP has moved Leg B to
   BLS12-381.

### 7.6 Problem HALP solves that zkLogin does not, and the reverse

- **HALP, not zkLogin:**
  - no salt holder or provider can link;
  - per-service bans;
  - issuer-vetted attributes;
  - a circuit about 55× smaller.
- **zkLogin, not HALP:**
  - no new issuer;
  - deployed at scale;
  - fast on-chain verification.

### 7.7 How to position it (notes)

> zkLogin derives a per-application address from an OpenID JWT and a user salt, and proves the JWT inside
> a 1.1M-constraint Groth16 circuit. Its cross-application unlinkability depends on the salt holder, and the
> identity provider learns which application the user signs in to. HALP's per-verifier nullifier is a hash
> of a secret that no third party holds. Because HALP verifies its BBS credential outside the SNARK, its
> circuit is about 55× smaller. The price is a BBS issuer instead of an existing OpenID provider.

### 7.8 Check before citing

- Whether the paper names BN254 explicitly. The Sui docs, the ceremony and the paper's field-width remark
  all point to it.
- Which values are public on chain: the Sui docs say `iss`, `aud` and `kid`; the paper says only `iss`.

---

## 8. Longfellow ZK — anonymous credentials from ECDSA without a trusted setup

**Paper.** M. Frigo, a. shelat (Google). *Anonymous credentials from ECDSA.* IACR Communications in
Cryptology 3(1), 2026, DOI 10.62056/a3qjmpgxq; ePrint 2024/2010.

- **Code:** `longfellow-zk`. Its README says several independent security reviews exist; the eid-privacy
  write-up cites a Trail of Bits report dated 2025-08-18.
- **Standards:** the IETF draft `draft-google-cfrg-libzk` was replaced by `draft-irtf-cfrg-longfellow`, a
  CFRG research-group draft.

### 8.1 The problem it solves

mdoc (ISO 18013-5) credentials are signed with ECDSA P-256 by issuers that exist today. The eid-privacy
write-up discusses the Swiss e-ID as one example. Showing one reveals the signature and the device key, so
the uses can be linked. Longfellow proves
possession in zero knowledge:

- with **no trusted setup**;
- using only hash functions;
- fast enough for phones.

### 8.2 How it works

- **Proof system.** Sumcheck combined with Ligero (MPC-in-the-head). It is secure in the random-oracle model
  with a collision-resistant hash (SHA-256).
- **Statement.** The issuer's ECDSA signature on the mdoc, the device signature over the session transcript,
  the chosen attributes such as age, and (per eid-privacy) a revocation check **[check]**.
- **Numbers.** These are the eid-privacy summary of the paper's §6.2, for an mdoc case on a Pixel 6 Pro:
  - proving: 1.17 s;
  - verifying: 0.68 s;
  - proof: about 300 KB (for more than 60 attributes).
- **Post-quantum soundness.** Third parties list it as post-quantum, because it is hash-based. The README
  does not claim it **[check the paper]**.

### 8.3 Longfellow in HALP terms

| HALP | Longfellow |
|---|---|
| Leg A: BBS credential proof | The whole Longfellow proof (ECDSA credential plus device binding) |
| Leg B: nullifier and ban | None. But the §10.1 note proposes adding a PRF pseudonym to exactly this kind of proof |
| Leg C | Not needed: there is one proof system |
| Groth16 with a ceremony | No setup |

### 8.4 Where it is close to HALP

The same goal (privacy-preserving credential presentation), with strengths on exactly the axes where HALP is
weak.

### 8.5 Where HALP differs

| Axis | Longfellow | HALP |
|---|---|---|
| Trusted setup | None | Groth16 ceremony |
| Soundness against a CRQC | Plausibly yes (hash-based) | No |
| Size | about 300 KB | about 3.6–3.9 KB as JSON (about 80× smaller), about 2.7 KB in binary (about 110×) |
| Credential | Existing ECDSA mdoc | New BBS issuers |
| Per-verifier identifier, bans | Not mentioned | The core feature |
| Within-verifier linking | Fully unlinkable | Linkable by `Nf` (accounts) |

### 8.6 Problem HALP solves that Longfellow does not, and the reverse

- **HALP, not Longfellow:**
  - stable per-verifier accounts with Sybil resistance and bans;
  - small proofs;
  - BBS selective disclosure without a circuit per credential format.
- **Longfellow, not HALP:**
  - no trusted setup;
  - post-quantum soundness;
  - existing issuers;
  - deployment and standardisation.

### 8.7 Why this is HALP's strongest future competitor

If someone adds the §10.1 pseudonym (`nym = HMAC-SHA256(seed, scope)`, proven in the same ZK statement) to
Longfellow, the result would have:

- per-verifier identifiers for unlimited verifiers;
- unlinkability that rests on a hash, as HALP's does;
- **no setup and post-quantum soundness**;
- existing issuers.

HALP would still have:

- proofs about 100× smaller;
- the BBS and CFRG ecosystem, with blind issuance of the secret (§10.1 needs the issuer to sign a seed that
  it should not see);
- integrated revocation;
- an implemented and measured system.

Prepare this argument (§12.2, Q3).

### 8.8 How to position it (notes)

> Longfellow proves possession of existing ECDSA mdoc credentials with sumcheck and Ligero. It needs no
> trusted setup and only hash assumptions, at about 300 KB per proof. It offers unlinkable presentations
> but no per-verifier identifiers. HALP targets the complementary point: per-verifier nullifiers and bans
> for BBS credentials, at a few KB per login, with privacy that survives a quantum adversary but soundness
> that does not.

### 8.9 Check before citing

- The paper's own numbers (an ECDSA-only figure of about 20 or 60 ms appears in different versions).
- Whether the paper claims post-quantum soundness.
- The revocation check.

---

## 9. Argo et al. — practical post-quantum signatures for privacy

**Paper.** S. Argo, T. Güneysu, C. Jeudy, G. Land, A. Roux-Langlois, O. Sanders. *Practical Post-Quantum
Signatures for Privacy.* ACM CCS 2024, DOI 10.1145/3658644.3670297; ePrint 2024/131.

### 9.1 What it is

- A lattice-based *signature with efficient protocols*: a signature that comes with zero-knowledge proofs of
  possession.
- It builds on Jeudy–Roux-Langlois–Sanders (CRYPTO 2023) and on the lattice zero-knowledge framework of
  Lyubashevsky et al. (CRYPTO 2022).
- It is applied to anonymous credentials, blind signatures and group signatures.
- The abstract gives credential presentations **under 80 KB**. An author page I read earlier gave about 54 KB
  for a 2025 revision; that page is now gone **[check the latest ePrint version]**.

### 9.2 Argo et al. in HALP terms

| HALP | Argo et al. |
|---|---|
| Leg A: a BBS proof (classical soundness, perfect hiding) | A lattice credential proof (post-quantum soundness and privacy) |
| Leg B: per-verifier nullifier and ban | None in the abstract **[check the full paper]** |
| About 3.6–3.9 KB | Under 80 KB |

### 9.3 Why it belongs in the comparison

Reviewers will ask: "If you care about quantum adversaries, why not a fully post-quantum credential?" The
answer is a trade:

- **Argo et al.** has post-quantum soundness *and* privacy, but costs tens of KB per presentation. It has no
  per-verifier pseudonyms or banning, and no standard.
- **HALP** has post-quantum privacy only. It runs today, on BBS with CFRG drafts, at a few KB, with
  per-verifier identifiers and bans.

Cloudflare's post of 2025-10-30 on post-quantum anonymous credentials supports the gap. It said that no
post-quantum anonymous credential or blind-signature scheme it surveyed supports per-origin rate limiting.

HALP's Leg B idea, a hash-PRF nullifier inside a proof, would carry over to a post-quantum credential once
one is practical. Present this as the migration path, not a weakness.

### 9.4 Check before citing

- The exact assumptions (module SIS/LWE).
- The final sizes and timings.
- Whether the credential supports pseudonyms, scope-exclusive tags or revocation.

---

## 10. Also read: other work close to HALP

### 10.1 Mayrhofer, Lehmann, shelat — "A Brief Note on Cryptographic Pseudonyms for Anonymous Credentials"

arXiv 2510.05419, October 2025. The HTML version says it was updated on 2026-08-24, so re-read the latest
version. The authors:

- René Mayrhofer (JKU Linz, with a Google affiliation);
- Anja Lehmann (Hasso Plattner Institute), a co-author of the CDL16 BBS+ proofs that Leg A follows;
- abhi shelat (Northeastern), a Longfellow author.

**You must cite it.**

- **Construction.** The credential contains a secret pseudonym seed `pns`. The pseudonym is
  `nym = PRF_pns(scope ‖ idx)`.
  - The recommended PRF is HMAC-SHA256, proven in a generic ZK system over mdoc or SD-JWT credentials, in the
    style of Longfellow.
  - The BBS option is "Hash-DH": `nym = H(scope ‖ idx)^pns`.
  - Rate limiting comes from allowing `1 ≤ idx ≤ ℓ`.
- **Quantum.** The note says the Hash-DH option rests on discrete log and can be broken retroactively once
  quantum computers exist. Use it only where everlasting privacy is not needed. For everlasting-private
  constructions it cites Chairattana-Apirom et al. (ePrint 2025/1030) **[read that paper too]**.
- **Why it matters for HALP.**
  - It states HALP's core observation, in a note by a BBS researcher and a Longfellow author: PRF-based scope
    pseudonyms are not discrete-log-based, and DL-based ones are not safe against harvest now, link later.
  - For BBS it offers only the DL option.
  - **HALP's position:** a concrete, implemented construction of PRF-based (Poseidon), post-quantum-private
    per-verifier nullifiers *for BBS credentials*, without the DL option. It has blind issuance of the seed
    (`ms`), per-domain revocation, a component-by-component hiding analysis and measured costs.

### 10.2 Semaphore (Privacy & Scaling Explorations), the folk origin of Leg B's nullifier

- V4 is current: an identity commitment from an EdDSA (Baby JubJub) key, a Lean Incremental Merkle Tree of
  members, and a nullifier from the secret and a public `scope`.
- The U2SSO copy of the circuit has `nullifier = Poseidon(scope, secret)`.
- The ceremony had more than 400 participants in July 2024.
- Cite it as the origin of hash-based scope nullifiers in SNARKs.
- HALP differs in three ways:
  - an issuer credential instead of group membership;
  - non-membership (bans) instead of membership;
  - a link proof to BBS.

### 10.3 The CFRG per-verifier BBS pseudonyms draft (your baseline; -05)

- Information-theoretic unlinkability for at most N contexts, and linked beyond N.
- N is fixed at issuance.
- Proof size `8 + 272 + 32·(N+1)` B plus a 48 B pseudonym, when nothing else is hidden.
- See [pq-claim.md](pq-claim.md) §3 for the exact bound and the draft's off-by-one.
- The crossover with HALP is planned as PQ plan Phase 4 (not measured yet). The proxy estimate suggests
  sizes cross near N ≈ 100; it is not a measurement.

### 10.4 Anonymous blocklisting lineage and 2026 work

- **BLAC, PEREA, SNARKBlock (IEEE S&P 2022), zk-creds (IEEE S&P 2023).** The lineage behind zk-promises.
  zk-creds is also the best citation for "anonymous credentials built from general-purpose SNARKs".
- **Federated Anonymous Blocklisting** (Soler et al., IEEE Open Journal of the Computer Society 2026; arXiv
  2511.03486).
  - Trusted "realms" with their own blocklists. A user may authenticate only if no trusted realm has blocked
    them.
  - Applied to MLS group messaging.
  - It says it stops blocked users from escaping with new pseudonyms; how is not in the abstract **[check]**.
- **ShadowBlock** (Deng et al., IEEE Transactions on Network Science and Engineering 2026; arXiv 2512.19124).
  - A PRF, accumulator-based non-membership, and aggregated zero-knowledge proofs.
  - True removal from the blocklist, and proofs that can be reused across updates.
- **Privacy Pass / ARC** (rate-limited tokens). The ARC draft expired. Background only.

---

## 11. Synthesis: the problem HALP solves

### 11.1 The requirement matrix

| Requirement | HALP | CFRG nym | SyRA | U2SSO CRS / SRS | zk-promises | Crescent | zkLogin | Longfellow | Argo |
|---|---|---|---|---|---|---|---|---|---|
| R1 Issuer-vetted attributes, selective disclosure | ✓ | ✓ | ✗ | ✗ / ✗ | ✗ | ✓ | ~ (claims hidden, not disclosed) | ✓ | ✓? |
| R2 Stable per-verifier identifier (accounts, Sybil per verifier) | ✓ | ✓ | ✓ | ✓ / ✓ | ✗ (by design) | ✗ | ✓ | ✗ | ✗? |
| R3 Unlimited verifiers at constant cost | ✓ | ✗ (N) | ✓ | ✗ (L) / ✓ | — | — | ✓ | — | — |
| R4 Verifier can ban an account, enforced at login | ✓ | ~ (block the pseudonym) | ~? | ~? / ~? | ✓ (richer) | ✗ | ✗ | ✗ (credential revocation?) | ✗? |
| R5 Cross-verifier unlinkability that survives a CRQC, for every verifier | ✓ computational | ~ (≤ N, information-theoretic) | ✗ | ? / ? (hash-based) | ? | — | ~ (salt holder) | — | — |
| R6 No third party can link | ✓ | ✓ | ✗ (t issuers) | ✓ / ✓ | ✓ | ✓ | ✗ (salt, OP) | ✓ | ✓ |
| R7 No trusted setup | ✗ | ✓ | ✓ | ✓ / ✗ | ✗ | ✗ | ✗ | ✓ | ✓ |
| R8 Post-quantum soundness | ✗ | ✗ | ✗ | ✗ / ✗ | ✗ | ✗ | ✗ | ✓? | ✓ |
| R9 Sybil-proof across re-issuance | ~ (R-2 policy) | ✗ | ✓ | depends on registry | ? | — | — (tied to the OpenID account) | — | — |

Reading it:

- **HALP is the only system with ✓ on R1–R6 together.**
- The nearest are:
  - the CFRG draft (fails R3, and R5 beyond N);
  - U2SSO-SRS (fails R1, and is unanalysed on R5);
  - zkLogin (fails R4 and R6);
  - SyRA (fails R1, R5 and R6).
- HALP pays on R7, R8 and R9.
- Cells with `?` need the paper checks listed in each section.

### 11.2 The problem statement (draft wording to adapt)

> Holders of one issuer credential need a stable pseudonymous account at each of an unbounded number of
> independent services. Each service must be able to enforce one account per credential and ban accounts.
> Services, even colluding ones, must not be able to link a holder's accounts, and this must hold for
> transcripts recorded today and analysed later by a quantum adversary. No third party should hold a secret
> that links. Existing BBS per-verifier pseudonyms give information-theoretic unlinkability for a number of
> verifiers fixed at issuance, at a cost linear in that number, and are linkable beyond it. Pairing- or
> DL-based pseudonym schemes are linkable by a quantum adversary. Hash-based nullifier schemes either have no
> issuer-vetted attributes (Semaphore, U2SSO) or rely on a salt holder and offer no banning (zkLogin).

### 11.3 What is new in HALP (claims you can defend)

1. **Post-quantum-private per-verifier nullifiers for BBS credentials.**
   - Unlimited verifiers, constant cost, and no DL-based pseudonym.
   - Every login value is perfectly or statistically hiding except the two Poseidon outputs
     ([pq-claim.md](pq-claim.md) §1).
   - Contrast with the CFRG draft: computational for unlimited verifiers vs information-theoretic for N
     fixed. Neither dominates the other.
2. **A hybrid that keeps the SNARK small.**
   - BBS is verified natively, and the SNARK (about 20K constraints) carries only the nullifier and
     revocation logic.
   - A cross-group equality proof joins the two.
   - Compare: zkLogin with about 1.1M constraints, and Crescent with gigabyte parameters, both of which check
     the credential signature inside the SNARK.
3. **Per-domain revocation inside the login proof.** Non-membership against the domain's root, with
   verifier-signed registry writes, an audit log and self-revocation. The verifier needs only the current
   root.
4. **The analysis.**
   - The exact quantum bound of the CFRG baseline (N, not N−1, and the draft's off-by-one).
   - The finding that the bounded cross-group proof is only about 2^-8 sound on its own, and the fix (soundness
     comes from the circuit's range check).
   - The nonce-reuse tests and the hiding argument for each component.
5. **An implementation with measured costs**, including the BN254 → BLS12-381 port forced by the 2026
   advisory.

### 11.4 What is not new (credit it)

- Hash or PRF nullifiers per scope: Semaphore, U2SSO-SRS, zkLogin addresses, and the §10.1 note.
- Cross-group equality proofs: Chase–Ganesh–Mohassel, ZKAttest, OKMZ.
- Commit-and-prove glue between proof systems: LegoSNARK, Crescent.
- Banning by nullifier lists: the BLAC lineage, Semaphore, U2SSO.
- Identity-derived keys for Sybil resistance: SyRA (and HALP's R-2 option 2 follows it).

### 11.5 Where HALP is weaker (say it in the paper before reviewers do)

1. **Trusted setup.** It is needed for soundness, not privacy: Groth16 hides perfectly under any
   well-formed CRS, and the prover checks this. Longfellow, SyRA, U2SSO-CRS and CFRG have none.
2. **Classical soundness and revocation.** A CRQC can forge credentials and non-membership proofs. Argo et
   al. and, plausibly, Longfellow are post-quantum sound.
3. **New issuers.** HALP needs BBS issuers. Crescent, zkLogin and Longfellow use issuers that exist today.
4. **Re-issuance escape (R-2).** It is mitigated by policy only. SyRA solves it by design.
5. **Accounts are linkable inside a domain.** This is by design. zk-promises gives unlinkable interactions
   inside a service.
6. **Not everlasting.** The CFRG draft is information-theoretic for up to N verifiers.
7. **Cost.** About 0.76–1.05 s to prove and about 112 ms to verify, in JavaScript. SyRA, CFRG at small N, and
   U2SSO logins are cheaper.
8. **Prototype status.** HTTP login is not wired, the setup is single-party, and the CFRG issuance migration
   is pending.

### 11.6 One-line cheat sheet

| Versus | One line |
|---|---|
| CFRG pseudonyms | Unlimited verifiers at constant cost and computational post-quantum privacy, vs N fixed verifiers at linear cost and information-theoretic privacy |
| SyRA | Hash identifiers of an issuer-blind secret vs pairing pseudonyms that a CRQC or t issuers can link. SyRA wins on re-issuance |
| U2SSO | An issuer-vetted credential with an implicit anonymity set and bans vs self-issued registry membership. Same nullifier idea as its SRS version |
| zk-promises | A cross-service pseudonymous layer vs single-service anonymous moderation. They compose |
| Crescent | The same commit-and-prove architecture, native BBS instead of in-circuit RSA or ECDSA, plus per-verifier nullifiers and bans |
| zkLogin | No salt holder, bans, and a 55× smaller circuit vs existing OpenID issuers and deployment |
| Longfellow | 100× smaller, with identifiers and bans vs no setup and post-quantum soundness |
| Argo et al. | Post-quantum privacy now at a few KB vs full post-quantum security at tens of KB, without identifiers |

---

## 12. Writing the paper

### 12.1 A related-work section outline

1. **Per-verifier pseudonyms for anonymous credentials.**
   - Cite: CFRG BBS pseudonyms, DAA and Hash-DH pseudonyms, the §10.1 note, SyRA.
   - Point: DL- and pairing-based pseudonyms are linkable by a CRQC. CFRG bounds this information-theoretically
     at N.
2. **Hash-based nullifiers and anonymous SSO.**
   - Cite: Semaphore, U2SSO, zkLogin.
   - Point: the same nullifier idea, but no issuer attributes, or a salt holder, and no banning.
3. **Anonymous blocklisting and moderation.**
   - Cite: BLAC, PEREA, SNARKBlock, zk-creds, zk-promises, Federated Anonymous Blocklisting, ShadowBlock.
   - Point: richer moderation inside one service. HALP is the cross-service enrolment and ban layer.
4. **Zero knowledge over existing credentials.**
   - Cite: Crescent, zkLogin, Longfellow.
   - Point: existing issuers, but no per-verifier identifiers. Their in-circuit signature checks explain the
     size of their circuits or proofs.
5. **Post-quantum anonymous credentials.**
   - Cite: Argo et al. and the lattice line, and the Cloudflare survey.
   - Point: full post-quantum security at tens of KB, with no per-verifier identifiers. HALP's Leg B carries
     over.
6. **Linking proof systems.**
   - Cite: Chase–Ganesh–Mohassel, ZKAttest, OKMZ, LegoSNARK.
   - Point: HALP's Leg C, and what it needs from the circuit's range check.

### 12.2 Reviewer questions to prepare for

1. **"Why not the CFRG per-verifier pseudonyms?"**
   - N is fixed at issuance, and the cost is linear in N.
   - Unlinkability is perfect up to N and lost beyond it against a CRQC.
   - HALP covers unlimited verifiers at constant cost.
   - Report both notions side by side. Neither dominates.
2. **"Semaphore and U2SSO already have Poseidon nullifiers. What is new?"**
   - An issuer credential with attributes and blind issuance of the secret.
   - No membership tree of all users.
   - The BBS/CFRG link (Leg C).
   - Bans enforced at every login.
   - The post-quantum analysis of the *whole* login, not only of the nullifier.
3. **"Why not Longfellow plus an HMAC pseudonym (§10.1)?"**
   - About 100× larger proofs.
   - The mdoc issuer would have to sign a seed without seeing it.
   - No ban mechanism yet.
   - Concede that it has no setup and post-quantum soundness, and say where HALP's design would move if one
     wanted that (a hash-based proof system for Leg B).
4. **"Why does soundness not need to be post-quantum?"**
   - Harvest-now-link-later attacks target the privacy of recorded transcripts.
   - Soundness matters only at login time. When a CRQC appears, switch the soundness primitives; recorded
     logins stay unlinkable.
   - Cloudflare's framing ("PQ-unlinkable") supports this split.
5. **"Trusted setup?"**
   - Privacy holds under any well-formed CRS, and the prover checks it.
   - Soundness needs the ceremony (R-3).
   - A universal-setup or transparent Leg B is future work.
6. **"What stops a banned user from getting a new credential?"**
   - Today: R-2 option 1, an issuance policy.
   - Planned: the threshold-OPRF spec, which is SyRA's idea.
   - State the trade: the identity provers become able to link.
7. **"Why prove at every login when U2SSO proves once?"**
   - Each login re-proves non-revocation against the current root, the binding to the challenge and the
     origin, and the attributes.
   - A session-key mode after the first login is possible future work.
8. **"Why not SyRA? It is cheaper and Sybil-proof."**
   - Its pseudonyms are linkable by discrete logarithms, and t issuers can recompute them.
   - It has no attribute credentials.
9. **"Is Poseidon secure against quantum attacks?"**
   - That is an assumption: there is no published quantum analysis.
   - Grover gives about 2^64 per target with 128-bit `ms`.
   - State the multi-target bound and the 256-bit option.
10. **"Your numbers come from different machines."** Say so in the table caption. Compare orders of
    magnitude, and give HALP's machine.

### 12.3 Checklist before submission

- [ ] SyRA: assumptions, pseudonym group, issuer view of `s`, revocation, numbers (§3.8).
- [ ] U2SSO: registry admission, whether master identities can be banned, venue and authors (§4.8).
- [ ] zk-promises: enrolment and Sybil assumption, Groth16 curve and proof size (§5.8).
- [ ] Crescent: the paper's own numbers; any revocation in the final version (§6.8).
- [ ] zkLogin: BN254 named in the paper; which values are public on chain (§7.8).
- [ ] Longfellow: own numbers, post-quantum claim, revocation check (§8.9).
- [ ] Argo et al.: assumptions, sizes, pseudonym support (§9.4).
- [ ] Read the §10.1 note's latest version and ePrint 2025/1030 (everlasting pseudonyms).
- [ ] Re-read HALP's own claim limits in [pq-claim.md](pq-claim.md) §2 and
      [implementation-record.md](implementation-record.md) §10 before writing any comparison cell.
- [ ] Decide whether the paper describes the BN254 or the BLS12-381 Leg B. The paper prose is still BN254, and
      the port is uncommitted.

### 12.4 Self-test (answer without looking)

1. Why is SyRA's pseudonym linkable by a CRQC while HALP's `Nf` is not?
2. Which U2SSO construction has a bounded number of services, and why?
3. Why does zkLogin need about 1.1M constraints while HALP needs about 20K?
4. What gives zk-promises more privacy than HALP inside one service, and what does it cost?
5. On which three axes is Longfellow better than HALP?
6. What is the exact quantum bound of the CFRG pseudonyms, and why is HALP's claim "computational"?
7. Which HALP limitation does SyRA solve, and what would HALP give up to copy it?

---

## 13. Sources

HALP documents in this repository:

- [HALP_SYSTEM_OVERVIEW.md](../HALP_SYSTEM_OVERVIEW.md)
- [pq-claim.md](pq-claim.md)
- [pq-feasibility-report.md](pq-feasibility-report.md) (§8: zk-promises facts verified from the PDF)
- [r2-identity-bound-ms.md](r2-identity-bound-ms.md)
- [implementation-record.md](implementation-record.md) (§9.2; §13.3 is in the uncommitted BLS12-381 port)
- [leg-b-curve-migration.md](leg-b-curve-migration.md)

SyRA:

- IOG paper page: https://www.iog.io/papers/syra-sybil-resilient-anonymous-signatures-with-applications-to-decentralized-identity
- DOI: https://doi.org/10.1145/3719027.3744806 · ePrint 2024/379: https://eprint.iacr.org/2024/379
- Rust crate: https://docs.rs/syra/latest/syra/ (modules `threshold_issuance`, `pseudonym`, `pseudonym_alt`, `vrf`) · https://github.com/docknetwork/crypto/tree/main/syra

U2SSO:

- ePrint 2025/618: https://eprint.iacr.org/2025/618
- USC research record: https://research.usc.edu.au/esploro/outputs/preprint/Anonymous-Self-Credentials-and-their-Application-to/991235801402621
- Code: https://github.com/BoquilaID/U2SSO, including `crypto-snark/circuits/semaphore.circom`,
  `crypto-dbpoe/src/modules/ringcip/main_impl.h` and `ring_impl.h`, `asc_crs_data.csv`, `asc_srs_data.csv`
- Bern thesis: https://crypto.unibe.ch/archive/theses/2025.bsc.yanis.berger.pdf

zk-promises:

- USENIX page: https://www.usenix.org/conference/usenixsecurity25/presentation/shih
- Code: https://github.com/moshih/zk-promises

Crescent:

- ePrint 2024/2013: https://eprint.iacr.org/2024/2013
- Code: https://github.com/microsoft/crescent-credentials (`creds/Cargo.toml`, `creds/src/lib.rs`,
  `circuit_setup/scripts/run_setup.sh`)
- Microsoft Research blog: https://www.microsoft.com/en-us/research/blog/crescent-library-brings-privacy-to-digital-identity-systems/
- Third-party comparison of Crescent and Longfellow: https://eid-privacy.github.io/wp0/2025/11/28/crescent-longfellow-showdown.html

zkLogin:

- arXiv 2401.11735: https://arxiv.org/abs/2401.11735 (full text: https://arxiv.org/html/2401.11735)
- DBLP: https://dblp.org/rec/conf/ccs/BaldimtsiC0LMR024.html
- Sui documentation: https://docs.sui.io/concepts/cryptography/zklogin
- Ceremony post: https://blog.sui.io/crs-ceremony-zklogin/

Longfellow ZK:

- IACR CiC: https://cic.iacr.org/p/3/1/7 (DOI 10.62056/a3qjmpgxq) · ePrint 2024/2010: https://eprint.iacr.org/2024/2010
- Code: https://github.com/google/longfellow-zk
- IETF draft: https://datatracker.ietf.org/doc/draft-google-cfrg-libzk/ (replaced by `draft-irtf-cfrg-longfellow`)

Argo et al.:

- DOI: https://doi.org/10.1145/3658644.3670297 · ePrint 2024/131: https://eprint.iacr.org/2024/131

Pseudonym note and other work:

- Mayrhofer, Lehmann, shelat: https://arxiv.org/abs/2510.05419
- Semaphore V4 documentation: https://docs.semaphore.pse.dev/
- Federated Anonymous Blocklisting: https://arxiv.org/abs/2511.03486
- ShadowBlock: https://arxiv.org/abs/2512.19124
- zk-creds: https://eprint.iacr.org/2022/878
- Cloudflare, post-quantum anonymous credentials (2025-10-30): https://blog.cloudflare.com/pq-anonymous-credentials/
