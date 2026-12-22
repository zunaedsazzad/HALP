/**
 * crossgroup-bounded.ts — Leg C: cross-group equality via a bounded response
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Same statement as crossgroup-eq-bits.ts: the master secret committed on
 * BLS12-381 (P_bls, tied to the BBS+ credential) equals the one committed on
 * Jubjub (C_bj, opened by the Groth16 circuit). Same three links. (The name C_bj
 * predates the 2026-12 port from Baby JubJub/BN254 to Jubjub/BLS12-381; it is kept
 * because it is a wire and API name.)
 *
 *   ① same-group:   P_bls opens to the BBS+ `ms`  (shares response sMs, nonce ρ_ms)
 *   ② cross-group:  P_bls and C_bj commit the same `ms`   ← THIS is what changed
 *   ③ in-circuit:   C_bj opens to the pseudonym's `ms`  (Leg B / SNARK — not here)
 *
 * Why the bit decomposition was there, and why it is not needed
 * -------------------------------------------------------------
 * r_BLS ≈ 2^254.86 and ℓ_J ≈ 2^251.86, so a Schnorr response z = k + c·ms
 * reduced mod one order is not the same integer as the response reduced mod the
 * other; no single z is well-defined in both groups. The bit version sidesteps
 * this by committing each bit separately (250 OR-proofs, ~13.7 s, 97.8 KiB).
 *
 * But that obstruction only bites when `ms` can approach the modulus. Bound `ms`
 * below 2^t and pick the nonce wide enough, and z = k_ms + c·ms *never wraps* —
 * it is the same integer on both sides, and one sigma protocol suffices. The
 * verifier's range check on z is what carries soundness.
 *
 * This is a classic technique (range-bounded responses for cross-group and
 * integer-commitment equality: Camenisch–Michels; the small-exponent case in
 * Chase–Ganesh–Mohassel, CRYPTO 2016). It is not novel here. What is ours is the
 * measurement: the general construction had never been benchmarked, it costs 98 %
 * of HALP's proof envelope, and bounding `ms` collapses it.
 *
 * Protocol (per repetition i = 1..R)
 * ----------------------------------
 *   k_ms,i ←$ [0, 2^(t+λc+λs))    k_ρ,i ←$ Z_ℓ    k_τ,i ←$ Z_r
 *   T_bj,i  = k_ms,i·G_bj  + k_ρ,i·H_bj
 *   T_bls,i = k_ms,i·G_bls + k_τ,i·H_bls
 *   c_i     = H("HALP_CG_V2" ‖ c ‖ params ‖ i) mod 2^λc   (c = global HALP challenge)
 *   z_ms,i  = k_ms,i + c_i·ms                            OVER ℤ — no reduction
 *   z_ρ,i   = k_ρ,i  + c_i·ρ   mod ℓ
 *   z_τ,i   = k_τ,i  + c_i·τ   mod r
 *
 * Verify, per repetition:
 *   0 ≤ z_ms,i < 2^(t+λc+λs+1)                           ← carries soundness
 *   z_ms,i·G_bj  + z_ρ,i·H_bj  == T_bj,i  + c_i·C_bj
 *   z_ms,i·G_bls + z_τ,i·H_bls == T_bls,i + c_i·P_bls
 * plus link ① exactly as before, under the FULL challenge c.
 *
 * Parameters
 * ----------
 * Three conditions, all checked by `assertParams`:
 *
 *   (1) no-wrap:        t + λc + λs + 1 ≤ 251          (so z < 2^251 < ℓ_J < r_BLS)
 *   (2) circuit-bound:  2^(t+λc+λs+1) + 2^(B+λc) < ℓ_J, with B = CIRCUIT_MS_BITS = 129
 *                       (the circuit's Num2Bits on masterSecret), and t ≤ B
 *   (3) challenge space: R · λc ≥ 128
 *
 * Statistical ZK is 2^-λs per repetition: k_ms is uniform on [0, 2^(t+λc+λs)) and
 * c_i·ms < 2^(t+λc), so z_ms is within 2^-λs of uniform.
 *
 * The `+1` in (1) is deliberate: an honest z_ms can exceed 2^(t+λc+λs) with
 * probability ~2^-λs, and widening the accepted range by one bit removes the
 * prover abort. An honest z_ms is < 2^(t+λc+λs) + 2^(t+λc) < 2^(t+λc+λs+1) always.
 *
 * Soundness (G-7, audit 2026-11-24; restated in plan Phase 1a, 2026-12-09)
 * -----------------------------------------------------------------------
 * Leg C on its own is NOT sound at the 2^-128 level. A cheating prover commits to a
 * rational a/b (P_bls and C_bj then hold DIFFERENT integers, both ≈ the group order),
 * grinds the first round until b divides every c_i, and answers z_i = κ_i + (c_i / b)·a.
 * verifyCrossGroup ACCEPTS. With b = 2 that happens with probability b^-R = 2^-8 per
 * first-round attempt at PARAMS_DEFAULT (test/legc-rational-witness.test.mjs builds it).
 *
 * The SYSTEM is sound because Leg C is never accepted without Leg B: verifyLogin requires
 * the SNARK's public commitment to equal C_bj, verifyAuth refuses to run without it, and
 * the circuit range-checks the opening of C_bj with Num2Bits(129). Knowledge soundness of
 * the SNARK gives an opening C_bj = ms_bj·G + ρ·H with 0 ≤ ms_bj < 2^B. Two accepting
 * answers (z, c) and (z', c') to one repetition then give, by binding of the Jubjub
 * Pedersen commitment, z − z' ≡ (c − c')·ms_bj (mod ℓ_J). Both sides are integers of
 * absolute value < 2^zBits and < 2^(B+λc), so when condition (2) holds their difference
 * is a multiple of ℓ_J smaller than ℓ_J, i.e. zero: z − z' = (c − c')·ms_bj over ℤ.
 * The BLS12-381 equation gives z − z' ≡ (c − c')·ms_bls (mod r), so ms_bls ≡ ms_bj
 * (mod r), and since ms_bj < 2^129 < r the value bound to the BBS credential (link ①)
 * is exactly the circuit's ms. Each repetition is special-sound on its own, so the
 * soundness error is 2^-(R·λc) = 2^-128 (plus Fiat–Shamir query loss), under discrete log
 * on both curves and SNARK knowledge soundness. The rational-witness forgery fails here
 * because its C_bj has no opening below 2^129.
 *
 * An earlier "extraction" condition t + 2λc + λs + 1 ≤ 249 argued for a STANDALONE
 * extractor; that argument never held (the attack above), and with the circuit bound it
 * is not needed. Dropping it raised λs from 88 to 105 at the same λc and R (D4); the
 * port to Jubjub (ℓ_J ≈ 2^251.86, one bit more room than Baby JubJub) raised it to 106.
 *
 *   - Never relax or remove Num2Bits(129) in the circuit; CIRCUIT_MS_BITS must equal the
 *     circuit's msBitWidth. test/circuit-bounds.test.mjs pins the circuit side.
 *   - Never accept Leg C without Leg B's opening of the same C_bj.
 *   - PARAMS_CONSERVATIVE (λc = 1, Δc = ±1) has no rational-witness attack (b would have
 *     to divide ±1), if standalone soundness ever matters more than size.
 *
 * Verifier policy, not prover choice
 * ----------------------------------
 * (t, λc, λs, R) come from the verifier's CGParams. They are NOT read off the
 * wire. The bit version derived `nbits` from `proof.bits.length`, which let a
 * prover send nbits = 8 and commit only ms mod 256; that hole does not exist here.
 * The parameters are hashed into the transcript, so a mismatch fails Fiat–Shamir.
 */

import { curve } from './bbs-noble';
import * as jj from './jubjub-noble';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';

const { bls, Fr, mulG1, fAdd, fMul, fc } = curve;
type G1Point = ReturnType<typeof mulG1>;

/** Jubjub prime-subgroup order ℓ_J (the order of G_J and H_J). */
export const L_J: bigint = jj.L_J;
/** BLS12-381 scalar field order r. */
export const R_BLS: bigint = Fr.ORDER;

// ── Parameters ────────────────────────────────────────────────────────────────

export interface CGParams {
  /** Bound on the master secret: ms < 2^t. */
  t: number;
  /** Challenge bit-length per repetition. */
  lc: number;
  /** Statistical zero-knowledge slack; ZK error is 2^-ls per repetition. */
  ls: number;
  /** Number of repetitions. */
  R: number;
}

/**
 * Shipped default.
 *
 * t=128: the master secret is 128 bits (FieldOperations.MS_BITS). It is only ever used
 * inside perfectly hiding Pedersen commitments (C_bj, P_bls) and under Poseidon (P, Nf);
 * it is never published as a raw discrete-log exponent.
 *
 * λs sits at the ceiling `maxLambdaS(128, 16) = 106`. Statistical zero-knowledge is
 * 2^-λs per repetition, so setting λs below the ceiling buys nothing and weakens the
 * claim. λs is paid for only in bits of z_ms — a byte or two per repetition.
 *
 * no-wrap 128+16+106+1 = 251 ≤ 251 ✓ · circuit-bound 2^251 + 2^145 < ℓ_J ✓
 * challenge space 8·16 = 128 ✓ (standalone soundness ≈ 2^-8, see above; with the
 * circuit's Num2Bits(129) the system is 2^-128) · statistical ZK 2^-106 per repetition ·
 * 1,568 B
 */
export const PARAMS_DEFAULT: CGParams = { t: 128, lc: 16, ls: 106, R: 8 };

/**
 * Binary challenges: Δc = ±1 always, so two transcripts extract `ms` exactly with
 * textbook special soundness and no relaxed-opening caveat at all.
 *
 * no-wrap 251 ≤ 251 ✓ · circuit-bound ✓ · challenge space 128·1 = 128 ✓
 * statistical ZK 2^-121 per repetition · 22,688 B
 */
export const PARAMS_CONSERVATIVE: CGParams = { t: 128, lc: 1, ls: 121, R: 128 };

/**
 * Middle operating point.
 *
 * no-wrap 251 ≤ 251 ✓ · circuit-bound ✓ · challenge space 16·8 = 128 ✓
 * statistical ZK 2^-114 per repetition · 2,976 B
 */
export const PARAMS_BALANCED: CGParams = { t: 128, lc: 8, ls: 114, R: 16 };

/** Bit-width of the accepted response range: z_ms < 2^zBits. */
export const zBits = (p: CGParams): number => p.t + p.lc + p.ls + 1;
/** Inclusive-exclusive upper bound on an accepted z_ms. */
export const zBound = (p: CGParams): bigint => 1n << BigInt(zBits(p));
/** Bytes needed to serialize z_ms. */
export const zBytes = (p: CGParams): number => Math.ceil(zBits(p) / 8);

/** Largest w with 2^w < ℓ_J (ℓ_J ≈ 2^251.86; it was 250 on Baby JubJub, ℓ ≈ 2^250.60). */
export const L_BITS = 251;

/**
 * The circuit's range check on masterSecret: Num2Bits(129) in circuits/halp-auth.circom
 * (`HalpAuth(20, 129)`). Leg C's binding argument depends on it (see "Soundness" above).
 * Must equal the circuit's msBitWidth; test/circuit-bounds.test.mjs pins the circuit.
 */
export const CIRCUIT_MS_BITS = 129;

/**
 * The largest statistical-ZK parameter admissible at `(t, λc)`: the no-wrap condition
 * λs ≤ L_BITS − 1 − t − λc = 250 − t − λc. (The circuit-bound condition only limits λc:
 * 2^(129+λc) < ℓ_J needs λc ≤ 122.) There is never a reason to ship below it.
 */
export const maxLambdaS = (t: number, lc: number): number => L_BITS - 1 - t - lc;

// assertParams runs on every verification, so an unconditional warning would flood
// any benchmark. Warn once per distinct (t, λc, λs).
const warnedLambdaS = new Set<string>();

export function assertParams(p: CGParams): void {
  const bad = (m: string): never => {
    throw new Error(`crossgroup-bounded: invalid parameters {t:${p.t},lc:${p.lc},ls:${p.ls},R:${p.R}} — ${m}`);
  };
  if (p.t < 1 || p.lc < 1 || p.ls < 1 || p.R < 1) bad('all parameters must be positive');
  if (zBits(p) > L_BITS) {
    bad(`z_ms can wrap ℓ_J: t+λc+λs+1 = ${zBits(p)} > ${L_BITS}. Soundness is lost.`);
  }
  if (p.t > CIRCUIT_MS_BITS) {
    bad(`t = ${p.t} exceeds the circuit's range check (${CIRCUIT_MS_BITS} bits): honest provers would fail Leg B.`);
  }
  if ((1n << BigInt(zBits(p))) + (1n << BigInt(CIRCUIT_MS_BITS + p.lc)) >= L_J) {
    bad(
      `circuit-bound binding fails: 2^${zBits(p)} + 2^${CIRCUIT_MS_BITS + p.lc} ≥ ℓ_J. ` +
        `Lower λc or λs — z − z' = Δc·ms would no longer be forced over the integers.`,
    );
  }
  if (p.R * p.lc < 128) bad(`challenge space is 2^${p.R * p.lc}, want ≥ 2^128`);

  // Valid but wasteful: λs is free up to the ceiling, and a low one weakens the
  // statistical-ZK claim for no benefit. This is how λs=48 shipped once already.
  const ceil = maxLambdaS(p.t, p.lc);
  const key = `${p.t}:${p.lc}:${p.ls}`;
  if (p.ls < ceil && !warnedLambdaS.has(key)) {
    warnedLambdaS.add(key);
    console.warn(
      `crossgroup-bounded: λs=${p.ls} is below the ceiling maxLambdaS(${p.t},${p.lc})=${ceil}. ` +
        `Statistical ZK is 2^-${p.ls}/rep when 2^-${ceil} is available for ` +
        `${Math.ceil((ceil - p.ls) / 8)} more byte(s) per repetition.`,
    );
  }
}

// ── Generators (identical to the bit version — Leg A commits on the same G1) ──

const G_BLS: G1Point = bls.G1.hashToCurve(new TextEncoder().encode('G'), {
  DST: 'HALP_CROSSGROUP_BLS_V1',
}) as unknown as G1Point;
const H_BLS: G1Point = bls.G1.hashToCurve(new TextEncoder().encode('H'), {
  DST: 'HALP_CROSSGROUP_BLS_V1',
}) as unknown as G1Point;

// Every scalar multiplication the prover performs is against one of these two points,
// and @noble/curves does NOT build a wNAF table unless asked: an unprepared point costs
// ~3.2 ms per multiplication against ~1.0 ms for a prepared one. The table itself is
// built lazily on first use, so declaring it here is free. Jubjub's generators get
// the same treatment in jubjub-noble.ts.
(G_BLS as unknown as { precompute(w: number): void }).precompute(8);
(H_BLS as unknown as { precompute(w: number): void }).precompute(8);

export type Pt = jj.Pt;

const cL = jj.cL;
const cR = (x: bigint): bigint => ((x % R_BLS) + R_BLS) % R_BLS;
const blsCommit = (v: bigint, blind: bigint): G1Point => mulG1(G_BLS, v).add(mulG1(H_BLS, blind));

// Random scalars (wide reduction to avoid modulo bias).
const randBls = (): bigint => fc(BigInt('0x' + Buffer.from(randomBytes(48)).toString('hex')));
const randL = (): bigint => cL(BigInt('0x' + Buffer.from(randomBytes(48)).toString('hex')));
/** Uniform on [0, 2^bits) — drawn wide then masked, so exactly uniform, no bias. */
function randBits(bits: number): bigint {
  const buf = randomBytes(Math.ceil(bits / 8) + 16);
  return BigInt('0x' + Buffer.from(buf).toString('hex')) & ((1n << BigInt(bits)) - 1n);
}

// ── Wire types ────────────────────────────────────────────────────────────────

/** One repetition of the bounded sigma protocol. */
export interface RepProof {
  Tbls: G1Point;
  Tbj: Pt;
  /** z_ms = k_ms + c_i·ms, an INTEGER in [0, 2^(t+λc+λs+1)) — not a field element. */
  zMs: bigint;
  zRho: bigint; // mod ℓ
  zTau: bigint; // mod r
}

export interface CrossGroupProof {
  Pbls: G1Point; // BLS commitment to ms
  Cbj: Pt; // Jubjub commitment to ms (== SNARK public commitmentX/Y)
  Tlink: G1Point; // link① first-round commitment (uses ρ_ms as the ms-nonce)
  zt: bigint; // link① response for the H_bls blinding τ
  reps: RepProof[];
}

export interface ProveResult {
  proof: CrossGroupProof;
  Cbj: Pt; // surfaced for the SNARK public input
  r: bigint; // Jubjub blinding ρ (feeds SNARK blindingFactor)
  t: bigint; // BLS blinding τ (secret)
}

interface RepState {
  kMs: bigint;
  kRho: bigint;
  kTau: bigint;
  Tbls: G1Point;
  Tbj: Pt;
}

interface ProveState {
  params: CGParams;
  ms: bigint;
  tau: bigint;
  rho: bigint;
  Pbls: G1Point;
  Cbj: Pt;
  rhoMs: bigint;
  rhoT: bigint;
  Tlink: G1Point;
  reps: RepState[];
  /** set by proveFinish: a state answers exactly one challenge (G-10) */
  finished?: boolean;
}

// ── Challenge derivation ──────────────────────────────────────────────────────

/**
 * Per-repetition challenges, derived inside the module from the single global
 * challenge so the orchestrator's one-challenge contract is unchanged.
 */
export function repChallenges(c: bigint, p: CGParams): bigint[] {
  const mask = (1n << BigInt(p.lc)) - 1n;
  const base = new Uint8Array([
    ...new TextEncoder().encode('HALP_CG_V2'),
    ...s32(cL(c)),
    ...paramBytes(p),
  ]);
  const out: bigint[] = [];
  for (let i = 0; i < p.R; i++) {
    const buf = new Uint8Array(base.length + 4);
    buf.set(base, 0);
    new DataView(buf.buffer).setUint32(base.length, i, false);
    out.push(BigInt('0x' + Buffer.from(sha256(buf)).toString('hex')) & mask);
  }
  return out;
}

// ── Prover ────────────────────────────────────────────────────────────────────

/**
 * Phase 1: build P_bls, C_bj, and every first-round commitment.
 * `rhoMs` is the BBS+ ms-nonce (from bbs-noble proveHiddenCommit) so link① shares it.
 */
export function proveCommit(
  ms: bigint,
  rhoMs: bigint,
  params: CGParams = PARAMS_DEFAULT,
): { commitBytes: Uint8Array; state: ProveState; Cbj: Pt; r: bigint } {
  assertParams(params);
  if (ms < 0n || ms >= 1n << BigInt(params.t)) {
    throw new Error(
      `crossgroup-bounded.proveCommit: ms must satisfy 0 <= ms < 2^${params.t} ` +
        `(got a ${ms.toString(2).length}-bit value). Generate it with ` +
        `FieldOperations.randomMasterSecret().`,
    );
  }

  const rho = randL(); // Jubjub blinding — becomes the SNARK's blindingFactor
  const tau = randBls(); // BLS blinding
  const Pbls = blsCommit(ms, tau);
  const CbjP = jj.commit(ms, rho);

  const kw = params.t + params.lc + params.ls;
  const reps: RepState[] = [];
  for (let i = 0; i < params.R; i++) {
    const kMs = randBits(kw);
    const kRho = randL();
    const kTau = randBls();
    reps.push({
      kMs,
      kRho,
      kTau,
      Tbls: mulG1(G_BLS, kMs).add(mulG1(H_BLS, kTau)),
      Tbj: jj.toPt(jj.commit(kMs, kRho)),
    });
  }

  // link① first-round commitment: T_link = ρ_ms·G_bls + ρ_t·H_bls
  const rhoT = randBls();
  const Tlink = mulG1(G_BLS, rhoMs).add(mulG1(H_BLS, rhoT));

  const Cbj = jj.toPt(CbjP);
  const state: ProveState = { params, ms, tau, rho, Pbls, Cbj, rhoMs, rhoT, Tlink, reps };
  return { commitBytes: transcript(state), state, Cbj, r: rho };
}

/**
 * Phase 2: with the global challenge `c` (in [0,ℓ)) and the BBS+ ms-response
 * `sMs`, produce all responses. `sMs` is used verbatim as link①'s ms-response,
 * so it is not recomputed here.
 */
export function proveFinish(state: ProveState, c: bigint, _sMs?: bigint): CrossGroupProof {
  if (state.finished) throw new Error('crossgroup-bounded.proveFinish: this commit state was already finished. Answering a second challenge with the same nonces leaks the secret (G-10); start again from the commit step.');
  const p = state.params;
  const cc = cL(c);
  const ch = repChallenges(cc, p);

  const reps: RepProof[] = state.reps.map((st, i) => ({
    Tbls: st.Tbls,
    Tbj: st.Tbj,
    zMs: st.kMs + ch[i] * state.ms, // over ℤ — the whole point
    zRho: cL(st.kRho + ch[i] * state.rho),
    zTau: cR(st.kTau + ch[i] * state.tau),
  }));

  // link① response for τ: z_t = ρ_t + c·τ  (ms-response is sMs, supplied externally)
  const zt = fAdd(state.rhoT, fMul(cc, state.tau));

  // Single use (G-10): two answers from one k_ms,i give (z1 − z2)/(c1_i − c2_i) = ms over ℤ.
  state.finished = true;
  state.rhoT = 0n;
  for (const r of state.reps) r.kMs = r.kRho = r.kTau = 0n;

  return { Pbls: state.Pbls, Cbj: state.Cbj, Tlink: state.Tlink, zt, reps };
}

/** Convenience single-shot (caller supplies external `c` and `sMs`). */
export function proveCrossGroup(
  ms: bigint,
  rhoMs: bigint,
  c: bigint,
  sMs: bigint,
  params: CGParams = PARAMS_DEFAULT,
): ProveResult {
  const { state } = proveCommit(ms, rhoMs, params);
  const proof = proveFinish(state, c, sMs);
  return { proof, Cbj: state.Cbj, r: state.rho, t: state.tau };
}

// ── Verifier ──────────────────────────────────────────────────────────────────

/**
 * Verify under challenge `c` and the BBS+ ms-response `sMs`, against the
 * verifier's own `params`. The caller separately checks that `c` matches the
 * global transcript and that `sMs` is what bbs-noble.verifyHidden returned.
 */
export function verifyCrossGroup(
  proof: CrossGroupProof,
  c: bigint,
  sMs: bigint,
  params: CGParams = PARAMS_DEFAULT,
): boolean {
  assertParams(params);
  // Repetition count is policy, not prover choice.
  if (proof.reps.length !== params.R) return false;

  const cc = cL(c);
  const ch = repChallenges(cc, params);
  const bound = zBound(params);

  let Cbj: jj.JP;
  try {
    Cbj = jj.fromPt(proof.Cbj);
    Cbj.assertValidity();
  } catch {
    return false; // C_bj off-curve
  }

  // C_bj and P_bls are each multiplied once per repetition. They are per-proof values,
  // so unlike the generators they get no long-lived table — but a SMALL window still
  // pays for itself from about four uses (measured: 6.4 ms vs 12.1 ms for R=4 on G1).
  // Window 8 does not: its table build alone costs more than the multiplications.
  const prep = (P: { precompute(w: number): void }): void => P.precompute(4);
  prep(Cbj as unknown as { precompute(w: number): void });
  prep(proof.Pbls as unknown as { precompute(w: number): void });

  for (let i = 0; i < params.R; i++) {
    const rp = proof.reps[i];

    // The range check is what carries soundness — without it z_ms could wrap ℓ_J
    // and the two group equations would stop pinning the same integer.
    if (rp.zMs < 0n || rp.zMs >= bound) return false;
    if (rp.zRho < 0n || rp.zRho >= L_J) return false;
    if (rp.zTau < 0n || rp.zTau >= R_BLS) return false;

    let Tbj: jj.JP;
    try {
      Tbj = jj.fromPt(rp.Tbj);
      Tbj.assertValidity();
    } catch {
      return false;
    }

    // Jubjub: z_ms·G + z_ρ·H == T_bj + c_i·C_bj
    const lhsJ = jj.mul(jj.G_J, rp.zMs).add(jj.mul(jj.H_J, rp.zRho));
    const rhsJ = Tbj.add(jj.mul(Cbj, ch[i]));
    if (!lhsJ.equals(rhsJ)) return false;

    // BLS12-381 G1: z_ms·G + z_τ·H == T_bls + c_i·P_bls
    const lhsB = mulG1(G_BLS, rp.zMs).add(mulG1(H_BLS, rp.zTau));
    const rhsB = rp.Tbls.add(ch[i] === 0n ? bls.G1.Point.ZERO : mulG1(proof.Pbls, ch[i]));
    if (!lhsB.equals(rhsB)) return false;
  }

  // ① link: sMs·G_bls + zt·H_bls == T_link + c·P_bls
  const lhs = mulG1(G_BLS, sMs).add(mulG1(H_BLS, proof.zt));
  const rhs = proof.Tlink.add(mulG1(proof.Pbls, cc));
  if (!lhs.equals(rhs)) return false;

  return true;
}

// ── Transcript ────────────────────────────────────────────────────────────────

const g1b = (P: G1Point): Uint8Array => P.toBytes(true);
const s32 = (x: bigint): Uint8Array =>
  Uint8Array.from(Buffer.from(x.toString(16).padStart(64, '0'), 'hex'));

/**
 * Parameters enter the Fiat–Shamir hash, so a prover and verifier that disagree
 * on (t, λc, λs, R) derive different challenges and the proof fails rather than
 * silently verifying under weaker parameters than the verifier intended.
 */
function paramBytes(p: CGParams): Uint8Array {
  const b = new Uint8Array(16);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, p.t, false);
  dv.setUint32(4, p.lc, false);
  dv.setUint32(8, p.ls, false);
  dv.setUint32(12, p.R, false);
  return b;
}

function concat(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function transcriptParts(
  params: CGParams,
  Pbls: G1Point,
  Cbj: Pt,
  Tlink: G1Point,
  reps: { Tbls: G1Point; Tbj: Pt }[],
): Uint8Array {
  const parts: Uint8Array[] = [
    // V3 since the port to Jubjub (V2 hashed Baby JubJub points in circomlib's packing).
    new TextEncoder().encode('HALP_CROSSGROUP_V3'),
    paramBytes(params),
    g1b(Pbls),
    jj.pack(jj.fromPt(Cbj)),
    g1b(Tlink),
  ];
  for (const rp of reps) parts.push(g1b(rp.Tbls), jj.pack(jj.fromPt(rp.Tbj)));
  return concat(parts);
}

/** Serialize all first-round commitments (the bytes that must enter `c`). */
export function transcript(state: ProveState): Uint8Array {
  return transcriptParts(state.params, state.Pbls, state.Cbj, state.Tlink, state.reps);
}

/** Reconstruct the same bytes from a proof (verifier side). */
export function transcriptFromProof(p: CrossGroupProof, params: CGParams = PARAMS_DEFAULT): Uint8Array {
  return transcriptParts(params, p.Pbls, p.Cbj, p.Tlink, p.reps);
}

/** Derive a challenge in Z_ℓ from transcript bytes (+ optional extra, e.g. BBS commitments). */
export function challengeFromTranscript(commitBytes: Uint8Array, extra?: Uint8Array): bigint {
  const buf = extra ? concat([commitBytes, extra]) : commitBytes;
  return cL(BigInt('0x' + Buffer.from(sha256(buf)).toString('hex')));
}

// ── Serialization ─────────────────────────────────────────────────────────────

const beBytes = (x: bigint, n: number): Uint8Array =>
  Uint8Array.from(Buffer.from(x.toString(16).padStart(n * 2, '0'), 'hex'));
const beRead = (b: Uint8Array): bigint =>
  b.length === 0 ? 0n : BigInt('0x' + Buffer.from(b).toString('hex'));

/**
 * Compact wire encoding. At PARAMS_DEFAULT this is 160 + 8·176 = 1,568 bytes,
 * against 100,160 for the bit version.
 *
 *   header  P_bls 48 ‖ C_bj 32 ‖ T_link 48 ‖ z_t 32
 *   per rep T_bls 48 ‖ T_bj 32 ‖ z_ms ⌈zBits/8⌉ ‖ z_ρ 32 ‖ z_τ 32
 *
 * Jubjub points (C_bj, T_bj) use the Zcash encoding: y little-endian, top bit = x odd.
 */
export function serialize(proof: CrossGroupProof, params: CGParams = PARAMS_DEFAULT): Uint8Array {
  const zn = zBytes(params);
  const parts: Uint8Array[] = [
    g1b(proof.Pbls),
    jj.pack(jj.fromPt(proof.Cbj)),
    g1b(proof.Tlink),
    beBytes(proof.zt, 32),
  ];
  for (const rp of proof.reps) {
    parts.push(g1b(rp.Tbls), jj.pack(jj.fromPt(rp.Tbj)), beBytes(rp.zMs, zn), beBytes(rp.zRho, 32), beBytes(rp.zTau, 32));
  }
  return concat(parts);
}

export function deserialize(buf: Uint8Array, params: CGParams = PARAMS_DEFAULT): CrossGroupProof {
  const zn = zBytes(params);
  const repLen = 48 + 32 + zn + 32 + 32;
  const want = 160 + params.R * repLen;
  if (buf.length !== want) {
    throw new Error(`crossgroup-bounded.deserialize: expected ${want} bytes, got ${buf.length}`);
  }
  let o = 0;
  const take = (n: number): Uint8Array => buf.subarray(o, (o += n));
  const Pbls = bls.G1.Point.fromBytes(take(48)) as unknown as G1Point;
  const Cbj = jj.toPt(jj.unpack(take(32)));
  const Tlink = bls.G1.Point.fromBytes(take(48)) as unknown as G1Point;
  const zt = beRead(take(32));
  const reps: RepProof[] = [];
  for (let i = 0; i < params.R; i++) {
    reps.push({
      Tbls: bls.G1.Point.fromBytes(take(48)) as unknown as G1Point,
      Tbj: jj.toPt(jj.unpack(take(32))),
      zMs: beRead(take(zn)),
      zRho: beRead(take(32)),
      zTau: beRead(take(32)),
    });
  }
  return { Pbls, Cbj, Tlink, zt, reps };
}

/** Exact wire size in bytes at these parameters (no allocation). */
export const proofSize = (params: CGParams = PARAMS_DEFAULT): number =>
  160 + params.R * (48 + 32 + zBytes(params) + 32 + 32);

export const _internals = { G_BLS, H_BLS, blsCommit, cL, cR, randBits, paramBytes };
