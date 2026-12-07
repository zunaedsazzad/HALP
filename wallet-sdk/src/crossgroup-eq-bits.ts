/**
 * crossgroup-eq-bits.ts — Leg C: cross-group equality proof (HALP Option 1)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * ⚠️  SUPERSEDED for production use by crossgroup-bounded.ts, which proves the same
 * statement with one range-checked sigma protocol instead of 250 per-bit OR-proofs.
 * This file is retained as the measured baseline for the evaluation — the bit
 * decomposition is what the general construction costs when `ms` is not bounded, and
 * that measurement is the point.
 *
 * ⚠️  THE PROTOCOL IN THIS FILE IS FROZEN. Do not change the bit loop, the OR-proof,
 * the recomposition, or the transcript encoding; it would stop being a baseline. The
 * ONE thing that is selectable is the arithmetic library underneath (see ArithBackend
 * below), because a baseline running circomlibjs against a candidate running
 * @noble/curves measures library choice as well as protocol and confounds the
 * comparison. Both backends compute the same group elements and emit byte-identical
 * proofs; test/crossgroup-eq-bits.test.ts asserts exactly that.
 *
 * Reachable via `AuthOrchestrator` with `legC: { kind: 'bits' }`.
 *
 * Proves that the master secret `ms` committed on the BLS12-381 side (P_bls,
 * tied to the BBS+ credential) equals the `ms` committed on Baby JubJub (C_bj,
 * opened by the Groth16 SNARK), WITHOUT revealing `ms` or any constant value.
 * See option1_hidden_ms_link_proof.md §3.4.
 *
 * Three links, all under one external Fiat–Shamir challenge `c` (in [0, ℓ)):
 *
 *   ① same-group:   P_bls opens to the BBS+ `ms`  (shares response sMs, nonce ρ_ms)
 *   ② cross-group:  P_bls and C_bj commit the same `ms`, proven bit-by-bit
 *   ③ in-circuit:   C_bj opens to the pseudonym's `ms`  (Leg B / SNARK — not here)
 *
 * Cross-group equality (②) — Chase–Ganesh–Mohassel style, via bits:
 *   ms = Σ_{i<n} 2^i b_i  (n = 250, so ms < ℓ_bj ≤ r_BLS — unambiguous in both groups)
 *   A_i = b_i·G_bls + α_i·H_bls      (BLS12-381 G1)
 *   B_i = b_i·G_bj  + β_i·H_bj       (Baby JubJub)
 *   t = Σ 2^i α_i,  r = Σ 2^i β_i   ⇒  Σ 2^i A_i = P_bls,  Σ 2^i B_i = C_bj  (verifier checks)
 *   Per bit: ONE OR-proof of  [clause0: A_i,B_i open to 0]  OR  [clause1: A_i,B_i open to 1].
 *     The shared clause index across both groups forces the SAME bit in both
 *     (booleanity + cross-group equality in a single gadget).
 *
 * Challenge space is Z_ℓ (ℓ = Baby JubJub subgroup order < r_BLS), so `c` and the
 * OR sub-challenges are valid scalars in BOTH groups (passed unreduced to each
 * curve's scalar-mult, which reduces internally).
 */

import { curve } from './bbs-noble';
// @ts-ignore - circomlibjs has no type declarations
import { buildBabyjub } from 'circomlibjs';
import * as nbj from './babyjub-noble';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';

const { bls, G1, g1: _g1, Fr, mulG1, fAdd, fMul, fSub, fNeg, fc } = curve;
type G1Point = ReturnType<typeof mulG1>;

/** Baby JubJub prime-subgroup order ℓ (both G_bj and H_bj have this order). */
export const L_BJ = BigInt(
  '2736030358979909402780800718157159386076813972158567259200215660948447373041',
);
/** Default bit length of ms (ms < 2^250 < ℓ_bj). */
export const NBITS = 250;

/**
 * Which arithmetic library backs the group operations.
 *
 * This selector exists ONLY so the protocol comparison against crossgroup-bounded.ts
 * is not confounded by library choice. The protocol is identical under both: same bit
 * loop, same OR-proof, same transcript bytes. `test/crossgroup-eq-bits.test.ts` asserts
 * the two backends produce byte-identical proofs from the same randomness, and that
 * each verifies the other's.
 *
 *   'circomlibjs' — as originally shipped and as measured in halp_pic_cost_audit.md:
 *                   circomlibjs Baby JubJub (~7.2 ms/mul) and BLS12-381 G1 with no
 *                   wNAF tables (~3.2 ms/mul). This is what HALP actually cost.
 *   'noble'       — the same protocol on the same arithmetic the bounded construction
 *                   uses: @noble/curves throughout, fixed-base precomputation on all
 *                   four generators. This is the correct baseline for a protocol-only
 *                   speedup claim.
 */
export type ArithBackend = 'circomlibjs' | 'noble';

// ── Baby JubJub generators (MUST match halp-auth.circom BASE_G / BASE_H) ───────
const BJ_G_COORDS = {
  x: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  y: 16950150798460657717958625567821834550301663161624707787222815936182638968203n,
};
const BJ_H_COORDS = {
  x: 17777552123799933955779906779655732241715742912184938656739573121738514868268n,
  y: 2626589144620713026669568689430873010625803728049924121243784502389097019475n,
};

export interface Pt { x: bigint; y: bigint } // Baby JubJub point as bigint coords

// Generators as bigint-coord points (Pt). bjMul/bjAdd convert internally.
const BJ_G: Pt = BJ_G_COORDS;
const BJ_H: Pt = BJ_H_COORDS;

// ── Mutable backend state ─────────────────────────────────────────────────────
let backend: ArithBackend | null = null;
let bj: any = null; // circomlibjs handle
let F: any = null; // circomlibjs field

// BLS generators are rebuilt by init() rather than being module constants, because
// @noble/curves' precompute() is a persistent, irreversible mutation on the point
// object. Fresh objects per init() are what let a single process measure 'circomlibjs'
// (unprepared) and 'noble' (prepared) without the first run contaminating the second.
let G_BLS!: G1Point;
let H_BLS!: G1Point;
// Baby JubJub generators as noble points, precomputed — only used by the 'noble' path.
let nG!: nbj.BJP;
let nH!: nbj.BJP;

const hashG = (m: string): G1Point =>
  bls.G1.hashToCurve(new TextEncoder().encode(m), {
    DST: 'HALP_CROSSGROUP_BLS_V1',
  }) as unknown as G1Point;

/**
 * Select the arithmetic backend and build its generators. Idempotent per backend;
 * calling it with a different backend switches and rebuilds.
 *
 * Defaults to 'noble'. The circomlibjs path is retained for the as-shipped measurement.
 */
export async function init(which: ArithBackend = 'noble'): Promise<void> {
  if (backend === which) return;

  G_BLS = hashG('G');
  H_BLS = hashG('H');

  if (which === 'noble') {
    // Same treatment crossgroup-bounded.ts gives its generators. Tables are built
    // lazily on first use, so declaring them here is free.
    (G_BLS as unknown as { precompute(w: number): void }).precompute(8);
    (H_BLS as unknown as { precompute(w: number): void }).precompute(8);
    nG = nbj.fromPt(BJ_G_COORDS);
    nH = nbj.fromPt(BJ_H_COORDS);
    nG.precompute(8);
    nH.precompute(8);
    bj = null;
    F = null;
  } else {
    bj = await buildBabyjub();
    F = bj.F;
  }
  backend = which;
}

/** The backend currently in effect, for benchmarks and test labelling. */
export const currentBackend = (): ArithBackend | null => backend;

function ensure(): void {
  if (!backend) throw new Error('crossgroup-eq-bits: call await init() first');
}

// ── Baby JubJub helpers (bigint-coord Pt in, bigint-coord Pt out) ─────────────
// Both branches compute exactly the same group elements — asserted over 1000 scalars
// in test/babyjub-noble.test.ts and end-to-end in test/crossgroup-eq-bits.test.ts.
const cL = (x: bigint): bigint => ((x % L_BJ) + L_BJ) % L_BJ; // reduce into [0, ℓ)
const toArr = (P: Pt): any[] => [F.e(P.x), F.e(P.y)];
const toPt = (P: any[]): Pt => ({ x: F.toObject(P[0]), y: F.toObject(P[1]) });
const BJ_O: Pt = { x: 0n, y: 1n }; // twisted-Edwards identity

/** The generators as noble points, so fixed-base multiplications hit the wNAF table. */
function nobleBase(P: Pt): nbj.BJP {
  if (P.x === BJ_G_COORDS.x && P.y === BJ_G_COORDS.y) return nG;
  if (P.x === BJ_H_COORDS.x && P.y === BJ_H_COORDS.y) return nH;
  return nbj.fromPt(P); // a per-proof point: no table, and none would pay for itself
}

function bjMul(P: Pt, s: bigint): Pt {
  const sc = cL(s);
  if (sc === 0n) return { ...BJ_O };
  if (backend === 'noble') return nbj.toPt(nobleBase(P).multiply(sc));
  return toPt(bj.mulPointEscalar(toArr(P), sc));
}
function bjAdd(P: Pt, Q: Pt): Pt {
  if (backend === 'noble') return nbj.toPt(nbj.fromPt(P).add(nbj.fromPt(Q)));
  return toPt(bj.addPoint(toArr(P), toArr(Q)));
}
function bjNeg(P: Pt): Pt {
  if (backend === 'noble') return nbj.toPt(nbj.fromPt(P).negate());
  return { x: F.toObject(F.neg(F.e(P.x))), y: P.y }; // -(x,y) = (-x, y)
}
const bjSub = (P: Pt, Q: Pt): Pt => bjAdd(P, bjNeg(Q));
const bjEq = (P: Pt, Q: Pt): boolean => P.x === Q.x && P.y === Q.y;

// ── BLS12-381 G1 Pedersen helpers ─────────────────────────────────────────────
const blsCommit = (v: bigint, blind: bigint): G1Point => mulG1(G_BLS, v).add(mulG1(H_BLS, blind));
const bjCommit = (v: bigint, blind: bigint): Pt => bjAdd(bjMul(BJ_G, v), bjMul(BJ_H, blind));

// Random scalars (wide 48-byte reduction to avoid bias)
const randBls = (): bigint => curve.fc(BigInt('0x' + Buffer.from(randomBytes(48)).toString('hex')));
const randL = (): bigint => cL(BigInt('0x' + Buffer.from(randomBytes(48)).toString('hex')));

// ── Bits ──────────────────────────────────────────────────────────────────────
function bitsOf(ms: bigint, n: number): number[] {
  const out: number[] = [];
  for (let i = 0; i < n; i++) out.push(Number((ms >> BigInt(i)) & 1n));
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

/** Per-bit OR-proof: clause j ∈ {0,1} = "A_i,B_i both open to bit j". c1 = c − c0 (mod ℓ). */
export interface BitProof {
  Ai: G1Point; // BLS bit commitment
  Bi: Pt; // Baby JubJub bit commitment
  TA0: G1Point; TB0: Pt; // clause-0 first-round commitments
  TA1: G1Point; TB1: Pt; // clause-1 first-round commitments
  c0: bigint; // clause-0 sub-challenge (clause-1 = c − c0 mod ℓ)
  zA0: bigint; zB0: bigint;
  zA1: bigint; zB1: bigint;
}

export interface CrossGroupProof {
  Pbls: G1Point; // BLS commitment to ms
  Cbj: Pt; // Baby JubJub commitment to ms (== SNARK public commitmentX/Y)
  Tlink: G1Point; // link① first-round commitment (uses ρ_ms as the ms-nonce)
  zt: bigint; // link① response for the H_bls blinding t
  bits: BitProof[];
  nbits: number;
}

export interface ProveResult {
  proof: CrossGroupProof;
  Cbj: Pt; // surfaced for the SNARK public input
  r: bigint; // Baby JubJub blinding = Σ 2^i β_i (feeds SNARK blindingFactor)
  t: bigint; // BLS blinding (secret)
}

// Internal prover state between commit and finish phases.
interface BitState {
  b: number;
  alpha: bigint; beta: bigint;
  // real-clause nonces
  rhoA: bigint; rhoB: bigint;
  // simulated-clause pre-picked challenge + responses
  cSim: bigint; zAsim: bigint; zBsim: bigint;
  Ai: G1Point; Bi: Pt;
  TA0: G1Point; TB0: Pt; TA1: G1Point; TB1: Pt;
}
interface ProveState {
  ms: bigint; t: bigint; r: bigint;
  Pbls: G1Point; Cbj: Pt;
  rhoMs: bigint; rhoT: bigint; Tlink: G1Point;
  bitStates: BitState[];
  /** set by proveFinish: a state answers exactly one challenge (G-10) */
  finished?: boolean;
}

// ─────────────────────────────────────────────────────────────────────────────
// Prover — phase 1 (commitments) / phase 2 (responses)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Phase 1: build P_bls, C_bj, and every first-round commitment.
 * `rhoMs` is the BBS+ ms-nonce (from bbs-noble proveHiddenCommit) so link① shares it.
 */
export function proveCommit(
  ms: bigint,
  rhoMs: bigint,
  nbits: number = NBITS,
): { commitBytes: Uint8Array; state: ProveState; Cbj: Pt; r: bigint } {
  ensure();
  // bitsOf() reads only the low `nbits` bits. Without this guard an oversized ms is
  // silently truncated: Leg A proves the full ms while Leg C commits ms mod 2^nbits, so
  // C_bj disagrees with the SNARK's commitment constraint and link ① fails with no
  // indication of the real cause. Fail loudly instead.
  if (ms < 0n || ms >= 1n << BigInt(nbits)) {
    throw new Error(
      `crossgroup-eq.proveCommit: ms must satisfy 0 <= ms < 2^${nbits} ` +
        `(got a ${ms.toString(2).length}-bit value). Generate it with ` +
        `FieldOperations.randomMasterSecret().`,
    );
  }
  const bits = bitsOf(ms, nbits);
  const bitStates: BitState[] = [];

  let t = 0n; // Σ 2^i α_i  (mod r_BLS)
  let r = 0n; // Σ 2^i β_i  (mod ℓ)

  for (let i = 0; i < nbits; i++) {
    const b = bits[i];
    const alpha = randBls();
    const beta = randL();
    t = fAdd(t, fMul(1n << BigInt(i), alpha));
    r = cL(r + cL((1n << BigInt(i)) * beta));

    const Ai = blsCommit(BigInt(b), alpha);
    const Bi = bjCommit(BigInt(b), beta);

    // X_j = A_i − j·G_bls (BLS) ; Y_j = B_i − j·G_bj (BJ)
    const Xj = (j: number): G1Point => (j === 0 ? Ai : Ai.subtract(G_BLS));
    const Yj = (j: number): Pt => (j === 0 ? Bi : bjSub(Bi, BJ_G_pt()));

    // real clause = b ; simulated clause = 1−b
    const rhoA = randBls();
    const rhoB = randL();
    const cSim = randL();
    const zAsim = randBls();
    const zBsim = randL();

    // real first-round commitments
    const TA_real = mulG1(H_BLS, rhoA);
    const TB_real = bjMul(BJ_H, rhoB);
    // simulated first-round commitments (backed out): T = z·H − cSim·(X|Y)_{1−b}
    const TA_sim = mulG1(H_BLS, zAsim).subtract(mulG1(Xj(1 - b), cSim));
    const TB_sim = bjSub(bjMul(BJ_H, zBsim), bjMul(Yj(1 - b), cSim));

    let TA0: G1Point, TB0: Pt, TA1: G1Point, TB1: Pt;
    if (b === 0) {
      TA0 = TA_real; TB0 = TB_real; TA1 = TA_sim; TB1 = TB_sim;
    } else {
      TA0 = TA_sim; TB0 = TB_sim; TA1 = TA_real; TB1 = TB_real;
    }

    bitStates.push({ b, alpha, beta, rhoA, rhoB, cSim, zAsim, zBsim, Ai, Bi, TA0, TB0, TA1, TB1 });
  }

  const Pbls = blsCommit(ms, t);
  const Cbj = bjCommit(ms, r);

  // link① first-round commitment: T_link = ρ_ms·G_bls + ρ_t·H_bls
  const rhoT = randBls();
  const Tlink = mulG1(G_BLS, rhoMs).add(mulG1(H_BLS, rhoT));

  const state: ProveState = { ms, t, r, Pbls, Cbj, rhoMs, rhoT, Tlink, bitStates };
  return { commitBytes: transcript(state), state, Cbj, r };
}

/**
 * Phase 2: with global challenge `c` (in [0,ℓ)) and the BBS+ ms-response `sMs`,
 * produce all responses. `sMs` is reused verbatim as link①'s ms-response.
 */
export function proveFinish(state: ProveState, c: bigint, _sMs: bigint): CrossGroupProof {
  if (state.finished) throw new Error('crossgroup-eq-bits.proveFinish: this commit state was already finished. Answering a second challenge with the same nonces leaks the secret (G-10); start again from the commit step.');
  ensure();
  const cc = cL(c);
  const bits: BitProof[] = [];

  for (const st of state.bitStates) {
    const cReal = cL(cc - st.cSim);
    const zA_real = fAdd(st.rhoA, fMul(cReal, st.alpha));
    const zB_real = cL(st.rhoB + cL(cReal * st.beta));

    let c0: bigint, zA0: bigint, zB0: bigint, zA1: bigint, zB1: bigint;
    if (st.b === 0) {
      c0 = cReal; zA0 = zA_real; zB0 = zB_real; zA1 = st.zAsim; zB1 = st.zBsim;
    } else {
      c0 = st.cSim; zA0 = st.zAsim; zB0 = st.zBsim; zA1 = zA_real; zB1 = zB_real;
    }
    bits.push({
      Ai: st.Ai, Bi: st.Bi, TA0: st.TA0, TB0: st.TB0, TA1: st.TA1, TB1: st.TB1,
      c0, zA0, zB0, zA1, zB1,
    });
  }

  // link① response for t: z_t = ρ_t + c·t  (ms-response is sMs, supplied externally)
  const zt = fAdd(state.rhoT, fMul(cc, state.t));

  // Single use (G-10): drop the real-clause nonces so the state cannot answer again.
  state.finished = true;
  state.rhoT = 0n;
  for (const st of state.bitStates) st.rhoA = st.rhoB = 0n;

  return { Pbls: state.Pbls, Cbj: state.Cbj, Tlink: state.Tlink, zt, bits, nbits: state.bitStates.length };
}

/** Convenience single-shot (caller supplies external `c` and `sMs`). */
export function proveCrossGroup(
  ms: bigint, rhoMs: bigint, c: bigint, sMs: bigint, nbits: number = NBITS,
): ProveResult {
  const { state } = proveCommit(ms, rhoMs, nbits);
  const proof = proveFinish(state, c, sMs);
  return { proof, Cbj: state.Cbj, r: state.r, t: state.t };
}

// ─────────────────────────────────────────────────────────────────────────────
// Verifier
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Verify the cross-group proof under challenge `c` and the BBS+ ms-response `sMs`.
 * (The caller separately checks that `c` matches the global transcript and that
 *  `sMs` is the value bbs-noble.verifyHidden returned — see §3.4 link ①.)
 */
export function verifyCrossGroup(proof: CrossGroupProof, c: bigint, sMs: bigint): boolean {
  ensure();
  const cc = cL(c);

  // ② per-bit OR-proofs
  for (const bp of proof.bits) {
    const c1 = cL(cc - bp.c0);
    const X0 = bp.Ai, X1 = bp.Ai.subtract(G_BLS);
    const Y0 = bp.Bi, Y1 = bjSub(bp.Bi, BJ_G_pt());

    // clause 0
    if (!mulG1(H_BLS, bp.zA0).equals(bp.TA0.add(mulG1(X0, bp.c0)))) return false;
    if (!bjEq(bjMul(BJ_H, bp.zB0), bjAdd(bp.TB0, bjMul(Y0, bp.c0)))) return false;
    // clause 1
    if (!mulG1(H_BLS, bp.zA1).equals(bp.TA1.add(mulG1(X1, c1)))) return false;
    if (!bjEq(bjMul(BJ_H, bp.zB1), bjAdd(bp.TB1, bjMul(Y1, c1)))) return false;
  }

  // ② recomposition: Σ 2^i A_i == P_bls  and  Σ 2^i B_i == C_bj
  let accA: G1Point | null = null;
  let accB: Pt | null = null;
  for (let i = 0; i < proof.bits.length; i++) {
    const w = 1n << BigInt(i);
    const termA = mulG1(proof.bits[i].Ai, w);
    const termB = bjMul(proof.bits[i].Bi, w);
    accA = accA ? accA.add(termA) : termA;
    accB = accB ? bjAdd(accB, termB) : termB;
  }
  if (!accA || !accA.equals(proof.Pbls)) return false;
  if (!accB || !bjEq(accB, proof.Cbj)) return false;

  // ① link: sMs·G_bls + zt·H_bls == T_link + c·P_bls
  const lhs = mulG1(G_BLS, sMs).add(mulG1(H_BLS, proof.zt));
  const rhs = proof.Tlink.add(mulG1(proof.Pbls, cc));
  if (!lhs.equals(rhs)) return false;

  return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Transcript (first-round commitments → bytes for the global Fiat–Shamir hash)
// ─────────────────────────────────────────────────────────────────────────────

function BJ_G_pt(): Pt { return { x: BJ_G_COORDS.x, y: BJ_G_COORDS.y }; }

const g1b = (P: G1Point): Uint8Array => P.toBytes(true);
const bjb = (P: Pt): Uint8Array => {
  const x = P.x.toString(16).padStart(64, '0');
  const y = P.y.toString(16).padStart(64, '0');
  return Uint8Array.from(Buffer.from(x + y, 'hex'));
};

/** Serialize all first-round commitments (the bytes that must enter `c`). */
export function transcript(state: ProveState): Uint8Array {
  const parts: Uint8Array[] = [
    new TextEncoder().encode('HALP_CROSSGROUP_V1'),
    g1b(state.Pbls), bjb(state.Cbj), g1b(state.Tlink),
  ];
  for (const st of state.bitStates) {
    parts.push(g1b(st.Ai), bjb(st.Bi), g1b(st.TA0), bjb(st.TB0), g1b(st.TA1), bjb(st.TB1));
  }
  let len = 0; for (const p of parts) len += p.length;
  const out = new Uint8Array(len); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/** Derive the global challenge in Z_ℓ from transcript bytes (+ optional extra, e.g. BBS commitments). */
export function challengeFromTranscript(commitBytes: Uint8Array, extra?: Uint8Array): bigint {
  const buf = extra ? Uint8Array.from([...commitBytes, ...extra]) : commitBytes;
  return cL(BigInt('0x' + Buffer.from(sha256(buf)).toString('hex')));
}

/** Reconstruct the same first-round-commitment bytes from a proof (verifier side). */
export function transcriptFromProof(p: CrossGroupProof): Uint8Array {
  const parts: Uint8Array[] = [
    new TextEncoder().encode('HALP_CROSSGROUP_V1'),
    g1b(p.Pbls), bjb(p.Cbj), g1b(p.Tlink),
  ];
  for (const bp of p.bits) {
    parts.push(g1b(bp.Ai), bjb(bp.Bi), g1b(bp.TA0), bjb(bp.TB0), g1b(bp.TA1), bjb(bp.TB1));
  }
  let len = 0; for (const x of parts) len += x.length;
  const out = new Uint8Array(len); let o = 0;
  for (const x of parts) { out.set(x, o); o += x.length; }
  return out;
}

// G_BLS/H_BLS are getters: init() rebuilds them per backend, so a captured value
// would go stale (and would carry the wrong precompute state).
export const _internals = {
  get G_BLS(): G1Point { return G_BLS; },
  get H_BLS(): G1Point { return H_BLS; },
  blsCommit, bjCommit, bjEq, cL, bitsOf, init, currentBackend,
};
