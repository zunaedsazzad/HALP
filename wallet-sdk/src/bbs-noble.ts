/**
 * bbs-noble.ts — Hand-rolled BBS+ over BLS12-381 (@noble/curves)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists
 * ---------------
 * HALP "Option 1" (see option1_hidden_ms_link_proof.md) binds a BBS+ credential
 * to a Groth16 SNARK through the master secret `ms` (since 2026-12-26: the D-link of
 * auth-orchestrator.ts, a Schnorr relation on D = ms·IC_ms + v·δ1 that shares Leg A's
 * ms-response; until then the cross-group proof Leg C).
 * That binding needs two capabilities that `@mattrglobal/bbs-signatures` (sealed
 * WASM) does NOT expose:
 *   1. Blind issuance  — sign `message[0] = ms` without the issuer learning `ms`.
 *   2. A signature proof-of-knowledge that (a) accepts an EXTERNAL Fiat–Shamir
 *      challenge `c` and (b) RETURNS the hidden-`ms` response `s_ms = ρ_ms + c·ms`
 *      and its nonce `ρ_ms`, so the D-link can share `(c, ρ_ms, s_ms)`.
 * This module provides exactly those, on the BLS12-381 curve already in the stack.
 *
 * Scheme: classic BBS+ with signature (A, e, s) — the `h₀^s` blinding variant
 * (additive notation here; points are additive in @noble/curves). The `s` term is
 * required because blind issuance splits it as s = s' + s''.
 *
 *   B = g1 + s·h0 + Σ_{i=1..L} m_i·h_i        A = (1/(x+e))·B
 *   verify:  e(A, w + e·g2) = e(B, g2),  where w = x·g2 (public key)
 *
 * Index convention (keep consistent everywhere):
 *   code message index j (0-based) ↔ math m_{j+1} ↔ generator h_{j+1}
 *   h0 is the signature-blinding generator. ms lives at code index 0 (→ h_1).
 */

import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';

// ─────────────────────────────────────────────────────────────────────────────
// Field & group primitives
// ─────────────────────────────────────────────────────────────────────────────

const Fr = bls.fields.Fr;
const Fp12 = bls.fields.Fp12;
/** BLS12-381 scalar field order (r_BLS). */
export const ORDER: bigint = Fr.ORDER;

const G1 = bls.G1.Point;
const G2 = bls.G2.Point;
const g1 = G1.BASE;
const g2 = G2.BASE;

type G1Point = InstanceType<typeof G1>;
type G2Point = InstanceType<typeof G2>;

const GEN_DST = 'HALP_BBS_GENERATORS_V1';

// Field helpers (all reduce into [0, ORDER))
const fc = (x: bigint): bigint => Fr.create(x);
const fAdd = (a: bigint, b: bigint): bigint => Fr.add(fc(a), fc(b));
const fSub = (a: bigint, b: bigint): bigint => Fr.sub(fc(a), fc(b));
const fMul = (a: bigint, b: bigint): bigint => Fr.mul(fc(a), fc(b));
const fNeg = (a: bigint): bigint => Fr.neg(fc(a));
const fInv = (a: bigint): bigint => Fr.inv(fc(a));

const bytesToBig = (b: Uint8Array): bigint => {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
};

/** Uniform-ish scalar in [0, ORDER): wide (48-byte) reduction to avoid 32-byte bias. */
export function randScalar(): bigint {
  return fc(bytesToBig(randomBytes(48)));
}
function randNonzero(): bigint {
  let x = randScalar();
  while (x === 0n) x = randScalar();
  return x;
}

/** Scalar·G1 that tolerates a zero scalar (noble's multiply throws on 0). */
function mulG1(P: G1Point, s: bigint): G1Point {
  const r = fc(s);
  return r === 0n ? G1.ZERO : P.multiply(r);
}
function mulG2(P: G2Point, s: bigint): G2Point {
  const r = fc(s);
  return r === 0n ? G2.ZERO : P.multiply(r);
}

// ─────────────────────────────────────────────────────────────────────────────
// Deterministic generators  (h0, h1, …, hL)
// ─────────────────────────────────────────────────────────────────────────────

const _genCache = new Map<number, G1Point[]>();

/**
 * Returns [h0, h1, …, hn] derived deterministically via hash-to-curve.
 * Both signer and verifier call this with the same n → identical generators,
 * so no shared parameter file is needed.
 */
export function getGenerators(n: number): G1Point[] {
  const cached = _genCache.get(n);
  if (cached) return cached;
  const hs: G1Point[] = [];
  for (let i = 0; i <= n; i++) {
    const label = new TextEncoder().encode(`HALP_BBS_H_${i}`);
    hs.push(bls.G1.hashToCurve(label, { DST: GEN_DST }) as unknown as G1Point);
  }
  _genCache.set(n, hs);
  return hs;
}

/**
 * Map message bytes → scalar (deterministic). Prototype mapping:
 * sha256(domainSep ‖ msg) reduced mod ORDER. Signer & verifier agree byte-for-byte.
 */
export function messageToScalar(msg: Uint8Array): bigint {
  const tag = new TextEncoder().encode('HALP_BBS_MSG_V1');
  const h = sha256(concatBytes(tag, msg));
  return fc(bytesToBig(h));
}
export function messagesToScalars(msgs: Uint8Array[]): bigint[] {
  return msgs.map(messageToScalar);
}

function concatBytes(...arrs: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

export interface KeyPair {
  sk: bigint; // x ∈ Fr
  pk: G2Point; // w = x·g2
}

export interface Signature {
  A: G1Point;
  e: bigint;
  s: bigint;
}

/** Σ-protocol PoK of (sPrime, ms) opening C = sPrime·h0 + ms·h1. */
export interface CommitPoK {
  T: G1Point; // first-round commitment
  z0: bigint; // response for sPrime
  z1: bigint; // response for ms
}

export interface BlindCommit {
  C: G1Point;
  sPrime: bigint; // holder's blinding share (kept secret until unblind)
  pok: CommitPoK;
}

export interface PartialSignature {
  A: G1Point;
  e: bigint;
  sPP: bigint; // issuer's blinding share s''
}

/** BBS+ signature proof-of-knowledge with hidden messages. Challenge `c` external. */
export interface HiddenProof {
  Aprime: G1Point;
  Abar: G1Point;
  d: G1Point;
  C1: G1Point; // first-round commitment for relation R1 (e, r2)
  C2: G1Point; // first-round commitment for relation R2 (r3, s', hidden m_i)
  eHat: bigint;
  r2Hat: bigint;
  r3Hat: bigint;
  sHat: bigint;
  mHat: Record<number, bigint>; // response per HIDDEN code-index
  revealedIdx: number[];
  L: number; // total message count
}

// ─────────────────────────────────────────────────────────────────────────────
// Key generation, signing, verification
// ─────────────────────────────────────────────────────────────────────────────

export function keyGen(): KeyPair {
  const sk = randNonzero();
  return { sk, pk: mulG2(g2, sk) };
}

/** B = g1 + s·h0 + Σ_{i=1..L} scalars[i-1]·h_i */
function computeB(scalars: bigint[], s: bigint): G1Point {
  const H = getGenerators(scalars.length);
  let B = g1.add(mulG1(H[0], s));
  for (let i = 0; i < scalars.length; i++) {
    B = B.add(mulG1(H[i + 1], scalars[i]));
  }
  return B;
}

export function sign(sk: bigint, scalars: bigint[]): Signature {
  const e = randScalar();
  const s = randScalar();
  const B = computeB(scalars, s);
  const A = mulG1(B, fInv(fAdd(sk, e)));
  return { A, e, s };
}

export function verify(pk: G2Point, sig: Signature, scalars: bigint[]): boolean {
  if (sig.A.is0()) return false;
  const B = computeB(scalars, sig.s);
  // e(A, w + e·g2) == e(B, g2)
  const lhs = bls.pairing(sig.A, pk.add(mulG2(g2, sig.e)), true);
  const rhs = bls.pairing(B, g2, true);
  return Fp12.eql(lhs, rhs);
}

// ─────────────────────────────────────────────────────────────────────────────
// Blind issuance  (design §3.2.1)
// ─────────────────────────────────────────────────────────────────────────────

function pokChallenge(C: G1Point, T: G1Point): bigint {
  const tag = new TextEncoder().encode('HALP_BBS_BLINDCOMMIT_V1');
  return fc(bytesToBig(sha256(concatBytes(tag, C.toBytes(true), T.toBytes(true)))));
}

/**
 * Holder step 1+2: C = sPrime·h0 + ms·h1, with a Schnorr PoK of (sPrime, ms).
 * The issuer never learns `ms` (C is perfectly hiding via sPrime).
 */
export function blindCommit(ms: bigint): BlindCommit {
  const H = getGenerators(1); // need h0, h1
  const sPrime = randScalar();
  const C = mulG1(H[0], sPrime).add(mulG1(H[1], ms));

  // Schnorr PoK of (sPrime, ms): T = k0·h0 + k1·h1
  const k0 = randScalar();
  const k1 = randScalar();
  const T = mulG1(H[0], k0).add(mulG1(H[1], k1));
  const c = pokChallenge(C, T);
  const z0 = fAdd(k0, fMul(c, sPrime));
  const z1 = fAdd(k1, fMul(c, ms));

  return { C, sPrime, pok: { T, z0, z1 } };
}

/** Issuer-side check that the holder knows (sPrime, ms) opening C. */
export function verifyBlindCommit(C: G1Point, pok: CommitPoK): boolean {
  const H = getGenerators(1);
  const c = pokChallenge(C, pok.T);
  // z0·h0 + z1·h1 == T + c·C
  const lhs = mulG1(H[0], pok.z0).add(mulG1(H[1], pok.z1));
  const rhs = pok.T.add(mulG1(C, c));
  return lhs.equals(rhs);
}

/**
 * Issuer step 3: blind-sign. Folds in g1, the issuer's own messages, and the
 * issuer blinding s'', WITHOUT learning ms.
 *   B = C + g1 + sPP·h0 + Σ_{i≥2} issuerScalars·h_i
 *   A = (1/(x+e))·B
 * `issuerScalars` are messages m_2…m_L (code indices 1…L-1); ms is m_1 (index 0).
 */
export function blindSign(
  sk: bigint,
  C: G1Point,
  pok: CommitPoK,
  issuerScalars: bigint[],
): PartialSignature {
  if (!verifyBlindCommit(C, pok)) {
    throw new Error('blindSign: invalid commitment PoK');
  }
  const L = 1 + issuerScalars.length;
  const H = getGenerators(L);
  const e = randScalar();
  const sPP = randScalar();

  let B = C.add(g1).add(mulG1(H[0], sPP));
  for (let i = 0; i < issuerScalars.length; i++) {
    // issuer message k (0-based) → m_{k+2} → generator H[k+2]
    B = B.add(mulG1(H[i + 2], issuerScalars[i]));
  }
  const A = mulG1(B, fInv(fAdd(sk, e)));
  return { A, e, sPP };
}

/**
 * Holder step 4: unblind. s = sPrime + s''; reconstruct σ = (A, e, s) over the
 * FULL message vector [ms, ...issuerScalars] and verify it is a valid signature.
 */
export function unblind(
  pk: G2Point,
  partial: PartialSignature,
  sPrime: bigint,
  allScalars: bigint[],
): Signature {
  const s = fAdd(sPrime, partial.sPP);
  const sig: Signature = { A: partial.A, e: partial.e, s };
  if (!verify(pk, sig, allScalars)) {
    throw new Error('unblind: reconstructed signature failed verification');
  }
  return sig;
}

// ─────────────────────────────────────────────────────────────────────────────
// Signature proof-of-knowledge with hidden messages  (Leg A — design §3.3/§3.4)
//
// Proves knowledge of (A, e, s, {m_i}_{i∈H}) for a valid σ, revealing m_i (i∈R),
// hiding the rest. The Fiat–Shamir challenge `c` is supplied EXTERNALLY so the
// D-link (auth-orchestrator.ts) can bind to the same `c`, and the hidden-ms response
// `sMs = ρ_ms + c·ms` (+ its nonce ρ_ms) is returned for it.
//
// Construction (additive), with b = B(scalars, s):
//   r1 ←$ Fr*, r2 ←$ Fr, r3 = 1/r1
//   A' = r1·A
//   Abar = r1·b − e·A'           (⇒ e(A',w) = e(Abar,g2), since Abar = x·A')
//   d   = r1·b − r2·h0
//   s'  = s − r2·r3
//   R1:  Abar − d = −e·A' + r2·h0
//   R2:  T := g1 + Σ_{i∈R} m_i·h_i = r3·d − s'·h0 − Σ_{i∈H} m_i·h_i
// ─────────────────────────────────────────────────────────────────────────────

interface ProveState {
  Aprime: G1Point;
  Abar: G1Point;
  d: G1Point;
  C1: G1Point;
  C2: G1Point;
  // secrets
  e: bigint;
  r2: bigint;
  r3: bigint;
  sP: bigint; // s'
  scalars: bigint[];
  hidden: number[];
  revealedIdx: number[];
  // nonces
  eT: bigint;
  r2T: bigint;
  r3T: bigint;
  sT: bigint;
  mT: Record<number, bigint>; // nonce per hidden index (mT[0] = ρ_ms)
  /** set by proveHiddenFinish: a state answers exactly one challenge (G-10) */
  finished?: boolean;
}

/** Phase 1: produce first-round commitments (must be hashed into `c`). */
export function proveHiddenCommit(
  sig: Signature,
  scalars: bigint[],
  revealedIdx: number[],
): { commitments: G1Point[]; state: ProveState; rhoMs: bigint } {
  const L = scalars.length;
  const H = getGenerators(L);
  const revealedSet = new Set(revealedIdx);
  const hidden = [...Array(L).keys()].filter((i) => !revealedSet.has(i));

  const b = computeB(scalars, sig.s);
  const r1 = randNonzero();
  const r2 = randScalar();
  const r3 = fInv(r1);

  const Aprime = mulG1(sig.A, r1);
  const Abar = mulG1(b, r1).subtract(mulG1(Aprime, sig.e));
  const d = mulG1(b, r1).subtract(mulG1(H[0], r2));
  const sP = fSub(sig.s, fMul(r2, r3));

  // nonces
  const eT = randScalar();
  const r2T = randScalar();
  const r3T = randScalar();
  const sT = randScalar();
  const mT: Record<number, bigint> = {};
  for (const i of hidden) mT[i] = randScalar();

  // C1 = −eT·A' + r2T·h0
  const C1 = mulG1(Aprime, fNeg(eT)).add(mulG1(H[0], r2T));
  // C2 = r3T·d − sT·h0 − Σ_{i∈H} mT[i]·h_{i+1}
  let C2 = mulG1(d, r3T).subtract(mulG1(H[0], sT));
  for (const i of hidden) C2 = C2.subtract(mulG1(H[i + 1], mT[i]));

  const state: ProveState = {
    Aprime, Abar, d, C1, C2,
    e: sig.e, r2, r3, sP,
    scalars, hidden, revealedIdx,
    eT, r2T, r3T, sT, mT,
  };
  // rhoMs = the ms-nonce (mT for code index 0); the D-link reuses it in T_D (only if ms is hidden).
  const rhoMs = mT[0] ?? 0n;
  return { commitments: [Aprime, Abar, d, C1, C2], state, rhoMs };
}

/** Phase 2: with external challenge `c`, produce responses + exposed (ρ_ms, sMs). */
export function proveHiddenFinish(
  state: ProveState,
  c: bigint,
): { proof: HiddenProof; sMs: bigint; rhoMs: bigint } {
  if (state.finished) throw new Error('proveHiddenFinish: this commit state was already finished. Answering a second challenge with the same nonces leaks the secret (G-10); start again from the commit step.');
  const eHat = fAdd(state.eT, fMul(c, state.e));
  const r2Hat = fAdd(state.r2T, fMul(c, state.r2));
  const r3Hat = fAdd(state.r3T, fMul(c, state.r3));
  const sHat = fAdd(state.sT, fMul(c, state.sP));
  const mHat: Record<number, bigint> = {};
  for (const i of state.hidden) {
    mHat[i] = fAdd(state.mT[i], fMul(c, state.scalars[i]));
  }
  const proof: HiddenProof = {
    Aprime: state.Aprime, Abar: state.Abar, d: state.d, C1: state.C1, C2: state.C2,
    eHat, r2Hat, r3Hat, sHat, mHat,
    revealedIdx: [...state.revealedIdx], L: state.scalars.length,
  };
  // ms is code index 0 (must be hidden for the D-link)
  if (state.mT[0] === undefined) {
    throw new Error('proveHiddenFinish: ms (index 0) must be hidden to expose sMs');
  }
  const rhoMs = state.mT[0];
  // Single use (G-10): mark finished and drop every nonce, so this state can never
  // answer another challenge. (JS cannot wipe memory; this removes the references.)
  state.finished = true;
  state.eT = state.r2T = state.r3T = state.sT = 0n;
  for (const i of Object.keys(state.mT)) state.mT[Number(i)] = 0n;
  return { proof, sMs: mHat[0], rhoMs };
}

/** Convenience single-shot: caller supplies the external challenge `c`. */
export function proveHidden(
  sig: Signature,
  scalars: bigint[],
  revealedIdx: number[],
  c: bigint,
): { proof: HiddenProof; sMs: bigint; rhoMs: bigint } {
  const { state } = proveHiddenCommit(sig, scalars, revealedIdx);
  return proveHiddenFinish(state, c);
}

/**
 * Verify a HiddenProof against external challenge `c` and the revealed scalars
 * (map: code-index → scalar). Returns the exposed `sMs` on success so a caller
 * can check the D-link.
 */
export function verifyHidden(
  pk: G2Point,
  proof: HiddenProof,
  revealedScalars: Record<number, bigint>,
  c: bigint,
): { ok: boolean; sMs?: bigint } {
  const L = proof.L;
  const H = getGenerators(L);
  const revealedSet = new Set(proof.revealedIdx);
  const hidden = [...Array(L).keys()].filter((i) => !revealedSet.has(i));

  // P1: A' ≠ 0 and e(A', w) == e(Abar, g2)
  if (proof.Aprime.is0()) return { ok: false };
  const pA = bls.pairing(proof.Aprime, pk, true);
  const pAbar = bls.pairing(proof.Abar, g2, true);
  if (!Fp12.eql(pA, pAbar)) return { ok: false };

  // R1: −eHat·A' + r2Hat·h0 == C1 + c·(Abar − d)
  const lhs1 = mulG1(proof.Aprime, fNeg(proof.eHat)).add(mulG1(H[0], proof.r2Hat));
  const rhs1 = proof.C1.add(mulG1(proof.Abar.subtract(proof.d), c));
  if (!lhs1.equals(rhs1)) return { ok: false };

  // R2: T = g1 + Σ_{i∈R} m_i·h_{i+1}
  let T = g1;
  for (const i of proof.revealedIdx) {
    const mi = revealedScalars[i];
    if (mi === undefined) throw new Error(`verifyHidden: missing revealed scalar ${i}`);
    T = T.add(mulG1(H[i + 1], mi));
  }
  // lhs2 = r3Hat·d − sHat·h0 − Σ_{i∈H} mHat[i]·h_{i+1}
  let lhs2 = mulG1(proof.d, proof.r3Hat).subtract(mulG1(H[0], proof.sHat));
  for (const i of hidden) {
    const mh = proof.mHat[i];
    if (mh === undefined) return { ok: false };
    lhs2 = lhs2.subtract(mulG1(H[i + 1], mh));
  }
  const rhs2 = proof.C2.add(mulG1(T, c));
  if (!lhs2.equals(rhs2)) return { ok: false };

  return { ok: true, sMs: proof.mHat[0] };
}

// ─────────────────────────────────────────────────────────────────────────────
// Minimal serialization helpers (compressed points + hex scalars)
// ─────────────────────────────────────────────────────────────────────────────

export const ser = {
  g1ToHex: (p: G1Point): string => p.toHex(true),
  g1FromHex: (h: string): G1Point => G1.fromHex(h) as unknown as G1Point,
  g2ToHex: (p: G2Point): string => p.toHex(true),
  g2FromHex: (h: string): G2Point => G2.fromHex(h) as unknown as G2Point,
  scalarToHex: (x: bigint): string => fc(x).toString(16).padStart(64, '0'),
  scalarFromHex: (h: string): bigint => fc(BigInt('0x' + h)),
};

// Re-export the curve handles, so the D-link (auth-orchestrator.ts) works in the SAME G1 as Leg A.
export const curve = { bls, G1, G2, g1, g2, Fr, Fp12, mulG1, mulG2, fAdd, fMul, fSub, fNeg, fInv, fc };
