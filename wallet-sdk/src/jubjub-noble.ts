/**
 * jubjub-noble.ts — Jubjub over @noble/curves: the Pedersen group Leg B opens and Leg C links.
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists
 * ---------------
 * Leg B's Groth16 circuit runs over the BLS12-381 scalar field q, so the commitment
 * C_bj = ms·G + r·H that the circuit opens and Leg C links must live on a curve whose base
 * field is q: Jubjub, Zcash Sapling's embedded curve. This module replaces babyjub-noble.ts
 * (Baby JubJub over the BN254 scalar field), retired with the move off BN254
 * (docs/leg-b-curve-migration.md §4.1). The wire name C_bj is kept.
 *
 * Curve (@noble/curves 2.0.1 misc.js `jubjub`):
 *   a·x² + y² = 1 + d·x²·y²      a = −1, d = −10240/10241 (mod q)
 *   |E| = 8·ℓ_J,  ℓ_J = 0xe7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7 ≈ 2^251.86
 *
 * Generators (nothing up my sleeve)
 * ---------------------------------
 *   G_J = GroupHash("G"),  H_J = GroupHash("H"),
 *   GroupHash(tag) = jubjub_findGroupHash(utf8(tag), utf8("HALP_PC_"))
 * i.e. Zcash's GroupHash^J: BLAKE2s-256 with an 8-byte personalization over the Sapling URS
 * block ‖ tag ‖ counter byte, decoded as a point, multiplied by the cofactor 8, identity
 * rejected; the first counter that succeeds wins. Anyone can recompute both points from two
 * ASCII strings, and nobody knows either one's discrete log with respect to the other.
 * The derivation is re-run at module load (`deriveGenerator`, which stops at the first
 * successful counter instead of trying all 256). G_J / H_J MUST equal BASE_G / BASE_H in
 * circuits/halp-auth.circom, or the Groth16 leg opens a different commitment than Leg C proves;
 * test/jubjub-noble.test.ts and test/circuit-bounds.test.mjs check that.
 *
 * Encoding
 * --------
 * noble's own, which is the Zcash encoding: 32 bytes, y little-endian, the top bit of the last
 * byte set when x is odd. `unpack` requires y < q and refuses x = 0 with the sign bit set, so
 * each point has exactly one encoding. It accepts the identity and small-order points (as
 * babyjub-noble's did); callers decide where those are acceptable. In Leg C the circuit pins
 * C_bj to the prime-order subgroup, and the verification equation then pins T_bj.
 */

import { jubjub, jubjub_groupHash } from '@noble/curves/misc.js';
import type { EdwardsPoint } from '@noble/curves/abstract/edwards.js';

/** BLS12-381 scalar field order q: the field Jubjub coordinates (and the circuit) live in. */
export const P_J: bigint = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
/** Jubjub prime-subgroup order ℓ_J (both G_J and H_J have this order). */
export const L_J: bigint = 0xe7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;
/** BLAKE2s personalization of HALP's Pedersen generators (exactly 8 bytes, as GroupHash^J requires). */
export const PEDERSEN_PERSONALIZATION = 'HALP_PC_';

/** Coordinates that MUST match halp-auth.circom BASE_G / BASE_H. */
export const G_J_COORDS = {
  x: 47129452321676890884166195660743329439780233072997490236376334856986402939257n,
  y: 46239393566321487931055422701610930696119456803447433319924633562518545994245n,
};
export const H_J_COORDS = {
  x: 48052028316928163968109215887614270754739935414577109764863589940357097897253n,
  y: 22351311275035544006326775039188608171252957369252987169831005288575734201532n,
};

/** The Jubjub point class. */
export const JPoint = jubjub.Point;
export type JP = EdwardsPoint;
export const Fp = JPoint.Fp;

/** Affine point as plain bigints — the shape the rest of the SDK passes around. */
export interface Pt {
  x: bigint;
  y: bigint;
}

export const ZERO: JP = JPoint.ZERO;
export const G_J: JP = JPoint.fromAffine(G_J_COORDS);
export const H_J: JP = JPoint.fromAffine(H_J_COORDS);

// Fixed-base wNAF tables. Every scalar multiplication in the bounded cross-group proof is
// against one of these two generators.
G_J.precompute(8);
H_J.precompute(8);

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/**
 * GroupHash^J(tag ‖ counter) for counter = 0, 1, …; returns the first success. The same point as
 * `jubjub_findGroupHash(utf8(tag), utf8(personalization))`, which tries all 256 counters and then
 * takes the first success.
 */
export function deriveGenerator(tag: string, personalization: string = PEDERSEN_PERSONALIZATION): JP {
  const m = utf8(tag);
  const pers = utf8(personalization);
  const buf = new Uint8Array(m.length + 1);
  buf.set(m);
  for (let i = 0; i < 256; i++) {
    buf[m.length] = i;
    try {
      return jubjub_groupHash(buf, pers);
    } catch {
      // not a point, or small order: next counter
    }
  }
  throw new Error(`jubjub-noble: GroupHash found no point for tag "${tag}"`);
}

// ── Load-time invariants ──────────────────────────────────────────────────────
// A silent mismatch here means Leg C proves a commitment the SNARK never opens, which
// surfaces much later as an unexplained verification failure.
(function selfCheck(): void {
  const c = JPoint.CURVE();
  if (c.p !== P_J || c.n !== L_J || c.h !== 8n || c.a !== P_J - 1n || Fp.mul(c.d, 10241n) !== Fp.neg(10240n)) {
    throw new Error('jubjub-noble: @noble/curves jubjub parameters are not Jubjub over the BLS12-381 scalar field');
  }
  for (const [tag, P] of [['G', G_J], ['H', H_J]] as const) {
    if (!deriveGenerator(tag).equals(P)) {
      throw new Error(`jubjub-noble: ${tag}_J is not GroupHash("${tag}", "${PEDERSEN_PERSONALIZATION}")`);
    }
    P.assertValidity(); // on the curve, not the identity
    if (!P.isTorsionFree()) throw new Error(`jubjub-noble: ${tag}_J is not in the order-ℓ_J subgroup`);
  }
  if (G_J.equals(H_J)) throw new Error('jubjub-noble: G_J == H_J');
})();

// ── Scalar helpers ────────────────────────────────────────────────────────────

/** Reduce into [0, ℓ_J). */
export const cL = (x: bigint): bigint => ((x % L_J) + L_J) % L_J;

/**
 * Scalar multiplication by s mod ℓ_J, tolerant of a zero scalar (noble throws on 0, and the
 * proof code legitimately hits 0 for a zero challenge). Meant for prime-order points.
 */
export function mul(P: JP, s: bigint): JP {
  const k = cL(s);
  return k === 0n ? ZERO : P.multiply(k);
}

/** Pedersen commitment v·G_J + blind·H_J. */
export const commit = (v: bigint, blind: bigint): JP => mul(G_J, v).add(mul(H_J, blind));

// ── Plain-bigint interop ──────────────────────────────────────────────────────

export const toPt = (P: JP): Pt => {
  const a = P.toAffine();
  return { x: a.x, y: a.y };
};

/**
 * Affine bigints → point. Coordinates must be canonical (< q): noble's fromAffine accepts any
 * value below 2^256, which would let x and x + q name the same point. Does not check the curve
 * equation; callers that take points from the wire call assertValidity().
 */
export function fromPt(p: Pt): JP {
  if (typeof p.x !== 'bigint' || typeof p.y !== 'bigint' || p.x < 0n || p.y < 0n || p.x >= P_J || p.y >= P_J) {
    throw new Error('jubjub-noble.fromPt: coordinates must be bigints in [0, q)');
  }
  return p.x === 0n && p.y === 1n ? ZERO : JPoint.fromAffine(p);
}

export const eqPt = (a: Pt, b: Pt): boolean => a.x === b.x && a.y === b.y;

// ── Compression (Zcash / noble encoding: LE y, top bit = x is odd) ────────────

/** 32-byte compressed encoding. */
export const pack = (P: JP): Uint8Array => P.toBytes();

/** Inverse of `pack`. Throws unless the bytes are the canonical encoding of a curve point. */
export function unpack(buf: Uint8Array): JP {
  if (!(buf instanceof Uint8Array) || buf.length !== 32) {
    throw new Error(`jubjub-noble.unpack: expected 32 bytes, got ${buf?.length}`);
  }
  try {
    return JPoint.fromBytes(buf);
  } catch (e) {
    throw new Error(`jubjub-noble.unpack: not a curve point (${(e as Error).message})`);
  }
}
