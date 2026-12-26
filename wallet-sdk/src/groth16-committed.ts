/**
 * groth16-committed.ts — Groth16 with the master secret as a COMMITTED public input (A1, 2026-12-26).
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * The circuit (circuits/halp-auth.circom, template HalpAuth) has six public inputs, in PUBLIC_INPUT_ORDER;
 * the last one is masterSecret. The wallet never sends ms. In its place it sends
 *
 *     D  = ms·IC_ms + v·δ1        (IC_ms = vk.IC[6]; v fresh and uniform mod q every login)
 *     C' = C − v·G1               (C from snarkjs's proof; C itself is never sent)
 *
 * and the verifier checks, with γ2 = the G2 generator,
 *
 *     e(A, B) = e(α1, β2) · e(IC_0 + Σ_{i<5} x_i·IC_{i+1} + D, γ2) · e(C', δ2).
 *
 * This is valid because e(v·δ1, g2) = e(v·G1, δ2): the v·δ1 inside D is paid for by the v·G1 taken
 * out of C. It is the "Committed" input of Crescent's groth16rand.rs (show_groth16 / verify), with
 * one committed input, r = v and z = 0. D is perfectly hiding (v is uniform, δ1 ≠ 0), and the
 * D-link in auth-orchestrator.ts proves that D's ms is the ms of the BBS+ credential (Leg A).
 *
 * The method needs three facts about the key, checked here at key load, fail closed:
 *   - γ2 is the G2 generator (otherwise e(v·δ1, γ2) ≠ e(v·G1, δ2));
 *   - δ1 is pinned: a verifier that took δ1' = IC_ms would accept a D for one ms and a Groth16 proof
 *     for another (docs/leg-c-checks.md §3). δ1 is in the zkey only, not in snarkjs's vk, so the
 *     pinned key is the vk WITH vk_delta_1 and its fingerprint is VK_SHA256_D1 = vkHash(that object).
 *     On top, δ1 must be a valid non-identity point of the prime-order subgroup with
 *     e(δ1, g2) = e(g1, δ2), which ties it to the pinned δ2;
 *   - IC_ms ≠ 0 (otherwise D would not bind ms at all).
 * The wallet also checks that two independent readers of the zkey (vk-pin.readZkeyDeltas and
 * snarkjs's zKey.exportJson) give the same δ1, and keeps vk-pin.openPinnedProver unchanged: every
 * proof is self-verified under the pinned vk before C' is formed (G-15).
 */
import { bls12_381 } from '@noble/curves/bls12-381.js';
import * as vkpin from './vk-pin';

const G1 = bls12_381.G1.Point;
const G2 = bls12_381.G2.Point;
export type G1Point = typeof G1.BASE;
export type G2Point = typeof G2.BASE;
const { Fp2, Fp12 } = bls12_381.fields;
/** BLS12-381 scalar field = the circuit's field = the BBS+ message field. */
export const Q: bigint = bls12_381.fields.Fr.ORDER;

/** Public inputs of circuits/halp-auth.circom (template HalpAuth), in order. masterSecret is committed, never sent. */
export const PUBLIC_INPUT_ORDER = ['pseudonym', 'nullifier', 'challenge', 'domainHash', 'sessionNonce', 'masterSecret'] as const;
/** Index of masterSecret in PUBLIC_INPUT_ORDER; its base is IC[IDX_MS + 1] = IC[6]. */
export const IDX_MS = 5;
/** How many public inputs the verifier rebuilds itself (all but masterSecret). */
export const N_REVEALED_PUBLICS = 5;

export class CommittedKeyError extends Error {
  constructor(message: string) {
    super(`committed-input Groth16 key: ${message}`);
    this.name = 'CommittedKeyError';
  }
}

// ── noble ↔ snarkjs JSON ──────────────────────────────────────────────────────

const big = (x: unknown): bigint => {
  if (typeof x !== 'string' || !/^[0-9]+$/.test(x)) throw new CommittedKeyError('coordinate is not a decimal string');
  return BigInt(x);
};
/** snarkjs JSON G1 ([x, y, z], z ∈ {"0","1"}) → noble point. */
export function g1FromSnark(p: unknown): G1Point {
  if (!Array.isArray(p) || p.length !== 3) throw new CommittedKeyError('G1 point is not [x, y, z]');
  if (p[2] === '0') return G1.ZERO;
  if (p[2] !== '1') throw new CommittedKeyError('G1 point is not affine');
  return G1.fromAffine({ x: big(p[0]), y: big(p[1]) });
}
export function g1ToSnark(P: G1Point): string[] {
  if (P.is0()) return ['0', '1', '0'];
  const a = P.toAffine();
  return [a.x.toString(), a.y.toString(), '1'];
}
/** snarkjs JSON G2 ([[x0, x1], [y0, y1], [z0, z1]]) → noble point. */
export function g2FromSnark(p: unknown): G2Point {
  if (!Array.isArray(p) || p.length !== 3 || !p.every((c) => Array.isArray(c) && c.length === 2)) throw new CommittedKeyError('G2 point is not [[x], [y], [z]]');
  const [x, y, z] = p as string[][];
  if (z[0] === '0' && z[1] === '0') return G2.ZERO;
  if (z[0] !== '1' || z[1] !== '0') throw new CommittedKeyError('G2 point is not affine');
  return G2.fromAffine({ x: Fp2.create({ c0: big(x[0]), c1: big(x[1]) }), y: Fp2.create({ c0: big(y[0]), c1: big(y[1]) }) });
}
export function g2ToSnark(P: G2Point): string[][] {
  if (P.is0()) return [['0', '0'], ['1', '0'], ['0', '0']];
  const a = P.toAffine();
  return [[a.x.c0.toString(), a.x.c1.toString()], [a.y.c0.toString(), a.y.c1.toString()], ['1', '0']];
}

/** Scalar multiplication that accepts 0 (noble's multiply refuses 0). */
export const mul = <P extends { multiply(s: bigint): P }>(Pt: P, s: bigint, zero: P): P => {
  const k = ((s % Q) + Q) % Q;
  return k === 0n ? zero : Pt.multiply(k);
};
export const mulG1 = (Pt: G1Point, s: bigint): G1Point => mul(Pt, s, G1.ZERO);

// ── keys ──────────────────────────────────────────────────────────────────────

/** The snarkjs verification key with δ1 added, in snarkjs's JSON form for a G1 point. Its vkHash is VK_SHA256_D1. */
export function vkWithDelta1(vk: object, delta1: { x: bigint; y: bigint }): Record<string, unknown> {
  if ('vk_delta_1' in vk) throw new CommittedKeyError('the verification key already carries vk_delta_1');
  return { ...(vk as Record<string, unknown>), vk_delta_1: [delta1.x.toString(), delta1.y.toString(), '1'] };
}

/** δ1 as snarkjs itself exports it (`snarkjs zkey export json`, field vk_delta_1). */
export async function delta1ViaSnarkjs(zkey: string | { type: 'mem'; data: Uint8Array }): Promise<{ x: bigint; y: bigint }> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const snarkjs = require('snarkjs');
  const j = await snarkjs.zKey.exportJson(zkey);
  if (!Array.isArray(j?.vk_delta_1) || j.vk_delta_1.length !== 3 || String(j.vk_delta_1[2]) !== '1') {
    throw new CommittedKeyError('snarkjs did not export δ1 as an affine point');
  }
  return { x: BigInt(j.vk_delta_1[0]), y: BigInt(j.vk_delta_1[1]) };
}

/** A checked key for the committed-input method. Built only by committedKey / loadVerifierKey / openCommittedProver. */
export interface CommittedKey {
  /** snarkjs's vk (without δ1) */
  readonly vk: Record<string, any>;
  /** VK_SHA256_D1 (64 lowercase hex); also the first 32 bytes of every transcript after the tag */
  readonly pinD1: string;
  readonly ICms: G1Point;
  readonly delta1: G1Point;
}

/**
 * The checks on a vk and its δ1 that do not depend on where δ1 came from. Throws CommittedKeyError.
 * `pinD1` must already have been checked against vkWithDelta1(vk, delta1) by the caller.
 */
function committedKey(vk: Record<string, any>, delta1Affine: { x: bigint; y: bigint }, pinD1: string): CommittedKey {
  if (vk.protocol !== 'groth16' || vk.curve !== 'bls12381') throw new CommittedKeyError('not a BLS12-381 Groth16 key');
  if (vk.nPublic !== PUBLIC_INPUT_ORDER.length || !Array.isArray(vk.IC) || vk.IC.length !== PUBLIC_INPUT_ORDER.length + 1) {
    throw new CommittedKeyError(`expected ${PUBLIC_INPUT_ORDER.length} public inputs (${PUBLIC_INPUT_ORDER.join(', ')})`);
  }
  if (!g2FromSnark(vk.vk_gamma_2).equals(G2.BASE)) throw new CommittedKeyError('γ2 is not the G2 generator: the committed-input method does not apply');
  let delta1: G1Point;
  let delta2: G2Point;
  try {
    delta1 = G1.fromAffine(delta1Affine);
    delta1.assertValidity(); // curve equation and the prime-order subgroup
    delta2 = g2FromSnark(vk.vk_delta_2);
    delta2.assertValidity();
  } catch {
    throw new CommittedKeyError('δ1 or δ2 is not a valid point of the prime-order subgroup');
  }
  if (delta1.is0() || delta2.is0()) throw new CommittedKeyError('δ1 or δ2 is the identity');
  if (!Fp12.eql(bls12_381.pairing(delta1, G2.BASE), bls12_381.pairing(G1.BASE, delta2))) {
    throw new CommittedKeyError('e(δ1, g2) ≠ e(g1, δ2): δ1 does not belong to this verification key');
  }
  let ICms: G1Point;
  try {
    ICms = g1FromSnark(vk.IC[IDX_MS + 1]);
    if (!ICms.is0()) ICms.assertValidity();
  } catch {
    throw new CommittedKeyError('IC_ms is not a valid G1 point');
  }
  if (ICms.is0()) throw new CommittedKeyError('IC_ms is the identity: D would not bind the master secret');
  // Fixed bases: wNAF tables, as bbs-noble does for its generators.
  ICms.precompute(8);
  delta1.precompute(8);
  return Object.freeze({ vk, pinD1: vkpin.parseVkPin(pinD1), ICms, delta1 });
}

/**
 * Website side. `vkD1` = the published verification_key_with_delta1.json, `pinD1` = VK_SHA256_D1 from the
 * verifier's configuration (never from a file next to the key). Throws VkPinError or CommittedKeyError.
 */
export function loadVerifierKey(vkD1: unknown, pinD1: string): CommittedKey {
  vkpin.assertVkPinned(vkD1, pinD1);
  const { vk_delta_1: d1, ...vk } = vkD1 as Record<string, any>;
  if (!Array.isArray(d1) || d1.length !== 3 || d1[2] !== '1') throw new CommittedKeyError('vk_delta_1 is missing or not affine');
  return committedKey(vk, { x: big(d1[0]), y: big(d1[1]) }, pinD1);
}

/** What a wallet needs to log in: the pinned prover (G-15), the checked key, and the circuit's witness generator. */
export interface WalletProver {
  readonly prover: vkpin.PinnedProver;
  readonly key: CommittedKey;
  readonly wasm: { type: 'mem'; data: Uint8Array };
}

/**
 * Wallet side. Opens the zkey under the published VK_SHA256_D1:
 *   1. δ1 read by vk-pin.readZkeyDeltas and by snarkjs's zKey.exportJson must agree;
 *   2. vkWithDelta1(zkey's vk, δ1) must hash to pinD1 (so the zkey's vk AND its δ1 are pinned);
 *   3. vk-pin.openPinnedProver, unchanged: δ1/δ2 well-formed, every proof self-verified (G-15);
 *   4. the committed-key checks (γ2, δ1, IC_ms).
 */
export async function openCommittedProver(
  zkey: { type: 'mem'; data: Uint8Array },
  wasm: { type: 'mem'; data: Uint8Array },
  pinD1: string,
): Promise<WalletProver> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const snarkjs = require('snarkjs');
  const fromHeader = vkpin.readZkeyDeltas(zkey.data).delta1;
  const fromSnarkjs = await delta1ViaSnarkjs(zkey);
  if (fromHeader.x !== fromSnarkjs.x || fromHeader.y !== fromSnarkjs.y) {
    throw new CommittedKeyError('the two readers of the proving key disagree on δ1');
  }
  const vk = await snarkjs.zKey.exportVerificationKey(zkey);
  vkpin.assertVkPinned(vkWithDelta1(vk, fromHeader), pinD1);
  const prover = await vkpin.openPinnedProver(zkey, vkpin.vkHash(vk)); // vk is pinned through VK_SHA256_D1 just above
  const key = committedKey(vk, fromHeader, pinD1);
  return Object.freeze({ prover, key, wasm });
}

// ── verification ──────────────────────────────────────────────────────────────

function toRprLE(buff: Uint8Array, o: number, x: bigint, n8: number): void {
  for (let i = 0; i < n8; i++) {
    buff[o + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

/**
 * snarkjs's groth16Verify (0.7.6, build/main.cjs) with one change: the committed input's term
 * ms·IC_ms is the point D. Same engine (ffjavascript multiExpAffine + pairingEq), so its time is
 * comparable with snarkjs.groth16.verify. `publics` = the five revealed public inputs in
 * PUBLIC_INPUT_ORDER (the verifier rebuilds them; never take them from the client). Points must
 * already be validated (parseAuthPackage does). Returns false for any public value ≥ q.
 */
export async function groth16VerifyCommitted(
  key: CommittedKey, publics: bigint[], D: G1Point, A: G1Point, B: G2Point, Cp: G1Point,
): Promise<boolean> {
  if (publics.length !== N_REVEALED_PUBLICS) return false;
  for (const x of publics) if (typeof x !== 'bigint' || x < 0n || x >= Q) return false;
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const snarkjs = require('snarkjs');
  const curve = await snarkjs.curves.getCurveFromName('bls12381');
  const vk = key.vk;
  const n8 = curve.G1.F.n8;
  const obj1 = (p: string[]) => p.map(BigInt);
  const obj2 = (p: string[][]) => p.map((r) => r.map(BigInt));
  const ff1 = (P: G1Point) => (P.is0() ? curve.G1.zero : curve.G1.fromObject(obj1(g1ToSnark(P))));
  const IC = new Uint8Array(n8 * 2 * publics.length);
  const w = new Uint8Array(curve.Fr.n8 * publics.length);
  for (let i = 0; i < publics.length; i++) {
    IC.set(curve.G1.fromObject(obj1(vk.IC[i + 1])), i * n8 * 2);
    toRprLE(w, curve.Fr.n8 * i, publics[i], curve.Fr.n8);
  }
  let cpub = await curve.G1.multiExpAffine(IC, w);
  cpub = curve.G1.add(cpub, curve.G1.fromObject(obj1(vk.IC[0])));
  cpub = curve.G1.add(cpub, ff1(D));
  const pB = curve.G2.fromObject(obj2(g2ToSnark(B)));
  const ok = await curve.pairingEq(
    curve.G1.neg(ff1(A)), pB,
    cpub, curve.G2.fromObject(obj2(vk.vk_gamma_2)),
    ff1(Cp), curve.G2.fromObject(obj2(vk.vk_delta_2)),
    curve.G1.fromObject(obj1(vk.vk_alpha_1)), curve.G2.fromObject(obj2(vk.vk_beta_2)),
  );
  return ok === true;
}
