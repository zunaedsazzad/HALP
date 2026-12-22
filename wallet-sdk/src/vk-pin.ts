/**
 * vk-pin.ts — pin the Groth16 verification key by hash (R-3).
 *
 * Before: the verifier loaded whatever verification_key.json was on disk, and the prover used
 * whatever zkey it found. Swapping the file for a key from another (or a backdoored) setup was
 * accepted silently, and a deployment could not even say which setup it trusted.
 *
 * Now there is one fingerprint: VK_SHA256 = SHA-256 of the verification key as canonical JSON
 * (object keys sorted, no whitespace), so formatting cannot change it. The verifier refuses to
 * start or verify unless its key matches the PINNED value from its configuration (never from a
 * file next to the key: whoever can swap the key can swap that file too); the prover refuses a
 * zkey whose embedded verification key does not match. circuits/scripts/export-keys.js writes
 * the value to verification_key.sha256 so it can be published (README, paper) and pinned.
 *
 * This does not make a single-party setup safe — whoever ran phase 2 can still forge proofs. It
 * makes the trusted key explicit and unswappable; a multi-party ceremony (plan §5) is what makes
 * that key trustworthy.
 */
import { createHash } from 'crypto';
import { bls12_381 } from '@noble/curves/bls12-381.js';

export class VkPinError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VkPinError';
  }
}

/** Canonical JSON: object keys sorted, arrays in order, no whitespace. */
export function canonicalJson(x: unknown): string {
  if (Array.isArray(x)) return `[${x.map(canonicalJson).join(',')}]`;
  if (x !== null && typeof x === 'object') {
    return `{${Object.keys(x as object).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson((x as Record<string, unknown>)[k])}`).join(',')}}`;
  }
  if (x === undefined) throw new VkPinError('verification key contains an undefined value');
  return JSON.stringify(x);
}

/** VK_SHA256 of a verification key object (64 lowercase hex). */
export function vkHash(vk: unknown): string {
  if (vk === null || typeof vk !== 'object' || Array.isArray(vk)) throw new VkPinError('verification key must be a JSON object');
  const o = vk as Record<string, unknown>;
  if (o.protocol !== 'groth16' || !Array.isArray(o.IC) || typeof o.nPublic !== 'number') {
    throw new VkPinError('not a Groth16 verification key (protocol, IC, nPublic)');
  }
  return createHash('sha256').update(canonicalJson(vk)).digest('hex');
}

/** Validate a pin string: 64 hex characters (case-insensitive; returned lowercase). */
export function parseVkPin(pin: unknown): string {
  if (typeof pin !== 'string' || !/^[0-9a-fA-F]{64}$/.test(pin.trim())) {
    throw new VkPinError('VK_SHA256 must be 64 hex characters (the SHA-256 in verification_key.sha256)');
  }
  return pin.trim().toLowerCase();
}

/** Throw unless `vk` hashes to `pin`. */
export function assertVkPinned(vk: unknown, pin: string): void {
  const want = parseVkPin(pin);
  const got = vkHash(vk);
  if (got !== want) {
    throw new VkPinError(`verification key hash ${got.slice(0, 16)}… does not match the pinned VK_SHA256 ${want.slice(0, 16)}…`);
  }
}

/** VK_SHA256 of the verification key embedded in a zkey (path or { type: 'mem', data }). */
export async function zkeyVkHash(zkey: string | { type: 'mem'; data: Uint8Array }): Promise<string> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const snarkjs = require('snarkjs');
  const vk = await snarkjs.zKey.exportVerificationKey(zkey);
  return vkHash(vk);
}

// ── Well-formedness of the proving key (plan Phase 1b) ───────────────────────────
//
// Groth16 hides the witness PERFECTLY, whoever ran the setup, under two conditions:
//
//   (a) δ1, δ2 well-formed. A = α + A(x) + r·δ1 and B = β + B(x) + s·δ2 are uniform when
//       δ1, δ2 ≠ 0 (r, s fresh). A malicious key with δ1 or δ2 = identity would make A or B a
//       deterministic function of the witness. The VK_SHA256 pin fixes δ2 (it is in the vk) but
//       not δ1, which only the zkey holds. assertZkeyWellFormed checks: δ1 ∈ G1 and δ2 ∈ G2 are
//       valid, non-identity points with e(δ1, g2) = e(g1, δ2).
//   (b) The proof VERIFIES under the pinned vk. Only then is C fixed by A, B and the public
//       inputs through the verification equation. The pin covers the vk, not the proving key's
//       query sections (A, B, L, H). A key with the pinned vk and an L entry for a private wire w
//       shifted by a point E makes every proof carry C' = C + w·E: it fails verification, but
//       e(C', δ2)·e(α1, β2)·e(vk_x, γ2) / e(A, B) = e(E, δ2)^w is a static tag of w, computable
//       from public data (G-15; for w = masterSecret it links every login, across domains).
//       openPinnedProver below checks (a) once and (b) for every proof, and never returns a proof
//       that fails (b). Never send a Groth16 proof made any other way.
//
// The trusted-setup ceremony (R-3) is about SOUNDNESS; (a) and (b) are what make PRIVACY
// independent of who ran it.

type ZkeyInput = string | { type: 'mem'; data: Uint8Array };

export interface ZkeyDeltas {
  delta1: { x: bigint; y: bigint };
  delta2: { x: { c0: bigint; c1: bigint }; y: { c0: bigint; c1: bigint } };
  /** byte offsets of the encoded points inside the zkey (for tests) */
  offsets: { alpha1: number; delta1: number; delta2: number };
  /** true when the encoded point is all zero bytes (snarkjs' encoding of the identity) */
  delta1IsZero: boolean;
  delta2IsZero: boolean;
}

const le = (b: Uint8Array): bigint => {
  let x = 0n;
  for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]);
  return x;
};
const modpow = (b: bigint, e: bigint, m: bigint): bigint => {
  let r = 1n;
  b %= m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
};

/**
 * Read δ1 and δ2 from a snarkjs Groth16 zkey (binary "zkey" v1: sections of
 * [type u32][size u64][data]; section 1 = protocol id, section 2 = Groth16 header with
 * n8q, q, n8r, r, nVars, nPublic, domainSize, α1, β1, β2, γ2, δ1, δ2, points in
 * little-endian Montgomery form, R = 2^(8·n8q)).
 *
 * Only BLS12-381 keys are accepted (n8q = 48, q = the BLS12-381 base field): Leg B moved off
 * BN254 in 2026-12 (docs/leg-b-curve-migration.md), and a BN254 key is refused here.
 */
export function readZkeyDeltas(data: Uint8Array): ZkeyDeltas {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (data.length < 12 || Buffer.from(data.subarray(0, 4)).toString('latin1') !== 'zkey') {
    throw new VkPinError('not a snarkjs zkey file');
  }
  const nSections = dv.getUint32(8, true);
  const sec: Record<number, { off: number; size: number }> = {};
  let o = 12;
  for (let i = 0; i < nSections; i++) {
    if (o + 12 > data.length) throw new VkPinError('truncated zkey');
    const type = dv.getUint32(o, true);
    const size = Number(dv.getBigUint64(o + 4, true));
    sec[type] = { off: o + 12, size };
    o += 12 + size;
  }
  if (!sec[1] || !sec[2]) throw new VkPinError('zkey has no Groth16 header');
  if (dv.getUint32(sec[1].off, true) !== 1) throw new VkPinError('zkey is not a Groth16 key');
  let p = sec[2].off;
  const n8q = dv.getUint32(p, true);
  p += 4;
  const q = le(data.subarray(p, p + n8q));
  p += n8q;
  const n8r = dv.getUint32(p, true);
  p += 4 + n8r + 12; // r, nVars, nPublic, domainSize
  if (n8q !== 48 || q !== bls12_381.fields.Fp.ORDER) throw new VkPinError('zkey is not over BLS12-381');
  if (p + 16 * n8q > sec[2].off + sec[2].size) throw new VkPinError('truncated Groth16 header');
  const Rinv = modpow((1n << BigInt(8 * n8q)) % q, q - 2n, q);
  const fe = (off: number): bigint => (le(data.subarray(off, off + n8q)) * Rinv) % q;
  const zero = (off: number, len: number): boolean => data.subarray(off, off + len).every((b) => b === 0);
  const offsets = { alpha1: p, delta1: p + 12 * n8q, delta2: p + 14 * n8q };
  const d1 = offsets.delta1, d2 = offsets.delta2;
  return {
    delta1: { x: fe(d1), y: fe(d1 + n8q) },
    delta2: { x: { c0: fe(d2), c1: fe(d2 + n8q) }, y: { c0: fe(d2 + 2 * n8q), c1: fe(d2 + 3 * n8q) } },
    offsets,
    delta1IsZero: zero(d1, 2 * n8q),
    delta2IsZero: zero(d2, 4 * n8q),
  };
}

/** Prover side: throw unless the zkey's δ1, δ2 are valid, non-identity and consistent. */
export function assertZkeyWellFormed(zkey: ZkeyInput): void {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const data: Uint8Array = typeof zkey === 'string' ? new Uint8Array(require('fs').readFileSync(zkey)) : zkey.data;
  const d = readZkeyDeltas(data);
  const refuse = (why: string): never => {
    throw new VkPinError(`proving key is not well-formed (${why}); its proofs could leak the witness; refusing to prove`);
  };
  if (d.delta1IsZero) refuse('δ1 is the identity');
  if (d.delta2IsZero) refuse('δ2 is the identity');
  const { Fp2, Fp12 } = bls12_381.fields;
  let D1, D2;
  try {
    // assertValidity checks the curve equation and, on BLS12-381, the prime-order subgroup.
    D1 = bls12_381.G1.Point.fromAffine(d.delta1);
    D1.assertValidity();
    D2 = bls12_381.G2.Point.fromAffine({ x: Fp2.create(d.delta2.x), y: Fp2.create(d.delta2.y) });
    D2.assertValidity();
  } catch {
    return refuse('δ1 or δ2 is not a valid curve point');
  }
  if (D1.is0() || D2.is0()) refuse('δ1 or δ2 is the identity');
  if (!Fp12.eql(bls12_381.pairing(D1, bls12_381.G2.Point.BASE), bls12_381.pairing(bls12_381.G1.Point.BASE, D2))) {
    refuse('e(δ1, g2) ≠ e(g1, δ2)');
  }
}

/** Prover side: throw unless the zkey's embedded verification key matches the pin. */
export async function assertZkeyPinned(zkey: string | { type: 'mem'; data: Uint8Array }, pin: string): Promise<void> {
  const want = parseVkPin(pin);
  const got = await zkeyVkHash(zkey);
  if (got !== want) {
    throw new VkPinError(`proving key belongs to verification key ${got.slice(0, 16)}…, not the pinned VK_SHA256 ${want.slice(0, 16)}…; refusing to prove`);
  }
}

// ── The one Groth16 prover a wallet may use (G-15) ───────────────────────────────

/** A Groth16 proof that already verified under the pinned verification key. */
export interface CheckedProof {
  proof: unknown;
  publicSignals: string[];
  /** wall-clock time of groth16.prove, ms (for the benchmarks) */
  proveMs: number;
  /** wall-clock time of the self-check, groth16.verify under the pinned vk, ms */
  selfVerifyMs: number;
}

export interface PinnedProver {
  /** The pinned verification key (the one embedded in the zkey, checked against the pin). */
  readonly vk: object;
  /**
   * Prove from a computed witness (snarkjs `{ type: 'mem' }` after wtns.calculate, or a .wtns
   * path). Throws VkPinError, and returns nothing, if the proof does not verify under the pinned
   * vk: such a proof can carry a tag of the witness (G-15) and must never leave the wallet.
   */
  prove(witness: unknown): Promise<CheckedProof>;
}

/**
 * Open a proving key for use by a wallet. Checks once that its embedded vk matches `pin`
 * (assertZkeyPinned) and that δ1, δ2 are well-formed (assertZkeyWellFormed); then every
 * `prove` call also verifies its own proof under that vk before returning it.
 */
export async function openPinnedProver(zkey: ZkeyInput, pin: string): Promise<PinnedProver> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const snarkjs = require('snarkjs');
  const vk = await snarkjs.zKey.exportVerificationKey(zkey);
  assertVkPinned(vk, pin); // the same check as assertZkeyPinned, on the vk we keep for the self-check
  assertZkeyWellFormed(zkey);
  return {
    vk,
    async prove(witness: unknown): Promise<CheckedProof> {
      let t0 = performance.now();
      const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, witness);
      const proveMs = performance.now() - t0;
      t0 = performance.now();
      let verified = false;
      try {
        verified = await snarkjs.groth16.verify(vk, publicSignals, proof);
      } catch {
        verified = false;
      }
      const selfVerifyMs = performance.now() - t0;
      if (verified !== true) {
        throw new VkPinError(
          'the Groth16 proof does not verify under the pinned verification key, so the proving key is not ' +
            'the pinned setup (its query sections differ) and the proof may carry a tag of the witness; it is not returned (G-15)',
        );
      }
      return { proof, publicSignals, proveMs, selfVerifyMs };
    },
  };
}
