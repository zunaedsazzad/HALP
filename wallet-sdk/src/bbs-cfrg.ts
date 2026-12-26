/**
 * bbs-cfrg.ts — BBS signatures as specified by draft-irtf-cfrg-bbs-signatures-15,
 * ciphersuite BLS12-381-SHA-256 only, on @noble/curves.
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists (docs/pq-migration-plan.md, Phase 2, default A1)
 * ----------------------------------------------------------------
 * HALP's Leg A becomes a byte-standard CFRG BBS proof (decision D2). The ms link (Leg C until
 * 2026-12-26, the D-link of auth-orchestrator.ts since) must reuse the proof's per-message nonce
 * m~ for ms, and no BBS library exposes it, so the draft is
 * implemented here on the curve library the stack already uses (no new dependency).
 * The pinned draft version and its known issues are listed in docs/pq-claim.md.
 * Section numbers in this file are those of the -15 draft.
 *
 * Checked against every BLS12-381-SHA-256 vector of the draft (§8.4, Appendix D.2):
 * test/bbs-cfrg.test.ts, with the vectors copied into test/vectors/bbs-15-sha256.json.
 *
 * Conventions
 *   - Scalars are bigints in [0, r). Integers that serialize() writes as 8 octets are JS numbers.
 *   - Every "INVALID" or "ABORT" of the draft throws BbsError. The boolean verifiers turn a
 *     BbsError into `false`, so malformed input never verifies (fail closed).
 *   - Point decoders also reject non-canonical encodings (they re-encode and compare).
 *   - Multiplications by secret scalars use noble's constant-time multiply. Only the verifier's
 *     sums over public values use the faster variable-time multiply.
 *   - Proof generation is split as in the draft: proofInit → proofChallengeCalculate →
 *     proofFinalize. The state from proofInit answers exactly one challenge (G-10).
 */

import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { expand_message_xmd } from '@noble/curves/abstract/hash-to-curve.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils.js';

export { bytesToHex, hexToBytes };

// ─────────────────────────────────────────────────────────────────────────────
// Ciphersuite BLS12-381-SHA-256 (§7.2.2)
// ─────────────────────────────────────────────────────────────────────────────

const Fr = bls.fields.Fr;
const Fp12 = bls.fields.Fp12;
/** The G1 point class (noble). */
export const G1 = bls.G1.Point;
/** The G2 point class (noble). */
export const G2 = bls.G2.Point;
export type G1Point = InstanceType<typeof G1>;
export type G2Point = InstanceType<typeof G2>;

/** r, the prime order of G1 and G2. */
export const R_ORDER: bigint = Fr.ORDER;
export const CIPHERSUITE_ID = 'BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_';
/** api_id of the BBS Signatures Interface (§3.5): ciphersuite_id || "H2G_HM2S_". */
export const API_ID = CIPHERSUITE_ID + 'H2G_HM2S_';
export const OCTET_SCALAR_LENGTH = 32;
export const OCTET_POINT_LENGTH = 48;
export const EXPAND_LEN = 48;
/** Length of a signature (A, e). */
export const SIGNATURE_LENGTH = OCTET_POINT_LENGTH + OCTET_SCALAR_LENGTH; // 80
/** Length of a proof with no hidden messages: 3 points and 4 scalars (§3.5.4). */
export const PROOF_LEN_FLOOR = 3 * OCTET_POINT_LENGTH + 4 * OCTET_SCALAR_LENGTH; // 272
/**
 * Implementation limit, not in the draft. ProofVerify derives the number of generators from
 * the proof length, so without a cap an attacker-chosen proof length would make the verifier
 * hash to the curve once per claimed message.
 */
export const MAX_MESSAGES = 1024;

/** P1 of the ciphersuite (§7.2.2), a fixed G1 point other than the base point. */
export const P1: G1Point = G1.fromHex(
  'a8ce256102840821a3e94ea9025e4662b205762f9776b3a766c872b948f1fd225e7c59698588e70d11406d161b4e28c9',
);
const BP2: G2Point = G2.BASE;
const NEG_BP2: G2Point = G2.BASE.negate();

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

/** Every INVALID or ABORT outcome of the draft. Verifiers turn it into `false`. */
export class BbsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BbsError';
  }
}
function invalid(why: string): never {
  throw new BbsError(why);
}
/** Run a verification; a BbsError means INVALID. Any other error is a bug and propagates. */
export function failClosed(check: () => boolean): boolean {
  try {
    return check();
  } catch (err) {
    if (err instanceof BbsError) return false;
    throw err;
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Octet helpers (I2OSP / OS2IP, §1.2)
// ─────────────────────────────────────────────────────────────────────────────

const textEncoder = new TextEncoder();
/** ASCII string → octets. */
export const utf8 = (s: string): Uint8Array => textEncoder.encode(s);
/** Accept an octet string or an ASCII string (all DSTs and api_ids in the drafts are ASCII). */
export const octs = (x: Uint8Array | string): Uint8Array => (typeof x === 'string' ? utf8(x) : x);
const EMPTY = new Uint8Array(0);

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function i2osp(x: bigint | number, len: number): Uint8Array {
  let v = BigInt(x);
  if (v < 0n || v >= 1n << BigInt(8 * len)) invalid(`I2OSP: ${v} does not fit in ${len} octets`);
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function os2ip(b: Uint8Array): bigint {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// Scalars and points
// ─────────────────────────────────────────────────────────────────────────────

export function assertScalar(x: bigint, what: string): void {
  if (typeof x !== 'bigint' || x < 0n || x >= R_ORDER) invalid(`${what}: not a scalar mod r`);
}
export function assertNonZeroScalar(x: bigint, what: string): void {
  if (typeof x !== 'bigint' || x <= 0n || x >= R_ORDER) invalid(`${what}: not a scalar in 1..r-1`);
}

/** Field operations mod r (inputs must already be scalars). */
export const fr = {
  add: (a: bigint, b: bigint): bigint => Fr.add(a, b),
  sub: (a: bigint, b: bigint): bigint => Fr.sub(a, b),
  mul: (a: bigint, b: bigint): bigint => Fr.mul(a, b),
  neg: (a: bigint): bigint => Fr.neg(a),
  inv: (a: bigint): bigint => {
    if (a === 0n) invalid('inverse of 0 mod r');
    return Fr.inv(a);
  },
};

/** k·P, constant time in k (noble's multiply); k = 0 or P = identity gives the identity. */
export function mulG1(P: G1Point, k: bigint): G1Point {
  return k === 0n || P.is0() ? G1.ZERO : P.multiply(k);
}

/** multi_exponentiation_g1 (§4.2.4) for secret scalars: constant-time multiplications. */
export function msmSecret(points: readonly G1Point[], scalars: readonly bigint[]): G1Point {
  if (points.length !== scalars.length) invalid('multi_exponentiation_g1: length mismatch');
  let acc = G1.ZERO;
  for (let i = 0; i < points.length; i++) acc = acc.add(mulG1(points[i], scalars[i]));
  return acc;
}

/** multi_exponentiation_g1 (§4.2.4) for public scalars only (variable time). */
export function msmPublic(points: readonly G1Point[], scalars: readonly bigint[]): G1Point {
  if (points.length !== scalars.length) invalid('multi_exponentiation_g1: length mismatch');
  let acc = G1.ZERO;
  for (let i = 0; i < points.length; i++) acc = acc.add(points[i].multiplyUnsafe(scalars[i]));
  return acc;
}

/** Π e(P_i, Q_i) == 1_GT. Pairs with an identity point contribute 1 and are skipped. */
function pairingProductIsOne(pairs: Array<[G1Point, G2Point]>): boolean {
  const live = pairs.filter(([P, Q]) => !P.is0() && !Q.is0());
  if (live.length === 0) return true;
  const f = bls.pairingBatch(live.map(([g1, g2]) => ({ g1, g2 })));
  return Fp12.eql(f, Fp12.ONE);
}

/** The last check of CoreProofVerify (§3.6.4): e(Abar, W) · e(Bbar, −BP2) == 1_GT. */
export function proofPairingCheck(Abar: G1Point, Bbar: G1Point, W: G2Point): boolean {
  return pairingProductIsOne([
    [Abar, W],
    [Bbar, NEG_BP2],
  ]);
}

// ─────────────────────────────────────────────────────────────────────────────
// Encodings (§4.2.5, Appendix B.2)
// ─────────────────────────────────────────────────────────────────────────────

export const pointToOctetsE1 = (P: G1Point): Uint8Array => P.toBytes(true);
export const pointToOctetsE2 = (P: G2Point): Uint8Array => P.toBytes(true);

/**
 * octets_to_point_E1 with the subgroup check. Rejects anything but the canonical compressed
 * encoding. The identity decodes to G1.ZERO; callers reject it where the draft says so.
 */
export function octetsToPointE1(b: Uint8Array): G1Point {
  if (!(b instanceof Uint8Array) || b.length !== OCTET_POINT_LENGTH) invalid('octets_to_point_E1: expected 48 octets');
  let P: G1Point;
  try {
    P = G1.fromBytes(b); // decodes, checks the curve equation and the prime-order subgroup
  } catch {
    return invalid('octets_to_point_E1: not a point of the G1 subgroup');
  }
  if (!bytesEqual(P.toBytes(true), b)) invalid('octets_to_point_E1: non-canonical encoding');
  return P;
}

/** octets_to_point_E2 with the subgroup check; canonical compressed encoding only. */
export function octetsToPointE2(b: Uint8Array): G2Point {
  if (!(b instanceof Uint8Array) || b.length !== 2 * OCTET_POINT_LENGTH) invalid('octets_to_point_E2: expected 96 octets');
  let P: G2Point;
  try {
    P = G2.fromBytes(b);
  } catch {
    return invalid('octets_to_point_E2: not a point of the G2 subgroup');
  }
  if (!bytesEqual(P.toBytes(true), b)) invalid('octets_to_point_E2: non-canonical encoding');
  return P;
}

/** octets_to_pubkey (§4.2.5.6). */
export function octetsToPubkey(PK: Uint8Array): G2Point {
  const W = octetsToPointE2(PK);
  if (W.is0()) invalid('octets_to_pubkey: public key is the identity');
  return W;
}

export type Serializable = G1Point | G2Point | bigint | number;

/** Runtime class checks (noble's point classes; TypeScript cannot narrow through their types). */
export const isG1 = (x: unknown): x is G1Point => x instanceof (G1 as unknown as Function);
export const isG2 = (x: unknown): x is G2Point => x instanceof (G2 as unknown as Function);

/** serialize (§4.2.5.1): points compressed, scalars as 32 octets, integers as 8 octets. */
export function serialize(items: readonly Serializable[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const el of items) {
    if (typeof el === 'bigint') {
      assertScalar(el, 'serialize');
      parts.push(i2osp(el, OCTET_SCALAR_LENGTH));
    } else if (typeof el === 'number') {
      if (!Number.isSafeInteger(el) || el < 0) invalid('serialize: integer out of range');
      parts.push(i2osp(el, 8));
    } else if (isG1(el)) parts.push(pointToOctetsE1(el));
    else if (isG2(el)) parts.push(pointToOctetsE2(el));
    else invalid('serialize: element is not a point, scalar or integer');
  }
  return concatBytes(...parts);
}

export interface Signature {
  A: G1Point;
  e: bigint;
}

/** signature_to_octets (§4.2.5.2). */
export function signatureToOctets(sig: Signature): Uint8Array {
  return serialize([sig.A, sig.e]);
}

/** octets_to_signature (§4.2.5.3). */
export function octetsToSignature(b: Uint8Array): Signature {
  if (!(b instanceof Uint8Array) || b.length !== SIGNATURE_LENGTH) invalid('octets_to_signature: expected 80 octets');
  const A = octetsToPointE1(b.subarray(0, OCTET_POINT_LENGTH));
  if (A.is0()) invalid('octets_to_signature: A is the identity');
  const e = os2ip(b.subarray(OCTET_POINT_LENGTH));
  if (e === 0n || e >= R_ORDER) invalid('octets_to_signature: e is not in 1..r-1');
  return { A, e };
}

/** A run of 32-octet scalars, each in 1..r-1, filling `b` exactly (the scalar loop of §4.2.5.5). */
export function octetsToScalars(b: Uint8Array, what: string): bigint[] {
  if (b.length % OCTET_SCALAR_LENGTH !== 0) invalid(`${what}: trailing octets`);
  const out: bigint[] = [];
  for (let i = 0; i < b.length; i += OCTET_SCALAR_LENGTH) {
    const v = os2ip(b.subarray(i, i + OCTET_SCALAR_LENGTH));
    if (v === 0n || v >= R_ORDER) invalid(`${what}: scalar is not in 1..r-1`);
    out.push(v);
  }
  return out;
}

/** A decoded proof (Abar, Bbar, D, e^, r1^, r3^, (m^_j1, ..., m^_jU), c). */
export interface Proof {
  Abar: G1Point;
  Bbar: G1Point;
  D: G1Point;
  eHat: bigint;
  r1Hat: bigint;
  r3Hat: bigint;
  /** m^_j for each undisclosed index, in ascending index order. */
  mHat: bigint[];
  c: bigint;
}

/** proof_to_octets (§4.2.5.4). Size 272 + 32·U octets. */
export function proofToOctets(p: Proof): Uint8Array {
  return serialize([p.Abar, p.Bbar, p.D, p.eHat, p.r1Hat, p.r3Hat, ...p.mHat, p.c]);
}

/** octets_to_proof (§4.2.5.5). */
export function octetsToProof(b: Uint8Array): Proof {
  if (!(b instanceof Uint8Array) || b.length < PROOF_LEN_FLOOR) invalid('octets_to_proof: shorter than 272 octets');
  const pts: G1Point[] = [];
  let index = 0;
  for (let i = 0; i < 3; i++) {
    const P = octetsToPointE1(b.subarray(index, index + OCTET_POINT_LENGTH));
    if (P.is0()) invalid('octets_to_proof: point is the identity');
    pts.push(P);
    index += OCTET_POINT_LENGTH;
  }
  // At least 4 scalars, because of the length floor.
  const s = octetsToScalars(b.subarray(index), 'octets_to_proof');
  return {
    Abar: pts[0], Bbar: pts[1], D: pts[2],
    eHat: s[0], r1Hat: s[1], r3Hat: s[2],
    mHat: s.slice(3, s.length - 1),
    c: s[s.length - 1],
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// Hashing (§4.1.1, §4.1.2, §4.2.2, §4.2.3)
// ─────────────────────────────────────────────────────────────────────────────

/** expand_message_xmd with SHA-256 (RFC 9380 §5.3.1), as the ciphersuite defines. */
export function expandMessage(msg: Uint8Array, dst: Uint8Array | string, lenInBytes: number): Uint8Array {
  const d = octs(dst);
  if (d.length > 255) invalid('expand_message: dst is longer than 255 octets');
  // RFC 9380 §5.3.1 aborts when ell = ceil(len_in_bytes / 32) > 255 (SHA-256).
  if (!Number.isSafeInteger(lenInBytes) || lenInBytes < 1 || lenInBytes > 255 * 32) invalid('expand_message: bad output length');
  return expand_message_xmd(msg, d, lenInBytes, sha256);
}

/** hash_to_scalar (§4.2.2): OS2IP(expand_message(msg, dst, 48)) mod r. */
export function hashToScalar(msg: Uint8Array, dst: Uint8Array | string): bigint {
  return Fr.create(os2ip(expandMessage(msg, dst, EXPAND_LEN)));
}

/** hash_to_curve_g1 of the suite BLS12381G1_XMD:SHA-256_SSWU_RO_ (RFC 9380 §8.8.1). */
export function hashToCurveG1(msg: Uint8Array, dst: Uint8Array): G1Point {
  return bls.G1.hashToCurve(msg, { DST: dst }) as unknown as G1Point;
}

/** Generators are constant per api_id, so the list (and the running v) is cached, as §4.1.1 allows. */
const generatorCache = new Map<string, { v: Uint8Array; gens: G1Point[] }>();

/** create_generators (§4.1.1). */
export function createGenerators(count: number, apiId: Uint8Array | string = API_ID): G1Point[] {
  if (!Number.isSafeInteger(count) || count < 0) invalid('create_generators: count is not a non-negative integer');
  const api = octs(apiId);
  const seedDst = concatBytes(api, utf8('SIG_GENERATOR_SEED_'));
  const key = bytesToHex(api);
  let cache = generatorCache.get(key);
  if (!cache) {
    cache = { v: expandMessage(concatBytes(api, utf8('MESSAGE_GENERATOR_SEED')), seedDst, EXPAND_LEN), gens: [] };
    generatorCache.set(key, cache);
  }
  if (cache.gens.length < count) {
    const generatorDst = concatBytes(api, utf8('SIG_GENERATOR_DST_'));
    for (let i = cache.gens.length + 1; i <= count; i++) {
      cache.v = expandMessage(concatBytes(cache.v, i2osp(i, 8)), seedDst, EXPAND_LEN);
      cache.gens.push(hashToCurveG1(cache.v, generatorDst));
    }
  }
  return cache.gens.slice(0, count);
}

/** messages_to_scalars (§4.1.2): hash every message with api_id || "MAP_MSG_TO_SCALAR_AS_HASH_". */
export function messagesToScalars(messages: readonly Uint8Array[], apiId: Uint8Array | string = API_ID): bigint[] {
  const dst = concatBytes(octs(apiId), utf8('MAP_MSG_TO_SCALAR_AS_HASH_'));
  return messages.map((m) => hashToScalar(m, dst));
}

/** calculate_domain (§4.2.3). `generators` is (Q_1, H_1, ..., H_L). */
export function calculateDomain(
  PK: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array = EMPTY,
  apiId: Uint8Array | string = API_ID,
): bigint {
  if (generators.length === 0) invalid('calculate_domain: no generators');
  const api = octs(apiId);
  const domOcts = concatBytes(serialize([generators.length - 1, ...generators]), api);
  const domInput = concatBytes(PK, domOcts, i2osp(header.length, 8), header);
  return hashToScalar(domInput, concatBytes(api, utf8('H2S_')));
}

// ─────────────────────────────────────────────────────────────────────────────
// Keys (§3.4)
// ─────────────────────────────────────────────────────────────────────────────

/** KeyGen (§3.4.1). key_dst defaults to ciphersuite_id || "KEYGEN_DST_" as in the draft. */
export function keyGen(
  keyMaterial: Uint8Array,
  keyInfo: Uint8Array = EMPTY,
  keyDst: Uint8Array | string = CIPHERSUITE_ID + 'KEYGEN_DST_',
): bigint {
  if (keyMaterial.length < 32) invalid('KeyGen: key_material is shorter than 32 octets');
  if (keyInfo.length > 65535) invalid('KeyGen: key_info is longer than 65535 octets');
  const SK = hashToScalar(concatBytes(keyMaterial, i2osp(keyInfo.length, 2), keyInfo), keyDst);
  if (SK === 0n) invalid('KeyGen: SK is 0');
  return SK;
}

/** SkToPk (§3.4.2): W = SK·BP2, compressed (96 octets). */
export function skToPk(SK: bigint): Uint8Array {
  assertNonZeroScalar(SK, 'SkToPk: SK');
  return pointToOctetsE2(BP2.multiply(SK));
}

// ─────────────────────────────────────────────────────────────────────────────
// Core signature operations (§3.6.1, §3.6.2)
// ─────────────────────────────────────────────────────────────────────────────

function hashToScalarDst(apiId: Uint8Array | string): Uint8Array {
  return concatBytes(octs(apiId), utf8('H2S_'));
}

/** CoreSign (§3.6.1). Deterministic: e is hashed from SK, the messages and the domain. */
export function coreSign(
  SK: bigint,
  PK: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array,
  messages: readonly bigint[],
  apiId: Uint8Array | string = API_ID,
): Uint8Array {
  assertNonZeroScalar(SK, 'CoreSign: SK');
  if (generators.length !== messages.length + 1) invalid('CoreSign: need length(messages) + 1 generators');
  messages.forEach((m, i) => assertScalar(m, `CoreSign: message ${i}`));
  const domain = calculateDomain(PK, generators, header, apiId);
  const e = hashToScalar(serialize([SK, ...messages, domain]), hashToScalarDst(apiId));
  const B = msmSecret([P1, ...generators], [1n, domain, ...messages]);
  const k = fr.add(SK, e);
  if (k === 0n) invalid('CoreSign: SK + e = 0');
  const A = mulG1(B, fr.inv(k));
  if (A.is0()) invalid('CoreSign: A is the identity');
  return signatureToOctets({ A, e });
}

/** CoreVerify (§3.6.2): e(A, W) · e(A·e − B, BP2) == 1_GT. */
export function coreVerify(
  PK: Uint8Array,
  signature: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array,
  messages: readonly bigint[],
  apiId: Uint8Array | string = API_ID,
): boolean {
  return failClosed(() => {
    const { A, e } = octetsToSignature(signature);
    const W = octetsToPubkey(PK);
    if (generators.length !== messages.length + 1) invalid('CoreVerify: need length(messages) + 1 generators');
    messages.forEach((m, i) => assertScalar(m, `CoreVerify: message ${i}`));
    const domain = calculateDomain(PK, generators, header, apiId);
    const B = msmPublic([P1, ...generators], [1n, domain, ...messages]);
    return pairingProductIsOne([
      [A, W],
      [A.multiplyUnsafe(e).subtract(B), BP2],
    ]);
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// Signature interface (§3.5.1, §3.5.2)
// ─────────────────────────────────────────────────────────────────────────────

function assertMessageCount(n: number, what: string): void {
  if (n > MAX_MESSAGES) invalid(`${what}: more than ${MAX_MESSAGES} messages`);
}

/** Sign (§3.5.1). */
export function sign(SK: bigint, PK: Uint8Array, header: Uint8Array, messages: readonly Uint8Array[]): Uint8Array {
  assertMessageCount(messages.length, 'Sign');
  const scalars = messagesToScalars(messages, API_ID);
  return coreSign(SK, PK, createGenerators(messages.length + 1, API_ID), header, scalars, API_ID);
}

/** Verify (§3.5.2). */
export function verify(PK: Uint8Array, signature: Uint8Array, header: Uint8Array, messages: readonly Uint8Array[]): boolean {
  if (messages.length > MAX_MESSAGES) return false;
  const scalars = messagesToScalars(messages, API_ID);
  return coreVerify(PK, signature, createGenerators(messages.length + 1, API_ID), header, scalars, API_ID);
}

// ─────────────────────────────────────────────────────────────────────────────
// Random scalars (§4.2.1, §8.1)
// ─────────────────────────────────────────────────────────────────────────────

/** A source of `count` random scalars. */
export type RandomScalarSource = (count: number) => bigint[];

/** calculate_random_scalars (§4.2.1): OS2IP(48 random octets) mod r, each call independent. */
export function calculateRandomScalars(count: number): bigint[] {
  const out: bigint[] = [];
  for (let i = 0; i < count; i++) out.push(Fr.create(os2ip(randomBytes(EXPAND_LEN))));
  return out;
}

/**
 * seeded_random_scalars (§8.1): the draft's mocked random scalars, for test vectors ONLY.
 * Deterministic scalars in a real proof reveal the hidden messages; never use this outside tests.
 */
export function seededRandomScalars(seed: Uint8Array, dst: Uint8Array | string, count: number): bigint[] {
  if (!Number.isSafeInteger(count) || count < 0) invalid('seeded_random_scalars: bad count');
  const outLen = EXPAND_LEN * count;
  if (outLen > 65535) invalid('seeded_random_scalars: count * expand_len > 65535');
  if (count === 0) return [];
  const v = expandMessage(seed, dst, outLen);
  const out: bigint[] = [];
  for (let i = 0; i < count; i++) out.push(Fr.create(os2ip(v.subarray(i * EXPAND_LEN, (i + 1) * EXPAND_LEN))));
  return out;
}

/** mocked_calculate_random_scalars (§8.1), for test vectors ONLY. */
export function mockedRandomScalars(seed: Uint8Array, dst: Uint8Array | string): RandomScalarSource {
  return (count) => seededRandomScalars(seed, dst, count);
}

// ─────────────────────────────────────────────────────────────────────────────
// Proof protocol subroutines (§3.7)
// ─────────────────────────────────────────────────────────────────────────────

/** The values ProofChallengeCalculate hashes (from ProofInit or ProofVerifyInit). */
export interface ProofInitRes {
  Abar: G1Point;
  Bbar: G1Point;
  D: G1Point;
  T1: G1Point;
  T2: G1Point;
  domain: bigint;
}

/**
 * Prover state between proofInit and proofFinalize (§3.7.2, §3.7.3).
 *
 * Single use (G-10): proofFinalize answers one challenge, then marks the state finished and
 * zeroes its secrets. Two answers from the same random scalars would reveal every hidden
 * message and the signature's e, so a second proofFinalize throws.
 */
export interface ProofState {
  readonly init: ProofInitRes;
  /** Number of signed messages. */
  readonly L: number;
  readonly disclosedIndexes: readonly number[];
  readonly disclosedMessages: readonly bigint[];
  readonly undisclosedIndexes: readonly number[];
  /**
   * m~_j for each undisclosed index j: the random scalar that blinds message j in T2, so the
   * proof's response is m^_j = m~_j + m_j·c. HALP's ms link (the D-link since 2026-12-26) reuses
   * the one for ms as its own nonce (plan decision D2). Zeroed by proofFinalize.
   */
  readonly mTilde: ReadonlyMap<number, bigint>;
  /** Set by proofFinalize. */
  finished: boolean;
  /** Secret values, zeroed by proofFinalize. JS cannot wipe memory; this drops the references. */
  readonly secrets: {
    e: bigint;
    r1: bigint;
    r2: bigint;
    eTilde: bigint;
    r1Tilde: bigint;
    r3Tilde: bigint;
    undisclosedMessages: bigint[];
    mTilde: Map<number, bigint>;
  };
}

/** Indexes must be integers in 0..L-1 in strictly ascending order (so also distinct). */
export function assertIndexes(indexes: readonly number[], L: number, what: string): void {
  let prev = -1;
  for (const i of indexes) {
    if (!Number.isSafeInteger(i) || i < 0 || i >= L) invalid(`${what}: index ${i} is not in 0..${L - 1}`);
    if (i <= prev) invalid(`${what}: indexes are not strictly ascending`);
    prev = i;
  }
}

/** (0, 1, ..., L-1) \ disclosed, in ascending order. */
export function complementIndexes(L: number, disclosed: readonly number[]): number[] {
  const set = new Set(disclosed);
  const out: number[] = [];
  for (let i = 0; i < L; i++) if (!set.has(i)) out.push(i);
  return out;
}

/**
 * ProofInit (§3.7.2). `randomScalars` is either a source (default: fresh randomness) or the
 * 5 + U scalars (r1, r2, e~, r1~, r3~, m~_j1, ..., m~_jU) themselves, as Blind BBS passes them.
 */
export function proofInit(
  PK: Uint8Array,
  signature: Signature,
  generators: readonly G1Point[],
  header: Uint8Array,
  messages: readonly bigint[],
  disclosedIndexes: readonly number[],
  apiId: Uint8Array | string = API_ID,
  randomScalars: RandomScalarSource | readonly bigint[] = calculateRandomScalars,
): ProofState {
  const L = messages.length;
  assertMessageCount(L, 'ProofInit');
  if (generators.length !== L + 1) invalid('ProofInit: need length(messages) + 1 generators');
  assertIndexes(disclosedIndexes, L, 'ProofInit: disclosed_indexes');
  messages.forEach((m, i) => assertScalar(m, `ProofInit: message ${i}`));
  const { A, e } = signature;
  if (A.is0()) invalid('ProofInit: A is the identity');
  assertNonZeroScalar(e, 'ProofInit: e');

  const undisclosedIndexes = complementIndexes(L, disclosedIndexes);
  const U = undisclosedIndexes.length;
  const rs = typeof randomScalars === 'function' ? randomScalars(5 + U) : [...randomScalars];
  if (rs.length !== 5 + U) invalid('ProofInit: need 5 + U random scalars');
  rs.forEach((x, i) => assertScalar(x, `ProofInit: random scalar ${i}`));
  const [r1, r2, eTilde, r1Tilde, r3Tilde] = rs;
  if (r1 === 0n || r2 === 0n) invalid('ProofInit: r1 or r2 is 0');
  const mTilde = new Map<number, bigint>(undisclosedIndexes.map((j, k) => [j, rs[5 + k]]));

  const domain = calculateDomain(PK, generators, header, apiId);
  const B = msmSecret([P1, ...generators], [1n, domain, ...messages]);
  const D = mulG1(B, r2);
  const Abar = mulG1(A, fr.mul(r1, r2));
  const Bbar = msmSecret([D, Abar], [r1, fr.neg(e)]);
  const T1 = msmSecret([Abar, D], [eTilde, r1Tilde]);
  const T2 = msmSecret(
    [D, ...undisclosedIndexes.map((j) => generators[j + 1])],
    [r3Tilde, ...undisclosedIndexes.map((j) => mTilde.get(j) as bigint)],
  );

  return {
    init: { Abar, Bbar, D, T1, T2, domain },
    L,
    disclosedIndexes: [...disclosedIndexes],
    disclosedMessages: disclosedIndexes.map((i) => messages[i]),
    undisclosedIndexes,
    mTilde,
    finished: false,
    secrets: {
      e, r1, r2, eTilde, r1Tilde, r3Tilde,
      undisclosedMessages: undisclosedIndexes.map((j) => messages[j]),
      mTilde,
    },
  };
}

/**
 * serialize(c_arr) of ProofChallengeCalculate (§3.7.5, steps 1–2, without ph):
 * c_arr = (R, i1, msg_i1, ..., iR, msg_iR, Abar, Bbar, D, T1, T2, domain).
 * Blind BBS appends its commitment array to these octets.
 */
export function challengeArrayOctets(
  init: ProofInitRes,
  disclosedIndexes: readonly number[],
  disclosedMessages: readonly bigint[],
): Uint8Array {
  if (disclosedIndexes.length !== disclosedMessages.length) invalid('ProofChallengeCalculate: disclosed indexes and messages differ in length');
  const arr: Serializable[] = [disclosedIndexes.length];
  disclosedIndexes.forEach((i, k) => arr.push(i, disclosedMessages[k]));
  arr.push(init.Abar, init.Bbar, init.D, init.T1, init.T2, init.domain);
  return serialize(arr);
}

/** ProofChallengeCalculate (§3.7.5). HALP puts its own transcript in `ph` (decision D2). */
export function proofChallengeCalculate(
  init: ProofInitRes,
  disclosedIndexes: readonly number[],
  disclosedMessages: readonly bigint[],
  ph: Uint8Array = EMPTY,
  apiId: Uint8Array | string = API_ID,
): bigint {
  const cOcts = concatBytes(challengeArrayOctets(init, disclosedIndexes, disclosedMessages), i2osp(ph.length, 8), ph);
  return hashToScalar(cOcts, hashToScalarDst(apiId));
}

/** ProofFinalize (§3.7.3). Single use: a second call on the same state throws (G-10). */
export function proofFinalize(state: ProofState, challenge: bigint): Uint8Array {
  if (state.finished) {
    throw new BbsError(
      'ProofFinalize: this proof state is already finished. Answering a second challenge with the same random scalars reveals the hidden messages and e (G-10); start again from proofInit.',
    );
  }
  assertNonZeroScalar(challenge, 'ProofFinalize: challenge');
  const s = state.secrets;
  const c = challenge;
  const r3 = fr.inv(s.r2);
  const eHat = fr.add(s.eTilde, fr.mul(s.e, c));
  const r1Hat = fr.sub(s.r1Tilde, fr.mul(s.r1, c));
  const r3Hat = fr.sub(s.r3Tilde, fr.mul(r3, c));
  const mHat = state.undisclosedIndexes.map((j, k) =>
    fr.add(s.mTilde.get(j) as bigint, fr.mul(s.undisclosedMessages[k], c)),
  );
  // Single use (G-10): mark finished and drop every secret.
  state.finished = true;
  s.e = s.r1 = s.r2 = s.eTilde = s.r1Tilde = s.r3Tilde = 0n;
  s.undisclosedMessages.fill(0n);
  for (const j of s.mTilde.keys()) s.mTilde.set(j, 0n);
  const { Abar, Bbar, D } = state.init;
  return proofToOctets({ Abar, Bbar, D, eHat, r1Hat, r3Hat, mHat, c });
}

/** ProofVerifyInit (§3.7.4). */
export function proofVerifyInit(
  PK: Uint8Array,
  proof: Proof,
  generators: readonly G1Point[],
  header: Uint8Array,
  disclosedMessages: readonly bigint[],
  disclosedIndexes: readonly number[],
  apiId: Uint8Array | string = API_ID,
): ProofInitRes {
  const U = proof.mHat.length;
  const R = disclosedIndexes.length;
  const L = R + U;
  if (disclosedMessages.length !== R) invalid('ProofVerifyInit: disclosed indexes and messages differ in length');
  assertIndexes(disclosedIndexes, L, 'ProofVerifyInit: disclosed_indexes');
  disclosedMessages.forEach((m, i) => assertScalar(m, `ProofVerifyInit: disclosed message ${i}`));
  if (generators.length !== L + 1) invalid('ProofVerifyInit: need L + 1 generators');
  const undisclosedIndexes = complementIndexes(L, disclosedIndexes);

  const domain = calculateDomain(PK, generators, header, apiId);
  const { Abar, Bbar, D, eHat, r1Hat, r3Hat, mHat, c } = proof;
  const T1 = msmPublic([Bbar, Abar, D], [c, eHat, r1Hat]);
  const Bv = msmPublic(
    [P1, generators[0], ...disclosedIndexes.map((i) => generators[i + 1])],
    [1n, domain, ...disclosedMessages],
  );
  const T2 = msmPublic([Bv, D, ...undisclosedIndexes.map((j) => generators[j + 1])], [c, r3Hat, ...mHat]);
  return { Abar, Bbar, D, T1, T2, domain };
}

// ─────────────────────────────────────────────────────────────────────────────
// Core proof operations (§3.6.3, §3.6.4)
// ─────────────────────────────────────────────────────────────────────────────

/** CoreProofGen (§3.6.3). */
export function coreProofGen(
  PK: Uint8Array,
  signature: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array,
  ph: Uint8Array,
  messages: readonly bigint[],
  disclosedIndexes: readonly number[],
  apiId: Uint8Array | string = API_ID,
  randomScalars: RandomScalarSource = calculateRandomScalars,
): Uint8Array {
  const sig = octetsToSignature(signature);
  const state = proofInit(PK, sig, generators, header, messages, disclosedIndexes, apiId, randomScalars);
  const c = proofChallengeCalculate(state.init, state.disclosedIndexes, state.disclosedMessages, ph, apiId);
  return proofFinalize(state, c);
}

/** CoreProofVerify (§3.6.4). */
export function coreProofVerify(
  PK: Uint8Array,
  proof: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array,
  ph: Uint8Array,
  disclosedMessages: readonly bigint[],
  disclosedIndexes: readonly number[],
  apiId: Uint8Array | string = API_ID,
): boolean {
  return failClosed(() => {
    const p = octetsToProof(proof);
    const W = octetsToPubkey(PK);
    const init = proofVerifyInit(PK, p, generators, header, disclosedMessages, disclosedIndexes, apiId);
    const c = proofChallengeCalculate(init, disclosedIndexes, disclosedMessages, ph, apiId);
    if (c !== p.c) return false;
    return proofPairingCheck(p.Abar, p.Bbar, W);
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// Proof interface (§3.5.3, §3.5.4)
// ─────────────────────────────────────────────────────────────────────────────

export interface ProofGenOptions {
  /** Tests only: the draft's mocked random scalars (§8.1). Leave unset in real use. */
  randomScalars?: RandomScalarSource;
}

/** ProofGen (§3.5.3). */
export function proofGen(
  PK: Uint8Array,
  signature: Uint8Array,
  header: Uint8Array,
  ph: Uint8Array,
  messages: readonly Uint8Array[],
  disclosedIndexes: readonly number[],
  opts: ProofGenOptions = {},
): Uint8Array {
  assertMessageCount(messages.length, 'ProofGen');
  const scalars = messagesToScalars(messages, API_ID);
  const generators = createGenerators(messages.length + 1, API_ID);
  return coreProofGen(PK, signature, generators, header, ph, scalars, disclosedIndexes, API_ID, opts.randomScalars);
}

/** ProofVerify (§3.5.4). */
export function proofVerify(
  PK: Uint8Array,
  proof: Uint8Array,
  header: Uint8Array,
  ph: Uint8Array,
  disclosedMessages: readonly Uint8Array[],
  disclosedIndexes: readonly number[],
): boolean {
  if (!(proof instanceof Uint8Array) || proof.length < PROOF_LEN_FLOOR) return false;
  const U = Math.floor((proof.length - PROOF_LEN_FLOOR) / OCTET_SCALAR_LENGTH);
  const R = disclosedIndexes.length;
  if (U + R > MAX_MESSAGES) return false;
  const scalars = messagesToScalars(disclosedMessages, API_ID);
  const generators = createGenerators(U + R + 1, API_ID);
  return coreProofVerify(PK, proof, generators, header, ph, scalars, disclosedIndexes, API_ID);
}
