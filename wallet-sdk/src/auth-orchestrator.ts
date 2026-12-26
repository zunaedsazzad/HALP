/**
 * auth-orchestrator.ts — HALP login: Leg A + Groth16 with a committed master secret (A1, 2026-12-26)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Two proofs under ONE Fiat–Shamir challenge, tied by ONE shared Schnorr response:
 *
 *   Leg A  — bbs-noble hidden-ms proof of the credential signature (ms = message 0, hidden)
 *   Leg B  — Groth16 over circuits/halp-auth.circom (template HalpAuth): pseudonym = Poseidon(ms, nonce, dh),
 *            nullifier = Poseidon(ms, dh); ms is a COMMITTED public input (groth16-committed.ts)
 *   D-link — D = ms·IC_ms + v·δ1, T_D = ρ_ms·IC_ms + ρ_v·δ1, z_v = ρ_v + c·v. ρ_ms is Leg A's nonce
 *            for ms, so Leg A's response ŝ_ms = ρ_ms + c·ms opens D:  ŝ_ms·IC_ms + z_v·δ1 = T_D + c·D.
 *
 *   transcript = lp("HALP_AUTH_V4") ‖ VK_SHA256_D1 (32 bytes) ‖ lp(purpose) ‖ lp(challengeId)
 *                ‖ challenge ‖ lp(issuer pk) ‖ domainHash ‖ revealed (index, value)…
 *                ‖ Leg A first-round commitments ‖ D ‖ T_D ‖ pseudonym ‖ nullifier ‖ sessionNonce
 *   c  = SHA-512(transcript) mod q                              (Leg A and the D-link)
 *   ch = SHA-256("HALP_SNARK_BIND_V2" ‖ transcript) mod q        (the circuit's public `challenge`)
 *
 * q is the BLS12-381 scalar field: the BBS+ message field, the circuit's field and the order of the
 * group D lives in, so ms is one value mod q everywhere. There is no second group, no Jubjub
 * commitment, no blinding factor and no range check on ms (Leg C and Num2Bits(129) are gone).
 *
 * G-5: the verifier's single-use challenge record is in the transcript, so Leg A, the D-link and
 * the Groth16 proof all answer ONE verifier challenge. The verifier rebuilds the five revealed
 * public inputs [pseudonym, nullifier, ch, domainHash, sessionNonce] from the package and its own
 * records; the client never sends public signals (and never sends ms, v, C or any nonce).
 * Security argument: docs/leg-c-checks.md §5; design: docs/leg-c-decision.md §4.3.
 */

import * as bbs from './bbs-noble';
import * as gc from './groth16-committed';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { FieldOperations } from './crypto-utils';

type G1Point = ReturnType<typeof bbs.curve.mulG1>;
type G2Point = ReturnType<typeof bbs.curve.mulG2>;
const Q = FieldOperations.FIELD_MODULUS;
if (Q !== bbs.ORDER || Q !== gc.Q) throw new Error('auth-orchestrator: field mismatch');
const modq = (x: bigint): bigint => ((x % Q) + Q) % Q;
const asGc = (P: G1Point): gc.G1Point => P as unknown as gc.G1Point;
const fromGc = (P: gc.G1Point): G1Point => P as unknown as G1Point;

// ── Login context ─────────────────────────────────────────────────────────────

/** What the login is for. Part of the transcript, so a login proof cannot be reused as a self-revocation and vice versa. */
export type AuthPurpose = 'login' | 'self-revoke';
const PURPOSE_TAG: Record<AuthPurpose, string> = { login: 'HALP_LOGIN', 'self-revoke': 'HALP_SELF_REVOKE' };

/**
 * The verifier's challenge record (G-5), as POST /auth/challenge returns it. The wallet proves
 * under it; the verifier recomputes the transcript from ITS OWN stored copy, never from the package.
 */
export interface LoginContext {
  challengeId: string;   // [A-Za-z0-9_.:-]{1,128}
  challenge: string;     // 64 lowercase hex, < q (BLS12-381 Fr, the SNARK's field)
  purpose: AuthPurpose;
}

/**
 * What a verifier expects for one login: its challenge record plus the hash of its own domain:
 * PoseidonHash.domainHash(VERIFIER_DOMAIN) for permanent IDs, PoseidonHash.contextHash(VERIFIER_DOMAIN,
 * the record's day) for daily IDs (PoseidonHash.scopeHash gives both).
 */
export interface LoginExpectation extends LoginContext {
  domainHash: bigint;
}

export class LoginContextError extends Error {
  constructor(message: string) {
    super(`login context: ${message}`);
    this.name = 'LoginContextError';
  }
}

/** Strict check of a context (prover and verifier both call it). Throws LoginContextError. */
export function validateLoginContext(ctx: unknown): LoginContext {
  const fail = (m: string): never => { throw new LoginContextError(m); };
  if (typeof ctx !== 'object' || ctx === null) fail('missing');
  const c = ctx as Record<string, unknown>;
  const field = (name: string): string => {
    const v = c[name];
    if (typeof v !== 'string' || !/^[0-9a-f]{64}$/.test(v)) fail(`${name} must be 64 lowercase hex characters`);
    if (BigInt('0x' + v) >= FieldOperations.FIELD_MODULUS) fail(`${name} must be below q (the BLS12-381 scalar field)`);
    return v as string;
  };
  if (typeof c.challengeId !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(c.challengeId)) fail('challengeId must match [A-Za-z0-9_.:-]{1,128}');
  if (c.purpose !== 'login' && c.purpose !== 'self-revoke') fail('purpose must be "login" or "self-revoke"');
  return { challengeId: c.challengeId as string, challenge: field('challenge'), purpose: c.purpose as AuthPurpose };
}

// ── Types ─────────────────────────────────────────────────────────────────────

export interface AuthProveInput {
  /** The verifier's challenge record this proof answers (G-5). Required. */
  context: LoginContext;
  /** The issuer key the credential was signed under; bound into the transcript. */
  issuerPk: G2Point;
  sig: bbs.Signature; // credential signature (deserialized)
  ms: bigint;         // = scalars[0]
  scalars: bigint[];  // full signed vector [ms, ...attrs]
  revealedIdx: number[]; // attribute indices to reveal (ms at 0 is never revealed)
  pseudonym: bigint;  // Poseidon(ms, sessionNonce, domainHash)
  nullifier: bigint;  // Poseidon(ms, domainHash)
  /**
   * What this login is for: loginTarget(...).contextHash (id-scope.ts). That is domainHash(domain) for
   * a permanent ID and contextHash(domain, day) for a daily one. P, Nf, the transcript and the circuit
   * all use this one value, so one login never shows both IDs.
   */
  domainHash: bigint;
  sessionNonce: bigint;
}

/**
 * What the wallet sends: PUBLIC fields only. Not in it, by construction: ms, v, ρ_v, Leg A's nonces,
 * the uncorrected Groth16 C (C − C' = v·G1 would reveal v, and then D − v·δ1 = ms·IC_ms is a static
 * tag of the holder) and snarkjs's publicSignals (which hold ms). Serialize with toWire().
 */
export interface AuthPackage {
  /** which verifier challenge this answers (the verifier looks up its own record by it) */
  challengeId: string;
  purpose: AuthPurpose;
  legA: bbs.HiddenProof;
  /** D-link: D = ms·IC_ms + v·δ1, T_D = ρ_ms·IC_ms + ρ_v·δ1, z_v = ρ_v + c·v */
  D: G1Point;
  TD: G1Point;
  zv: bigint;
  /** Groth16 proof with C' = C − v·G1 in place of C */
  A: G1Point;
  B: G2Point;
  Cp: G1Point;
  // public values bound into the transcript (64 lowercase hex, < q)
  pseudonym: string;
  nullifier: string;
  domainHash: string;
  sessionNonce: string;
  revealedScalars: Record<number, string>;
}

/**
 * Public inputs of circuits/halp-auth.circom (template HalpAuth), in order. Single source of truth:
 * verifier-service re-exports it. The last one, masterSecret, is committed (D) and never sent.
 */
export const PUBLIC_SIGNAL_ORDER = gc.PUBLIC_INPUT_ORDER;
export type PublicSignalName = (typeof PUBLIC_SIGNAL_ORDER)[number];
export const IDX_MS = gc.IDX_MS;

/** Wall-clock times of one proveAuth call, ms (for the benchmarks). */
export interface ProveTimings {
  /** Leg A + D-link (commit, transcript, responses, C') */
  legs: number;
  witness: number;
  groth16: number;
  /** groth16.verify of the fresh proof under the pinned vk (G-15) */
  selfCheck: number;
}

/** Wall-clock times of one verifyLogin call, ms. */
export interface VerifyTimings {
  /** context checks, transcript, Leg A and the D-link */
  legs: number;
  groth16: number;
}

// ── Transcript ────────────────────────────────────────────────────────────────

// 32-byte big-endian. All scalars here are reduced into [0, q) < 2^256.
const s32 = (x: bigint): Uint8Array => Uint8Array.from(Buffer.from(x.toString(16).padStart(64, '0'), 'hex'));
const utf8 = (x: string): Uint8Array => new TextEncoder().encode(x);
/** u32 big-endian length prefix, so variable-length fields cannot run into each other. */
const lp = (b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length, false);
  out.set(b, 4);
  return out;
};
const u32 = (n: number): Uint8Array => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
};

interface TranscriptFields {
  /** VK_SHA256_D1: fixes IC_ms, δ1 and every other base of the D-link and the Groth16 key */
  keyPin: string;
  ctx: LoginContext;
  issuerPk: G2Point;
  domainHash: bigint;
  revealed: Record<number, bigint>;
  legAcommits: G1Point[];
  D: G1Point;
  TD: G1Point;
  pseudonym: bigint;
  nullifier: bigint;
  sessionNonce: bigint;
}

/**
 * The Fiat–Shamir transcript (HALP_AUTH_V4; V3 carried Leg C's commitment instead of D, T_D). Every
 * field is fixed-length or length-prefixed.
 *
 * A daily login puts contextHash(domain, day) in the domainHash field; the label stays V4. The ID type
 * and the day are bound through that hash: another (type, domain, day) with the same value would be a
 * Poseidon collision, and then Nf itself would be the same too, so writing them out would stop nothing
 * more (docs/daily-ids.md §3).
 */
function authTranscript(t: TranscriptFields): Uint8Array {
  if (typeof t.keyPin !== 'string' || !/^[0-9a-f]{64}$/.test(t.keyPin)) throw new Error('authTranscript: the key pin (VK_SHA256_D1) is required');
  const parts: Uint8Array[] = [
    lp(utf8('HALP_AUTH_V4')),
    Uint8Array.from(Buffer.from(t.keyPin, 'hex')),
    lp(utf8(PURPOSE_TAG[t.ctx.purpose])),
    lp(utf8(t.ctx.challengeId)),
    s32(BigInt('0x' + t.ctx.challenge)),
    lp(t.issuerPk.toBytes(true)),
    s32(t.domainHash),
  ];
  const idx = Object.keys(t.revealed).map(Number).sort((a, b) => a - b);
  parts.push(u32(idx.length));
  for (const i of idx) parts.push(u32(i), s32(t.revealed[i]));
  for (const p of t.legAcommits) parts.push(p.toBytes(true));
  parts.push(t.D.toBytes(true), t.TD.toBytes(true), s32(t.pseudonym), s32(t.nullifier), s32(t.sessionNonce));
  let len = 0; for (const p of parts) len += p.length;
  const buf = new Uint8Array(len); let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf;
}

const big = (b: Uint8Array): bigint => BigInt('0x' + Buffer.from(b).toString('hex'));
/** c: 512 hash bits reduced mod q (bias < 2^-256). */
const fsChallengeOf = (transcript: Uint8Array): bigint => modq(big(sha512(transcript)));
/** ch: the circuit's public `challenge` (G-5). */
const snarkChallengeOf = (transcript: Uint8Array): bigint => big(sha256(Uint8Array.from([...utf8('HALP_SNARK_BIND_V2'), ...transcript]))) % Q;

// ── Prover (wallet) ───────────────────────────────────────────────────────────

const hexOf = (x: bigint): string => bbs.ser.scalarToHex(x);

/**
 * One login. `wallet` = groth16-committed.openCommittedProver(zkey, wasm, VK_SHA256_D1).
 *
 * v and ρ_v are drawn fresh (48 random bytes mod q) on every call and never reused: a retry is a
 * new call, with a new Leg A commitment and new v, ρ_v. (Two answers with one ρ_v reveal v, and
 * then D − v·δ1 = ms·IC_ms, a static tag; nonce-reuse-extraction.test.ts.)
 *
 * The witness and snarkjs's publicSignals hold ms; both are consumed and overwritten here, before
 * anything is returned. Errors from witness generation are replaced by a message without values.
 */
export async function proveAuth(input: AuthProveInput, wallet: gc.WalletProver, timings?: Partial<ProveTimings>): Promise<AuthPackage> {
  if (input.revealedIdx.includes(0)) throw new Error('proveAuth: ms (index 0) must stay hidden');
  const ctx = validateLoginContext(input.context); // G-5: no proof without a verifier challenge
  if (!input.issuerPk) throw new Error('proveAuth: issuerPk is required (it is bound into the transcript)');
  if (!wallet || !wallet.key || !wallet.prover || !wallet.wasm) throw new Error('proveAuth: open the proving key with openCommittedProver first');
  FieldOperations.assertMasterSecret(input.ms, 'proveAuth');
  if (input.scalars[0] !== input.ms) throw new Error('proveAuth: scalars[0] must be the master secret');
  const key = wallet.key;
  const t: ProveTimings = { legs: 0, witness: 0, groth16: 0, selfCheck: 0 };

  // 1. Leg A first round, and the D-link commitment. ρ_ms (Leg A's ms-nonce) is shared: that is the link.
  let t0 = performance.now();
  const a = bbs.proveHiddenCommit(input.sig, input.scalars, input.revealedIdx);
  let v = FieldOperations.randomScalar();
  let rhoV = FieldOperations.randomScalar();
  const D = fromGc(gc.mulG1(key.ICms, input.ms).add(gc.mulG1(key.delta1, v)));
  const TD = fromGc(gc.mulG1(key.ICms, a.rhoMs).add(gc.mulG1(key.delta1, rhoV)));

  // 2. One challenge over everything, including the verifier's challenge record and the key pin.
  const revealed: Record<number, bigint> = {};
  for (const i of input.revealedIdx) revealed[i] = bbs.ser.scalarFromHex(hexOf(input.scalars[i]));
  const transcript = authTranscript({
    keyPin: key.pinD1, ctx, issuerPk: input.issuerPk, domainHash: input.domainHash, revealed,
    legAcommits: a.commitments, D, TD,
    pseudonym: input.pseudonym, nullifier: input.nullifier, sessionNonce: input.sessionNonce,
  });
  const c = fsChallengeOf(transcript);
  const ch = snarkChallengeOf(transcript);

  // 3. Responses. Leg A's state answers exactly one challenge (G-10).
  const aFin = bbs.proveHiddenFinish(a.state, c);
  const zv = modq(rhoV + c * v);
  rhoV = 0n;
  t.legs = performance.now() - t0;

  // 4. Groth16 with ms as the committed public input.
  t0 = performance.now();
  const w: { type: 'mem'; data?: Uint8Array } = { type: 'mem' };
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const snarkjs = require('snarkjs');
  try {
    await snarkjs.wtns.calculate({
      pseudonym: input.pseudonym.toString(), nullifier: input.nullifier.toString(), challenge: ch.toString(),
      domainHash: input.domainHash.toString(), sessionNonce: input.sessionNonce.toString(),
      masterSecret: input.ms.toString(),
    }, wallet.wasm, w);
  } catch {
    w.data?.fill(0);
    throw new Error('proveAuth: witness generation failed (pseudonym, nullifier and master secret do not satisfy the circuit)');
  }
  t.witness = performance.now() - t0;
  let proof: any;
  let publicSignals: string[];
  try {
    const r = await wallet.prover.prove(w); // proves AND self-verifies under the pinned vk (G-15)
    proof = r.proof; publicSignals = r.publicSignals;
    t.groth16 = r.proveMs; t.selfCheck = r.selfVerifyMs;
  } finally {
    w.data?.fill(0);
  }
  // The proof is for exactly the values the verifier will rebuild; publicSignals[IDX_MS] is ms.
  const expect = [input.pseudonym, input.nullifier, ch, input.domainHash, input.sessionNonce];
  const sane = Array.isArray(publicSignals) && publicSignals.length === PUBLIC_SIGNAL_ORDER.length
    && expect.every((x, i) => publicSignals[i] === x.toString());
  publicSignals.fill('0');
  publicSignals.length = 0;
  if (!sane) throw new Error('proveAuth: the Groth16 public inputs do not match this login');

  t0 = performance.now();
  const C = gc.g1FromSnark(proof.pi_c);
  const Cp = fromGc(C.subtract(gc.mulG1(bbs.curve.G1.BASE as unknown as gc.G1Point, v)));
  v = 0n;
  const pkg: AuthPackage = {
    challengeId: ctx.challengeId,
    purpose: ctx.purpose,
    legA: aFin.proof,
    D, TD, zv,
    A: fromGc(gc.g1FromSnark(proof.pi_a)),
    B: gc.g2FromSnark(proof.pi_b) as unknown as G2Point,
    Cp,
    pseudonym: hexOf(input.pseudonym),
    nullifier: hexOf(input.nullifier),
    domainHash: hexOf(input.domainHash),
    sessionNonce: hexOf(input.sessionNonce),
    revealedScalars: Object.fromEntries(input.revealedIdx.map((i) => [i, hexOf(input.scalars[i])])),
  };
  t.legs += performance.now() - t0;
  if (timings) Object.assign(timings, t);
  return pkg;
}

// ── Public recomputation ──────────────────────────────────────────────────────

/** Recompute the transcript of a package under the verifier's OWN context, pinned issuer key and key pin. */
function transcriptOf(pk: G2Point, pkg: AuthPackage, ctx: LoginContext, keyPin: string): Uint8Array {
  const revealed: Record<number, bigint> = {};
  for (const [k, v] of Object.entries(pkg.revealedScalars)) revealed[Number(k)] = bbs.ser.scalarFromHex(v);
  return authTranscript({
    keyPin, ctx, issuerPk: pk, domainHash: bbs.ser.scalarFromHex(pkg.domainHash), revealed,
    legAcommits: [pkg.legA.Aprime, pkg.legA.Abar, pkg.legA.d, pkg.legA.C1, pkg.legA.C2],
    D: pkg.D, TD: pkg.TD,
    pseudonym: bbs.ser.scalarFromHex(pkg.pseudonym), nullifier: bbs.ser.scalarFromHex(pkg.nullifier),
    sessionNonce: bbs.ser.scalarFromHex(pkg.sessionNonce),
  });
}

/** The Fiat–Shamir challenge c of a package under a context (public: anyone can recompute it). */
export function fiatShamirChallenge(pk: G2Point, pkg: AuthPackage, ctx: LoginContext, key: gc.CommittedKey): bigint {
  return fsChallengeOf(transcriptOf(pk, pkg, validateLoginContext(ctx), key.pinD1));
}

/**
 * The circuit's `challenge` input (G-5): SHA-256("HALP_SNARK_BIND_V2" ‖ transcript) mod q. It binds
 * the Groth16 proof to the verifier's challenge and to this session's Leg A and D-link.
 */
export function snarkChallenge(pk: G2Point, pkg: AuthPackage, ctx: LoginContext, key: gc.CommittedKey): bigint {
  return snarkChallengeOf(transcriptOf(pk, pkg, validateLoginContext(ctx), key.pinD1));
}

/** The five public inputs a verifier rebuilds for a package, in PUBLIC_SIGNAL_ORDER without masterSecret. */
export function revealedPublics(pk: G2Point, pkg: AuthPackage, ctx: LoginContext, key: gc.CommittedKey): bigint[] {
  const h = (x: string) => BigInt('0x' + x);
  return [h(pkg.pseudonym), h(pkg.nullifier), snarkChallenge(pk, pkg, ctx, key), h(pkg.domainHash), h(pkg.sessionNonce)];
}

// ── Wire format (G-6) ─────────────────────────────────────────────────────────

/** JSON-safe wire form of an AuthPackage. Built from an explicit field list; nothing else is sent. */
export interface AuthPackageWire {
  v: 2;
  challengeId: string;
  purpose: AuthPurpose;
  legA: {
    Aprime: string; Abar: string; d: string; C1: string; C2: string; // compressed G1, hex
    eHat: string; r2Hat: string; r3Hat: string; sHat: string;        // scalars, 64 hex
    mHat: Record<string, string>;
    revealedIdx: number[];
    L: number;
  };
  D: string;   // compressed G1 (96 hex)
  TD: string;  // compressed G1
  zv: string;  // scalar (64 hex)
  A: string;   // compressed G1
  B: string;   // compressed G2 (192 hex)
  Cp: string;  // compressed G1: C' = C − v·G1
  pseudonym: string;
  nullifier: string;
  domainHash: string;
  sessionNonce: string;
  revealedScalars: Record<string, string>;
}

const WIRE_KEYS = ['v', 'challengeId', 'purpose', 'legA', 'D', 'TD', 'zv', 'A', 'B', 'Cp', 'pseudonym', 'nullifier', 'domainHash', 'sessionNonce', 'revealedScalars'];
const WIRE_LEGA_KEYS = ['Aprime', 'Abar', 'd', 'C1', 'C2', 'eHat', 'r2Hat', 'r3Hat', 'sHat', 'mHat', 'revealedIdx', 'L'];

/** Serialize for sending to a verifier. Explicit field list: prover secrets cannot leak through it. */
export function toWire(pkg: AuthPackage): AuthPackageWire {
  const a = pkg.legA;
  const mHat: Record<string, string> = {};
  for (const [k, v] of Object.entries(a.mHat)) mHat[String(k)] = hexOf(v);
  const revealedScalars: Record<string, string> = {};
  for (const [k, v] of Object.entries(pkg.revealedScalars)) revealedScalars[String(k)] = v;
  return {
    v: 2,
    challengeId: pkg.challengeId,
    purpose: pkg.purpose,
    legA: {
      Aprime: bbs.ser.g1ToHex(a.Aprime), Abar: bbs.ser.g1ToHex(a.Abar), d: bbs.ser.g1ToHex(a.d),
      C1: bbs.ser.g1ToHex(a.C1), C2: bbs.ser.g1ToHex(a.C2),
      eHat: hexOf(a.eHat), r2Hat: hexOf(a.r2Hat), r3Hat: hexOf(a.r3Hat), sHat: hexOf(a.sHat),
      mHat, revealedIdx: [...a.revealedIdx], L: a.L,
    },
    D: bbs.ser.g1ToHex(pkg.D), TD: bbs.ser.g1ToHex(pkg.TD), zv: hexOf(pkg.zv),
    A: bbs.ser.g1ToHex(pkg.A), B: bbs.ser.g2ToHex(pkg.B), Cp: bbs.ser.g1ToHex(pkg.Cp),
    pseudonym: pkg.pseudonym, nullifier: pkg.nullifier,
    domainHash: pkg.domainHash, sessionNonce: pkg.sessionNonce,
    revealedScalars,
  };
}

export class WireFormatError extends Error {
  constructor(message: string) {
    super(`AuthPackage wire format: ${message}`);
    this.name = 'WireFormatError';
  }
}

/**
 * Strict parser for an untrusted wire package (verifier side). Exactly the expected keys (an extra
 * key such as `publicSignals`, `masterSecret` or `C` is rejected), version 2, 64-hex scalars below q,
 * valid compressed points of the prime-order subgroups.
 */
export function parseAuthPackage(input: unknown): AuthPackage {
  const fail = (m: string): never => { throw new WireFormatError(m); };
  const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
  const exactKeys = (o: Record<string, unknown>, keys: string[], where: string) => {
    const got = Object.keys(o).sort().join(',');
    if (got !== [...keys].sort().join(',')) fail(`${where} must have exactly [${keys.join(', ')}], got [${Object.keys(o).join(', ')}]`);
  };
  const hex64 = (x: unknown, where: string): string => {
    if (typeof x !== 'string' || !/^[0-9a-f]{64}$/.test(x)) fail(`${where} must be 64 lowercase hex characters`);
    return x as string;
  };
  const scalar = (x: unknown, where: string): bigint => {
    const v = BigInt('0x' + hex64(x, where));
    if (v >= Q) fail(`${where} is not below the scalar field order`);
    return v;
  };
  /** A field element kept as hex: below q, so it has one spelling (the ban list compares nullifiers). */
  const fieldHex = (x: unknown, where: string): string => { scalar(x, where); return x as string; };
  const point = (x: unknown, where: string): G1Point => {
    if (typeof x !== 'string' || !/^[0-9a-f]{96}$/.test(x)) fail(`${where} must be a 48-byte compressed G1 point (96 hex)`);
    try {
      const P = bbs.ser.g1FromHex(x as string);
      P.assertValidity();
      return P;
    } catch { return fail(`${where} is not a valid G1 point`); }
  };
  const point2 = (x: unknown, where: string): G2Point => {
    if (typeof x !== 'string' || !/^[0-9a-f]{192}$/.test(x)) fail(`${where} must be a 96-byte compressed G2 point (192 hex)`);
    try {
      const P = bbs.ser.g2FromHex(x as string);
      P.assertValidity();
      return P;
    } catch { return fail(`${where} is not a valid G2 point`); }
  };
  const index = (x: unknown, where: string): number => {
    const n = typeof x === 'string' && /^(0|[1-9][0-9]{0,3})$/.test(x) ? Number(x) : x;
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 4096) fail(`${where} must be a small non-negative integer`);
    return n as number;
  };

  if (!isObj(input)) fail('not an object');
  const w = input as Record<string, unknown>;
  exactKeys(w, WIRE_KEYS, 'package');
  if (w.v !== 2) fail('unsupported version (this verifier accepts v2: Leg A + committed-input Groth16)');
  if (typeof w.challengeId !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(w.challengeId)) fail('challengeId must match [A-Za-z0-9_.:-]{1,128}');
  if (w.purpose !== 'login' && w.purpose !== 'self-revoke') fail('purpose must be "login" or "self-revoke"');
  if (!isObj(w.legA)) fail('legA must be an object');
  const a = w.legA as Record<string, unknown>;
  exactKeys(a, WIRE_LEGA_KEYS, 'legA');
  const L = index(a.L, 'legA.L');
  if (!Array.isArray(a.revealedIdx)) fail('legA.revealedIdx must be an array');
  const revealedIdx = (a.revealedIdx as unknown[]).map((x, i) => index(x, `legA.revealedIdx[${i}]`));
  if (new Set(revealedIdx).size !== revealedIdx.length || revealedIdx.some((i) => i === 0 || i >= L)) {
    fail('legA.revealedIdx must be distinct indices in [1, L) (index 0 is ms and never revealed)');
  }
  if (!isObj(a.mHat)) fail('legA.mHat must be an object');
  const mHat: Record<number, bigint> = {};
  for (const [k, v] of Object.entries(a.mHat as Record<string, unknown>)) mHat[index(k, 'legA.mHat key')] = scalar(v, `legA.mHat[${k}]`);
  const hidden = [...Array(L).keys()].filter((i) => !revealedIdx.includes(i));
  if (Object.keys(mHat).map(Number).sort((x, y) => x - y).join(',') !== hidden.join(',')) fail('legA.mHat must cover exactly the hidden indices');
  if (!isObj(w.revealedScalars)) fail('revealedScalars must be an object');
  const revealedScalars: Record<number, string> = {};
  for (const [k, v] of Object.entries(w.revealedScalars as Record<string, unknown>)) {
    revealedScalars[index(k, 'revealedScalars key')] = hexOf(scalar(v, `revealedScalars[${k}]`));
  }
  if (Object.keys(revealedScalars).map(Number).sort((x, y) => x - y).join(',') !== [...revealedIdx].sort((x, y) => x - y).join(',')) {
    fail('revealedScalars must cover exactly legA.revealedIdx');
  }
  return {
    challengeId: w.challengeId as string,
    purpose: w.purpose as AuthPurpose,
    legA: {
      Aprime: point(a.Aprime, 'legA.Aprime'), Abar: point(a.Abar, 'legA.Abar'), d: point(a.d, 'legA.d'),
      C1: point(a.C1, 'legA.C1'), C2: point(a.C2, 'legA.C2'),
      eHat: scalar(a.eHat, 'legA.eHat'), r2Hat: scalar(a.r2Hat, 'legA.r2Hat'),
      r3Hat: scalar(a.r3Hat, 'legA.r3Hat'), sHat: scalar(a.sHat, 'legA.sHat'),
      mHat, revealedIdx, L,
    },
    D: point(w.D, 'D'), TD: point(w.TD, 'TD'), zv: scalar(w.zv, 'zv'),
    A: point(w.A, 'A'), B: point2(w.B, 'B'), Cp: point(w.Cp, 'Cp'),
    pseudonym: fieldHex(w.pseudonym, 'pseudonym'), nullifier: fieldHex(w.nullifier, 'nullifier'),
    domainHash: fieldHex(w.domainHash, 'domainHash'), sessionNonce: fieldHex(w.sessionNonce, 'sessionNonce'),
    revealedScalars,
  };
}

/**
 * Size of a login in a compact binary encoding: points compressed, scalars 32 bytes, index lists and
 * strings not counted (the convention of bench-nym.mjs). Leg A + Groth16 (A, B, C') + D-link (D, T_D,
 * z_v) + the five public values the verifier needs (P, Nf, dh, nonce, and ch, which it recomputes
 * but which is counted, as in the earlier measurements).
 */
export function binarySize(wire: AuthPackageWire): { legA: number; groth16: number; link: number; publics: number; total: number } {
  const hidden = Object.keys(wire.legA.mHat).length;
  const legA = 5 * 48 + 4 * 32 + hidden * 32;
  const groth16 = 48 + 96 + 48;
  const link = 48 + 48 + 32;
  const publics = 5 * 32;
  return { legA, groth16, link, publics, total: legA + groth16 + link + publics };
}

// ── Verifier ──────────────────────────────────────────────────────────────────

export interface AuthVerifyResult {
  ok: boolean;
  reason?: string;
  /** on success: the package's nullifier (64 hex, < q), the value the ban list is keyed by */
  nullifier?: string;
}

/**
 * Everything a verifier checks for a login EXCEPT the ban lookup (Nf not in this domain's ban list),
 * which stays with the caller: the circuit does not check bans, so a caller that skips the lookup
 * accepts banned holders. `pkg` must come from parseAuthPackage (points validated).
 *
 *   1. context: the package answers the verifier's OWN challenge record, for its purpose;
 *   2. domain (G-11): the package's domainHash is `expected.domainHash` = Poseidon(VERIFIER_DOMAIN), or
 *      contextHash(VERIFIER_DOMAIN, day of the challenge record) for a daily login;
 *   3. transcript, c and ch recomputed from the package, the verifier's record, the PINNED issuer
 *      key `pk` and the key pin VK_SHA256_D1;
 *   4. Leg A under c → ŝ_ms;
 *   5. D-link:  ŝ_ms·IC_ms + z_v·δ1 = T_D + c·D;
 *   6. Groth16 with the committed input D, for publics [P, Nf, ch, dh, nonce] that the verifier
 *      rebuilt itself (groth16-committed.groth16VerifyCommitted).
 *
 * `expected` is the verifier's OWN challenge record (consumed before calling this) plus
 * Poseidon(VERIFIER_DOMAIN); `key` = groth16-committed.loadVerifierKey(vkD1, VK_SHA256_D1). Nothing
 * in either may come from the request.
 */
export async function verifyLogin(
  pk: G2Point,
  pkg: AuthPackage,
  expected: LoginExpectation,
  key: gc.CommittedKey,
  timings?: Partial<VerifyTimings>,
): Promise<AuthVerifyResult> {
  const fail = (reason: string): AuthVerifyResult => ({ ok: false, reason });
  let t0 = performance.now();
  if (!expected || typeof expected.domainHash !== 'bigint') return fail('context');
  let ctx: LoginContext;
  try {
    ctx = validateLoginContext(expected);
  } catch {
    return fail('context');
  }
  if (!key || typeof key.pinD1 !== 'string' || !key.ICms || !key.delta1) return fail('key');
  if (pkg.challengeId !== ctx.challengeId) return fail('context');
  if (pkg.purpose !== ctx.purpose) return fail('purpose');
  if (BigInt('0x' + pkg.domainHash) !== expected.domainHash) return fail('domain');
  if (pkg.legA.revealedIdx.includes(0)) return fail('ms-revealed');

  let transcript: Uint8Array;
  try {
    transcript = transcriptOf(pk, pkg, ctx, key.pinD1);
  } catch {
    return fail('package');
  }
  const c = fsChallengeOf(transcript);
  const ch = snarkChallengeOf(transcript);

  const revealed: Record<number, bigint> = {};
  for (const [k, v] of Object.entries(pkg.revealedScalars)) revealed[Number(k)] = bbs.ser.scalarFromHex(v);
  let vh: { ok: boolean; sMs?: bigint };
  try {
    vh = bbs.verifyHidden(pk, pkg.legA, revealed, c);
  } catch {
    return fail('legA');
  }
  if (!vh.ok || vh.sMs === undefined) return fail('legA');

  // The D-link: Leg A's response for ms opens D together with z_v.
  const lhs = gc.mulG1(key.ICms, vh.sMs).add(gc.mulG1(key.delta1, pkg.zv));
  const rhs = asGc(pkg.TD).add(gc.mulG1(asGc(pkg.D), c));
  if (!lhs.equals(rhs)) return fail('link-D');
  if (timings) timings.legs = performance.now() - t0;

  t0 = performance.now();
  const h = (x: string) => BigInt('0x' + x);
  let ok = false;
  try {
    ok = await gc.groth16VerifyCommitted(
      key, [h(pkg.pseudonym), h(pkg.nullifier), ch, h(pkg.domainHash), h(pkg.sessionNonce)],
      asGc(pkg.D), asGc(pkg.A), pkg.B as unknown as gc.G2Point, asGc(pkg.Cp),
    );
  } catch {
    ok = false;
  }
  if (timings) timings.groth16 = performance.now() - t0;
  if (!ok) return fail('groth16');
  return { ok: true, nullifier: pkg.nullifier };
}

/** Transcript helpers for tests that build adversarial packages (test/lib/adversary.cjs). Public computations only. */
export const _internals = { authTranscript, fsChallengeOf, snarkChallengeOf };
