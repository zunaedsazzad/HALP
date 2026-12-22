/**
 * auth-orchestrator.ts — HALP Option 1 authentication-time binding (Stage 4)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Ties the three legs together under ONE Fiat–Shamir challenge (design §3.5):
 *
 *   Leg A — bbs-noble hidden-ms proof of the credential signature (hides ms)
 *   Leg B — Groth16 SNARK: opens C_bj and derives pseudonym/nullifier (EXISTING circuit)
 *   Leg C — cross-group equality: proves Leg A's ms == Leg B's C_bj ms
 *
 *   c = H( "HALP_AUTH_V2" ‖ purpose ‖ challengeId ‖ verifier challenge ‖ registryRoot
 *          ‖ issuer pk ‖ domainHash ‖ revealed (index, value)… ‖ legA first-round commitments
 *          ‖ legC commit bytes ‖ pseudonym ‖ nullifier ‖ sessionNonce ) mod ℓ
 *
 *   G-5: the verifier's single-use challenge (and everything it issued with it) is inside c,
 *   and the SNARK's public `challenge` = SHA256("HALP_SNARK_BIND_V1" ‖ same transcript)
 *   mod q (the BLS12-381 scalar field, which is also the SNARK's field since the 2026-12 port off
 *   BN254), so Legs A, B and C are all bound to ONE verifier challenge. A captured login
 *   cannot be replayed under another challenge, to another verifier, or for another purpose.
 *
 * This module owns Legs A + C and the shared challenge, and surfaces (C_bj, r) so
 * the caller can drive the existing SNARK (Leg B) with commitmentX/Y = C_bj and
 * blindingFactor = r. The verifier here checks A + C + the shared challenge and the
 * C_bj↔SNARK-public-input consistency; the Groth16 verification itself stays in the
 * existing verifier service.
 *
 * Leg C has two interchangeable backends, selected per call by `LegCConfig`:
 *
 *   'bounded' (default) — crossgroup-bounded.ts. One sigma protocol with a
 *                         range-checked response, given ms < 2^t. ~12 ms / 844 B.
 *   'bits'              — crossgroup-eq-bits.ts. The original Chase–Ganesh–Mohassel
 *                         bit decomposition, kept as the measured baseline for the
 *                         evaluation. ~13.7 s / 97.8 KiB. Requires `await bits.init()`
 *                         before use.
 *
 * The two are wire-incompatible by construction, and the choice is verifier policy:
 * `verifyAuth` uses its own config, never anything read off the proof.
 */

import * as bbs from './bbs-noble';
import * as bounded from './crossgroup-bounded';
import * as bits from './crossgroup-eq-bits';
import { sha256 } from '@noble/hashes/sha2.js';
import { FieldOperations } from './crypto-utils';

const cL = bounded._internals.cL;

type G1Point = ReturnType<typeof bbs.curve.mulG1>;

// ── Leg C backend selection ───────────────────────────────────────────────────

export type LegCConfig =
  | { kind: 'bounded'; params?: bounded.CGParams }
  | { kind: 'bits'; nbits?: number };

export const LEGC_DEFAULT: LegCConfig = { kind: 'bounded' };

// Re-exported so callers can name a parameter set without importing the Leg C module.
export const PARAMS_DEFAULT_CG = bounded.PARAMS_DEFAULT;
export const PARAMS_BALANCED_CG = bounded.PARAMS_BALANCED;
export const PARAMS_CONSERVATIVE_CG = bounded.PARAMS_CONSERVATIVE;

export type LegCProof = bounded.CrossGroupProof | bits.CrossGroupProof;

/** Uniform view over the two Leg C implementations. */
interface LegCBackend {
  proveCommit(ms: bigint, rhoMs: bigint): { commitBytes: Uint8Array; state: unknown; Cbj: { x: bigint; y: bigint }; r: bigint };
  proveFinish(state: unknown, c: bigint, sMs: bigint): LegCProof;
  verify(proof: LegCProof, c: bigint, sMs: bigint): boolean;
  transcriptFromProof(proof: LegCProof): Uint8Array;
}

function legCBackend(cfg: LegCConfig): LegCBackend {
  if (cfg.kind === 'bounded') {
    const p = cfg.params ?? bounded.PARAMS_DEFAULT;
    return {
      proveCommit: (ms, rhoMs) => bounded.proveCommit(ms, rhoMs, p),
      proveFinish: (st, c, sMs) => bounded.proveFinish(st as never, c, sMs),
      verify: (pf, c, sMs) => bounded.verifyCrossGroup(pf as bounded.CrossGroupProof, c, sMs, p),
      transcriptFromProof: (pf) => bounded.transcriptFromProof(pf as bounded.CrossGroupProof, p),
    };
  }
  const nbits = cfg.nbits ?? bits.NBITS;
  return {
    proveCommit: (ms, rhoMs) => bits.proveCommit(ms, rhoMs, nbits),
    proveFinish: (st, c, sMs) => bits.proveFinish(st as never, c, sMs),
    verify: (pf, c, sMs) => {
      const p = pf as bits.CrossGroupProof;
      // The bits backend derives nbits from the proof, so pin it to policy here.
      if (p.bits.length !== nbits) return false;
      return bits.verifyCrossGroup(p, c, sMs);
    },
    transcriptFromProof: (pf) => bits.transcriptFromProof(pf as bits.CrossGroupProof),
  };
}

// ── Wire types ────────────────────────────────────────────────────────────────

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
  registryRoot: string;  // 64 lowercase hex, < q (the root the non-membership proof is against)
  purpose: AuthPurpose;
}

/** What a verifier expects for one login: its challenge record plus Poseidon(VERIFIER_DOMAIN). */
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
  return { challengeId: c.challengeId as string, challenge: field('challenge'), registryRoot: field('registryRoot'), purpose: c.purpose as AuthPurpose };
}

export interface AuthProveInput {
  /** The verifier's challenge record this proof answers (G-5). Required. */
  context: LoginContext;
  /** The issuer key the credential was signed under; bound into the transcript. */
  issuerPk: ReturnType<typeof bbs.ser.g2FromHex>;
  sig: bbs.Signature; // credential signature (deserialized)
  ms: bigint;
  scalars: bigint[]; // full signed vector [ms, ...attrs]
  revealedIdx: number[]; // attribute indices to reveal (ms at 0 is never revealed)
  pseudonym: bigint; // Poseidon(ms, sessionNonce, domainHash) — computed by caller (SNARK public)
  nullifier: bigint; // Poseidon(ms, domainHash)
  domainHash: bigint;
  sessionNonce: bigint;
  /** Leg C backend + parameters. Defaults to the bounded proof at PARAMS_DEFAULT. */
  legC?: LegCConfig;
}

/**
 * What the wallet sends (G-6: PUBLIC fields only). The C_bj blinding `r` is NOT a field:
 * with it, C_bj − r·H_bj = ms·G_bj is a static per-holder tag that links every login.
 * `r` stays in a module-private WeakMap keyed by the object proveAuth returned, and only
 * snarkLegBInputs(pkg) reads it. Serialize with toWire(), parse with parseAuthPackage().
 */
export interface AuthPackage {
  /** which verifier challenge this answers (the verifier looks up its own record by it) */
  challengeId: string;
  purpose: AuthPurpose;
  legA: bbs.HiddenProof;
  legC: LegCProof;
  // SNARK (Leg B) public commitment = C_bj
  commitmentX: string;
  commitmentY: string;
  // public values bound into the challenge
  pseudonym: string;
  nullifier: string;
  domainHash: string;
  sessionNonce: string;
  revealedScalars: Record<number, string>;
}

export interface SnarkLegBInputs {
  commitmentX: string;
  commitmentY: string;
  blindingFactor: string;
  pseudonym: string;
  nullifier: string;
  /** PUBLIC circuit input (index 6) since G-11; the verifier pins it to its own domain. */
  domainHash: string;
  sessionNonce: string;
  /** Value for the circuit's `challenge` input: SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod q, hex (G-5). */
  challenge: string;
  /** Value for the circuit's `registryRoot` input: the root in the verifier's challenge (G-5). */
  registryRoot: string;
}

/**
 * Public-signal order of circuits/halp-auth.circom (HalpAuth(20,129)). Single source of
 * truth: verifier-service re-exports it. Index 6 was `bbsFingerprint` before G-11.
 */
export const PUBLIC_SIGNAL_ORDER = [
  'pseudonym',
  'nullifier',
  'commitmentX',
  'commitmentY',
  'registryRoot',
  'challenge',
  'domainHash',
  'sessionNonce',
] as const;
export type PublicSignalName = (typeof PUBLIC_SIGNAL_ORDER)[number];
const SIG = Object.fromEntries(PUBLIC_SIGNAL_ORDER.map((n, i) => [n, i])) as Record<PublicSignalName, number>;

// ── Challenge ─────────────────────────────────────────────────────────────────

const g1b = (p: G1Point): Uint8Array => p.toBytes(true);
// 32-byte big-endian. All scalars here are reduced into [0, r_BLS) < 2^256.
const s32 = (x: bigint): Uint8Array => Uint8Array.from(Buffer.from(x.toString(16).padStart(64, '0'), 'hex'));

const utf8 = (x: string): Uint8Array => new TextEncoder().encode(x);
/** u32 big-endian length prefix, so variable-length fields cannot run into each other. */
const lp = (b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length, false);
  out.set(b, 4);
  return out;
};

interface TranscriptFields {
  ctx: LoginContext;
  issuerPk: ReturnType<typeof bbs.ser.g2FromHex>;
  domainHash: bigint;
  revealed: Record<number, bigint>;
  legAcommits: G1Point[];
  legCBytes: Uint8Array;
  pseudonym: bigint;
  nullifier: bigint;
  sessionNonce: bigint;
}

/** The Fiat–Shamir transcript (HALP_AUTH_V2). Every field is fixed-length or length-prefixed. */
function authTranscript(t: TranscriptFields): Uint8Array {
  const parts: Uint8Array[] = [
    lp(utf8('HALP_AUTH_V2')),
    lp(utf8(PURPOSE_TAG[t.ctx.purpose])),
    lp(utf8(t.ctx.challengeId)),
    s32(BigInt('0x' + t.ctx.challenge)),
    s32(BigInt('0x' + t.ctx.registryRoot)),
    lp((t.issuerPk as unknown as { toBytes(c: boolean): Uint8Array }).toBytes(true)),
    s32(t.domainHash),
  ];
  const idx = Object.keys(t.revealed).map(Number).sort((a, b) => a - b);
  const count = new Uint8Array(4); new DataView(count.buffer).setUint32(0, idx.length, false);
  parts.push(count);
  for (const i of idx) {
    const ib = new Uint8Array(4); new DataView(ib.buffer).setUint32(0, i, false);
    parts.push(ib, s32(t.revealed[i]));
  }
  for (const p of t.legAcommits) parts.push(g1b(p));
  parts.push(lp(t.legCBytes), s32(t.pseudonym), s32(t.nullifier), s32(t.sessionNonce));
  let len = 0; for (const p of parts) len += p.length;
  const buf = new Uint8Array(len); let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return buf;
}

const fsChallengeOf = (transcript: Uint8Array): bigint => cL(BigInt('0x' + Buffer.from(sha256(transcript)).toString('hex')));
const snarkChallengeOf = (transcript: Uint8Array): bigint =>
  BigInt('0x' + Buffer.from(sha256(Uint8Array.from([...utf8('HALP_SNARK_BIND_V1'), ...transcript]))).toString('hex')) % FieldOperations.FIELD_MODULUS;

// ── Prover (wallet) ───────────────────────────────────────────────────────────

/** Prover-only secrets per package (G-6). Never enumerable, never serialized. */
const proverSecrets = new WeakMap<AuthPackage, { r: bigint; snarkChallenge: bigint; registryRoot: string }>();

export function proveAuth(input: AuthProveInput): AuthPackage {
  const legC = legCBackend(input.legC ?? LEGC_DEFAULT);
  if (input.revealedIdx.includes(0)) throw new Error('proveAuth: ms (index 0) must stay hidden');
  const ctx = validateLoginContext(input.context); // G-5: no proof without a verifier challenge
  if (!input.issuerPk) throw new Error('proveAuth: issuerPk is required (it is bound into the transcript)');

  // Phase 1: first-round commitments for Legs A and C (C shares Leg A's ms-nonce).
  const a = bbs.proveHiddenCommit(input.sig, input.scalars, input.revealedIdx);
  const cC = legC.proveCommit(input.ms, a.rhoMs);

  // Single challenge over everything, including the verifier's challenge record.
  const revealed: Record<number, bigint> = {};
  for (const i of input.revealedIdx) revealed[i] = bbs.ser.scalarFromHex(bbs.ser.scalarToHex(input.scalars[i]));
  const transcript = authTranscript({
    ctx, issuerPk: input.issuerPk, domainHash: input.domainHash, revealed,
    legAcommits: a.commitments, legCBytes: cC.commitBytes,
    pseudonym: input.pseudonym, nullifier: input.nullifier, sessionNonce: input.sessionNonce,
  });
  const c = fsChallengeOf(transcript);

  // Phase 2: responses. Leg C reuses Leg A's sMs for link ①.
  const aFin = bbs.proveHiddenFinish(a.state, c);
  const cFin = legC.proveFinish(cC.state, c, aFin.sMs);

  const revealedScalars: Record<number, string> = {};
  for (const i of input.revealedIdx) revealedScalars[i] = bbs.ser.scalarToHex(input.scalars[i]);

  const pkg: AuthPackage = {
    challengeId: ctx.challengeId,
    purpose: ctx.purpose,
    legA: aFin.proof,
    legC: cFin,
    commitmentX: cC.Cbj.x.toString(16).padStart(64, '0'),
    commitmentY: cC.Cbj.y.toString(16).padStart(64, '0'),
    pseudonym: bbs.ser.scalarToHex(input.pseudonym),
    nullifier: bbs.ser.scalarToHex(input.nullifier),
    domainHash: bbs.ser.scalarToHex(input.domainHash),
    sessionNonce: bbs.ser.scalarToHex(input.sessionNonce),
    revealedScalars,
  };
  proverSecrets.set(pkg, { r: cC.r, snarkChallenge: snarkChallengeOf(transcript), registryRoot: ctx.registryRoot });
  return pkg;
}

/** Recompute the transcript of a package under the verifier's OWN context and pinned issuer key. */
function transcriptOf(
  pk: ReturnType<typeof bbs.ser.g2FromHex>,
  pkg: AuthPackage,
  ctx: LoginContext,
  legCConfig: LegCConfig,
): Uint8Array {
  const revealed: Record<number, bigint> = {};
  for (const [k, v] of Object.entries(pkg.revealedScalars)) revealed[Number(k)] = bbs.ser.scalarFromHex(v);
  return authTranscript({
    ctx, issuerPk: pk, domainHash: bbs.ser.scalarFromHex(pkg.domainHash), revealed,
    legAcommits: [pkg.legA.Aprime, pkg.legA.Abar, pkg.legA.d, pkg.legA.C1, pkg.legA.C2],
    legCBytes: legCBackend(legCConfig).transcriptFromProof(pkg.legC),
    pseudonym: bbs.ser.scalarFromHex(pkg.pseudonym), nullifier: bbs.ser.scalarFromHex(pkg.nullifier),
    sessionNonce: bbs.ser.scalarFromHex(pkg.sessionNonce),
  });
}

/** The Fiat–Shamir challenge c of a package under a context (public: anyone can recompute it). */
export function fiatShamirChallenge(
  pk: ReturnType<typeof bbs.ser.g2FromHex>, pkg: AuthPackage, ctx: LoginContext, legCConfig: LegCConfig = LEGC_DEFAULT,
): bigint {
  return fsChallengeOf(transcriptOf(pk, pkg, validateLoginContext(ctx), legCConfig));
}

/**
 * The SNARK's `challenge` input (G-5): SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod q.
 * It binds Leg B to the verifier's challenge and to this session's Legs A and C. The verifier
 * recomputes it from its own challenge record.
 */
export function snarkChallenge(
  pk: ReturnType<typeof bbs.ser.g2FromHex>, pkg: AuthPackage, ctx: LoginContext, legCConfig: LegCConfig = LEGC_DEFAULT,
): bigint {
  return snarkChallengeOf(transcriptOf(pk, pkg, validateLoginContext(ctx), legCConfig));
}

/**
 * Inputs to feed the existing Groth16 generator (Leg B). C_bj is per-session fresh.
 * Prover side only: everything comes from the object proveAuth returned (the SNARK challenge
 * and registry root were fixed by its context). The Leg C config argument is accepted for
 * backwards compatibility and ignored.
 */
export function snarkLegBInputs(pkg: AuthPackage, _legCConfig?: LegCConfig): SnarkLegBInputs {
  const secrets = proverSecrets.get(pkg);
  if (!secrets) {
    throw new Error(
      'snarkLegBInputs: this package carries no prover secrets. Pass the exact object proveAuth ' +
        'returned (a copy, a parsed wire package or a spread loses the blinding factor by design, G-6).',
    );
  }
  return {
    challenge: secrets.snarkChallenge.toString(16).padStart(64, '0'),
    registryRoot: secrets.registryRoot,
    commitmentX: pkg.commitmentX,
    commitmentY: pkg.commitmentY,
    blindingFactor: bbs.ser.scalarToHex(secrets.r),
    pseudonym: pkg.pseudonym,
    nullifier: pkg.nullifier,
    domainHash: pkg.domainHash,
    sessionNonce: pkg.sessionNonce,
  };
}

// ── Wire format (G-6) ─────────────────────────────────────────────────────────

/** JSON-safe wire form of an AuthPackage. Built from an explicit field list; nothing else is sent. */
export interface AuthPackageWire {
  v: 1;
  challengeId: string;
  purpose: AuthPurpose;
  legA: {
    Aprime: string; Abar: string; d: string; C1: string; C2: string; // compressed G1, hex
    eHat: string; r2Hat: string; r3Hat: string; sHat: string;        // scalars, 64 hex
    mHat: Record<string, string>;
    revealedIdx: number[];
    L: number;
  };
  legC: string; // crossgroup-bounded.serialize, hex
  commitmentX: string;
  commitmentY: string;
  pseudonym: string;
  nullifier: string;
  domainHash: string;
  sessionNonce: string;
  revealedScalars: Record<string, string>;
}

const WIRE_KEYS = ['v', 'challengeId', 'purpose', 'legA', 'legC', 'commitmentX', 'commitmentY', 'pseudonym', 'nullifier', 'domainHash', 'sessionNonce', 'revealedScalars'];
const WIRE_LEGA_KEYS = ['Aprime', 'Abar', 'd', 'C1', 'C2', 'eHat', 'r2Hat', 'r3Hat', 'sHat', 'mHat', 'revealedIdx', 'L'];

function boundedParams(cfg: LegCConfig): bounded.CGParams {
  if (cfg.kind !== 'bounded') throw new Error('wire format: only the bounded Leg C backend has a wire encoding');
  return cfg.params ?? bounded.PARAMS_DEFAULT;
}

/** Serialize for sending to a verifier. Explicit field list: prover secrets cannot leak through it. */
export function toWire(pkg: AuthPackage, legCConfig: LegCConfig = LEGC_DEFAULT): AuthPackageWire {
  const a = pkg.legA;
  const mHat: Record<string, string> = {};
  for (const [k, v] of Object.entries(a.mHat)) mHat[String(k)] = bbs.ser.scalarToHex(v);
  const revealedScalars: Record<string, string> = {};
  for (const [k, v] of Object.entries(pkg.revealedScalars)) revealedScalars[String(k)] = v;
  return {
    v: 1,
    challengeId: pkg.challengeId,
    purpose: pkg.purpose,
    legA: {
      Aprime: bbs.ser.g1ToHex(a.Aprime), Abar: bbs.ser.g1ToHex(a.Abar), d: bbs.ser.g1ToHex(a.d),
      C1: bbs.ser.g1ToHex(a.C1), C2: bbs.ser.g1ToHex(a.C2),
      eHat: bbs.ser.scalarToHex(a.eHat), r2Hat: bbs.ser.scalarToHex(a.r2Hat),
      r3Hat: bbs.ser.scalarToHex(a.r3Hat), sHat: bbs.ser.scalarToHex(a.sHat),
      mHat, revealedIdx: [...a.revealedIdx], L: a.L,
    },
    legC: Buffer.from(bounded.serialize(pkg.legC as bounded.CrossGroupProof, boundedParams(legCConfig))).toString('hex'),
    commitmentX: pkg.commitmentX, commitmentY: pkg.commitmentY,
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
 * Strict parser for an untrusted wire package (verifier side). Exactly the expected keys
 * (an extra key such as `blindingFactorHex` is rejected), 64-hex scalars below the BLS12-381
 * order, valid compressed points, and a Leg C encoding of the verifier's own parameters.
 */
export function parseAuthPackage(input: unknown, legCConfig: LegCConfig = LEGC_DEFAULT): AuthPackage {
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
    if (v >= bbs.ORDER) fail(`${where} is not below the scalar field order`);
    return v;
  };
  const point = (x: unknown, where: string): G1Point => {
    if (typeof x !== 'string' || !/^[0-9a-f]{96}$/.test(x)) fail(`${where} must be a 48-byte compressed G1 point (96 hex)`);
    try { return bbs.ser.g1FromHex(x as string); } catch { return fail(`${where} is not a valid G1 point`); }
  };
  const index = (x: unknown, where: string): number => {
    const n = typeof x === 'string' && /^(0|[1-9][0-9]{0,3})$/.test(x) ? Number(x) : x;
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 4096) fail(`${where} must be a small non-negative integer`);
    return n as number;
  };

  if (!isObj(input)) fail('not an object');
  const w = input as Record<string, unknown>;
  exactKeys(w, WIRE_KEYS, 'package');
  if (w.v !== 1) fail('unsupported version');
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
    revealedScalars[index(k, 'revealedScalars key')] = bbs.ser.scalarToHex(scalar(v, `revealedScalars[${k}]`));
  }
  if (Object.keys(revealedScalars).map(Number).sort((x, y) => x - y).join(',') !== [...revealedIdx].sort((x, y) => x - y).join(',')) {
    fail('revealedScalars must cover exactly legA.revealedIdx');
  }
  if (typeof w.legC !== 'string' || !/^([0-9a-f]{2})+$/.test(w.legC)) fail('legC must be hex');
  let legC: bounded.CrossGroupProof;
  try {
    legC = bounded.deserialize(Uint8Array.from(Buffer.from(w.legC as string, 'hex')), boundedParams(legCConfig));
  } catch (e) {
    return fail(`legC: ${(e as Error).message}`);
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
    legC,
    commitmentX: hex64(w.commitmentX, 'commitmentX'), commitmentY: hex64(w.commitmentY, 'commitmentY'),
    pseudonym: hex64(w.pseudonym, 'pseudonym'), nullifier: hex64(w.nullifier, 'nullifier'),
    domainHash: hex64(w.domainHash, 'domainHash'), sessionNonce: hex64(w.sessionNonce, 'sessionNonce'),
    revealedScalars,
  };
}

// ── Verifier ──────────────────────────────────────────────────────────────────

export interface AuthVerifyResult {
  ok: boolean;
  reason?: string;
  sMs?: bigint;
}

/**
 * Verify Legs A + C and the shared challenge under the verifier's OWN challenge record `ctx`
 * (G-5) and its PINNED issuer key `pk`. (Leg B Groth16 verification is done by the caller;
 * pass its public commitment via `snarkCommitment` to enforce C_bj consistency.)
 */
export function verifyAuth(
  pk: ReturnType<typeof bbs.ser.g2FromHex>,
  pkg: AuthPackage,
  ctx: LoginContext,
  snarkCommitment: { commitmentX: string; commitmentY: string },
  legCConfig: LegCConfig = LEGC_DEFAULT,
): AuthVerifyResult {
  // Leg C is only 2^-8 sound on its own (rational-witness attack, G-7); its binding comes
  // from Leg B's range-checked opening of the same C_bj. So the SNARK's public commitment is
  // REQUIRED: without it this function would accept a standalone Leg C (plan Phase 1a).
  if (
    !snarkCommitment ||
    typeof snarkCommitment.commitmentX !== 'string' ||
    typeof snarkCommitment.commitmentY !== 'string'
  ) {
    return { ok: false, reason: 'Cbj-snark-missing' };
  }
  const legC = legCBackend(legCConfig);
  let context: LoginContext;
  try {
    context = validateLoginContext(ctx);
  } catch {
    return { ok: false, reason: 'context' };
  }
  if (pkg.challengeId !== context.challengeId) return { ok: false, reason: 'context' };
  if (pkg.purpose !== context.purpose) return { ok: false, reason: 'purpose' };

  // Recompute the shared challenge from the proof objects and the verifier's own context.
  // Fails closed if the package's Leg C is not the shape this verifier's policy expects.
  let c: bigint;
  try {
    c = fsChallengeOf(transcriptOf(pk, pkg, context, legCConfig));
  } catch {
    return { ok: false, reason: 'legC' };
  }

  // Leg A: hidden-ms credential proof.
  const revealed: Record<number, bigint> = {};
  for (const [k, v] of Object.entries(pkg.revealedScalars)) revealed[Number(k)] = bbs.ser.scalarFromHex(v);
  const vh = bbs.verifyHidden(pk, pkg.legA, revealed, c);
  if (!vh.ok || vh.sMs === undefined) return { ok: false, reason: 'legA' };

  // Leg C: cross-group equality, bound to Leg A's sMs.
  if (!legC.verify(pkg.legC, c, vh.sMs)) return { ok: false, reason: 'legC' };

  // C_bj consistency: the cross-group commitment must equal the package's declared
  // SNARK commitment (and, when provided, the SNARK's actual public input).
  const cx = pkg.legC.Cbj.x.toString(16).padStart(64, '0');
  const cy = pkg.legC.Cbj.y.toString(16).padStart(64, '0');
  if (cx !== pkg.commitmentX || cy !== pkg.commitmentY) return { ok: false, reason: 'Cbj-package' };
  if (snarkCommitment.commitmentX !== cx || snarkCommitment.commitmentY !== cy) {
    return { ok: false, reason: 'Cbj-snark' };
  }

  return { ok: true, sMs: vh.sMs };
}

/**
 * Everything a verifier checks for a login EXCEPT the Groth16 pairing (groth16.verify) and
 * the registry lookup (root current, Nf not revoked), which stay with the caller:
 *
 *   1. domain (G-11): the transcript domainHash AND the circuit's public domainHash both
 *      equal `expectedDomainHash`, which the verifier computes from its OWN domain with
 *      PoseidonHash.domainHash. Without this a banned holder picks another domainHash and
 *      gets a fresh nullifier.
 *   2. the SNARK's public pseudonym, nullifier and sessionNonce equal the package fields that
 *      went into the Fiat–Shamir transcript.
 *   3. the SNARK's commitmentX/Y equal Leg C's C_bj; its registryRoot equals the root in the
 *      verifier's challenge; its `challenge` equals snarkChallenge under that challenge (G-5).
 *   4. verifyAuth: Legs A + C under the shared challenge, with the PINNED issuer key `pk`.
 *
 * `expected` is the verifier's OWN challenge record (consumed before calling this) plus
 * Poseidon(VERIFIER_DOMAIN). Nothing in it may come from the request.
 *
 * `publicSignals` are the decimal strings snarkjs returns, in PUBLIC_SIGNAL_ORDER.
 */
export function verifyLogin(
  pk: ReturnType<typeof bbs.ser.g2FromHex>,
  pkg: AuthPackage,
  publicSignals: string[],
  expected: LoginExpectation,
  legCConfig: LegCConfig = LEGC_DEFAULT,
): AuthVerifyResult {
  if (!expected || typeof expected.domainHash !== 'bigint') return { ok: false, reason: 'context' };
  const expectedDomainHash = expected.domainHash;
  let ctx: LoginContext;
  try {
    ctx = validateLoginContext(expected);
  } catch {
    return { ok: false, reason: 'context' };
  }
  if (!Array.isArray(publicSignals) || publicSignals.length !== PUBLIC_SIGNAL_ORDER.length) {
    return { ok: false, reason: 'publicSignals-shape' };
  }
  let ps: bigint[];
  try {
    ps = publicSignals.map((x) => {
      if (typeof x !== 'string' || !/^[0-9]+$/.test(x)) throw new Error('bad signal');
      return BigInt(x);
    });
  } catch {
    return { ok: false, reason: 'publicSignals-shape' };
  }
  const fromHex = (h: string): bigint | undefined => {
    if (typeof h !== 'string' || !/^[0-9a-fA-F]{1,64}$/.test(h)) return undefined;
    return BigInt('0x' + h);
  };

  // 1. Domain: transcript and circuit both carry the verifier's own domainHash.
  if (fromHex(pkg.domainHash) !== expectedDomainHash) return { ok: false, reason: 'domain-transcript' };
  if (ps[SIG.domainHash] !== expectedDomainHash) return { ok: false, reason: 'domain-snark' };

  // 2. SNARK publics == the values bound into the Fiat–Shamir transcript.
  if (ps[SIG.pseudonym] !== fromHex(pkg.pseudonym)) return { ok: false, reason: 'pseudonym' };
  if (ps[SIG.nullifier] !== fromHex(pkg.nullifier)) return { ok: false, reason: 'nullifier' };
  if (ps[SIG.sessionNonce] !== fromHex(pkg.sessionNonce)) return { ok: false, reason: 'sessionNonce' };

  // 3. SNARK commitment == Leg C's C_bj ; SNARK challenge == this session's Leg C transcript.
  if (ps[SIG.commitmentX] !== pkg.legC.Cbj.x || ps[SIG.commitmentY] !== pkg.legC.Cbj.y) {
    return { ok: false, reason: 'Cbj-snark' };
  }
  // G-5: the SNARK's registry root is the one this verifier issued in the challenge.
  if (ps[SIG.registryRoot] !== BigInt('0x' + ctx.registryRoot)) return { ok: false, reason: 'registryRoot' };
  if (pkg.challengeId !== ctx.challengeId) return { ok: false, reason: 'context' };
  if (pkg.purpose !== ctx.purpose) return { ok: false, reason: 'purpose' };
  let ch: bigint;
  try {
    ch = snarkChallenge(pk, pkg, ctx, legCConfig);
  } catch {
    return { ok: false, reason: 'legC' };
  }
  if (ps[SIG.challenge] !== ch) return { ok: false, reason: 'snark-challenge' };

  // 4. Legs A + C (also re-checks the package's declared C_bj against Leg C).
  const hex64 = (x: bigint) => x.toString(16).padStart(64, '0');
  return verifyAuth(pk, pkg, ctx, { commitmentX: hex64(ps[SIG.commitmentX]), commitmentY: hex64(ps[SIG.commitmentY]) }, legCConfig);
}
