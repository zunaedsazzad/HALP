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
 *   c = H( legA first-round commitments ‖ legC commit bytes ‖ pseudonym ‖ nullifier
 *          ‖ domainHash ‖ sessionNonce ) mod ℓ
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

export interface AuthProveInput {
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

export interface AuthPackage {
  legA: bbs.HiddenProof;
  legC: LegCProof;
  // SNARK (Leg B) public commitment = C_bj, and its fresh blinding (private SNARK input)
  commitmentX: string;
  commitmentY: string;
  blindingFactorHex: string;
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
  /** Value for the circuit's `challenge` input: snarkChallenge(pkg), hex. */
  challenge: string;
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

function authChallenge(
  legAcommits: G1Point[],
  legCBytes: Uint8Array,
  pseudonym: bigint,
  nullifier: bigint,
  domainHash: bigint,
  sessionNonce: bigint,
): bigint {
  const parts: Uint8Array[] = [new TextEncoder().encode('HALP_AUTH_V1')];
  for (const p of legAcommits) parts.push(g1b(p));
  parts.push(legCBytes, s32(pseudonym), s32(nullifier), s32(domainHash), s32(sessionNonce));
  let len = 0; for (const p of parts) len += p.length;
  const buf = new Uint8Array(len); let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return cL(BigInt('0x' + Buffer.from(sha256(buf)).toString('hex')));
}

// ── Prover (wallet) ───────────────────────────────────────────────────────────

export function proveAuth(input: AuthProveInput): AuthPackage {
  const legC = legCBackend(input.legC ?? LEGC_DEFAULT);
  if (input.revealedIdx.includes(0)) throw new Error('proveAuth: ms (index 0) must stay hidden');

  // Phase 1: first-round commitments for Legs A and C (C shares Leg A's ms-nonce).
  const a = bbs.proveHiddenCommit(input.sig, input.scalars, input.revealedIdx);
  const cC = legC.proveCommit(input.ms, a.rhoMs);

  // Single challenge over everything.
  const c = authChallenge(
    a.commitments, cC.commitBytes, input.pseudonym, input.nullifier, input.domainHash, input.sessionNonce,
  );

  // Phase 2: responses. Leg C reuses Leg A's sMs for link ①.
  const aFin = bbs.proveHiddenFinish(a.state, c);
  const cFin = legC.proveFinish(cC.state, c, aFin.sMs);

  const revealedScalars: Record<number, string> = {};
  for (const i of input.revealedIdx) revealedScalars[i] = bbs.ser.scalarToHex(input.scalars[i]);

  return {
    legA: aFin.proof,
    legC: cFin,
    commitmentX: cC.Cbj.x.toString(16).padStart(64, '0'),
    commitmentY: cC.Cbj.y.toString(16).padStart(64, '0'),
    blindingFactorHex: bbs.ser.scalarToHex(cC.r),
    pseudonym: bbs.ser.scalarToHex(input.pseudonym),
    nullifier: bbs.ser.scalarToHex(input.nullifier),
    domainHash: bbs.ser.scalarToHex(input.domainHash),
    sessionNonce: bbs.ser.scalarToHex(input.sessionNonce),
    revealedScalars,
  };
}

/**
 * The SNARK's `challenge` input: SHA256(Leg C transcript) mod p_BN254. It ties Leg B to this
 * session's Leg C, and the verifier recomputes it from the proof alone. (G-5 will later add
 * the verifier's own challenge.)
 */
export function snarkChallenge(pkg: AuthPackage, legCConfig: LegCConfig = LEGC_DEFAULT): bigint {
  const bytes = legCBackend(legCConfig).transcriptFromProof(pkg.legC);
  return BigInt('0x' + Buffer.from(sha256(bytes)).toString('hex')) % FieldOperations.FIELD_MODULUS;
}

/**
 * Inputs to feed the existing Groth16 generator (Leg B). C_bj is per-session fresh.
 * Prover side only: without `legCConfig` the Leg C backend is inferred from the proof's
 * shape (bounded at PARAMS_DEFAULT, or bits at its own width). Pass the config when using
 * non-default bounded parameters. A verifier never infers; verifyLogin uses its own policy.
 */
export function snarkLegBInputs(pkg: AuthPackage, legCConfig?: LegCConfig): SnarkLegBInputs {
  const cfg: LegCConfig =
    legCConfig ?? ('bits' in pkg.legC ? { kind: 'bits', nbits: pkg.legC.bits.length } : LEGC_DEFAULT);
  return {
    challenge: snarkChallenge(pkg, cfg).toString(16).padStart(64, '0'),
    commitmentX: pkg.commitmentX,
    commitmentY: pkg.commitmentY,
    blindingFactor: pkg.blindingFactorHex,
    pseudonym: pkg.pseudonym,
    nullifier: pkg.nullifier,
    domainHash: pkg.domainHash,
    sessionNonce: pkg.sessionNonce,
  };
}

// ── Verifier ──────────────────────────────────────────────────────────────────

export interface AuthVerifyResult {
  ok: boolean;
  reason?: string;
  sMs?: bigint;
}

/**
 * Verify Legs A + C and the shared challenge. (Leg B Groth16 verification is done
 * by the existing verifier; pass its public commitment via `snarkCommitment` to
 * enforce C_bj consistency — design §3.4 ③.)
 */
export function verifyAuth(
  pk: ReturnType<typeof bbs.ser.g2FromHex>,
  pkg: AuthPackage,
  snarkCommitment?: { commitmentX: string; commitmentY: string },
  legCConfig: LegCConfig = LEGC_DEFAULT,
): AuthVerifyResult {
  const legC = legCBackend(legCConfig);
  const pseudonym = bbs.ser.scalarFromHex(pkg.pseudonym);
  const nullifier = bbs.ser.scalarFromHex(pkg.nullifier);
  const domainHash = bbs.ser.scalarFromHex(pkg.domainHash);
  const sessionNonce = bbs.ser.scalarFromHex(pkg.sessionNonce);

  // Recompute the shared challenge from the proof objects.
  const legAcommits = [pkg.legA.Aprime, pkg.legA.Abar, pkg.legA.d, pkg.legA.C1, pkg.legA.C2];
  // Fails closed if the package's Leg C is not the shape this verifier's policy expects.
  let legCBytes: Uint8Array;
  try {
    legCBytes = legC.transcriptFromProof(pkg.legC);
  } catch {
    return { ok: false, reason: 'legC' };
  }
  const c = authChallenge(legAcommits, legCBytes, pseudonym, nullifier, domainHash, sessionNonce);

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
  if (snarkCommitment && (snarkCommitment.commitmentX !== cx || snarkCommitment.commitmentY !== cy)) {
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
 *   3. the SNARK's commitmentX/Y equal Leg C's C_bj, and `challenge` equals snarkChallenge.
 *   4. verifyAuth: Legs A + C under the shared challenge, with the PINNED issuer key `pk`.
 *
 * `publicSignals` are the decimal strings snarkjs returns, in PUBLIC_SIGNAL_ORDER.
 */
export function verifyLogin(
  pk: ReturnType<typeof bbs.ser.g2FromHex>,
  pkg: AuthPackage,
  publicSignals: string[],
  expectedDomainHash: bigint,
  legCConfig: LegCConfig = LEGC_DEFAULT,
): AuthVerifyResult {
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
  let ch: bigint;
  try {
    ch = snarkChallenge(pkg, legCConfig);
  } catch {
    return { ok: false, reason: 'legC' };
  }
  if (ps[SIG.challenge] !== ch) return { ok: false, reason: 'snark-challenge' };

  // 4. Legs A + C (also re-checks the package's declared C_bj against Leg C).
  const hex64 = (x: bigint) => x.toString(16).padStart(64, '0');
  return verifyAuth(pk, pkg, { commitmentX: hex64(ps[SIG.commitmentX]), commitmentY: hex64(ps[SIG.commitmentY]) }, legCConfig);
}
