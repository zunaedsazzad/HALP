/**
 * bbs-cfrg-blind.ts — Blind BBS signatures as specified by draft-irtf-cfrg-bbs-blind-signatures-05,
 * ciphersuite BLS12-381-SHA-256 only, on the BBS -15 core in bbs-cfrg.ts.
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists (docs/pq-migration-plan.md, Phase 2)
 * ----------------------------------------------------
 * HALP issues its credential over a master secret ms that the Issuer never sees: the Prover
 * commits to ms, the Issuer signs the commitment, and every presentation proves knowledge of ms
 * (the draft's key binding, §8.2). Phase 3 (the pseudonym baseline) and Phase 5 (HALP issuance)
 * build on this file. Section numbers below are those of the -05 draft.
 *
 * Checked against the draft's BLS12-381-SHA-256 vectors (§10.1): test/bbs-cfrg-blind.test.ts, with
 * the vectors copied into test/vectors/bbs-blind-05-sha256.json. Generators, commitments and blind
 * signatures match byte for byte. The -05 proof vectors print wrong challenges: for N = 0 they leave
 * the 8-octet N out of the challenge, and for N > 0 the printed challenge cannot be reproduced.
 * Given the printed challenge, every other proof byte matches (Abar, Bbar, D, all responses, C_i,
 * s^_i). Upstream kept the §5.4 text ("always incorporate N", issue #47 of
 * github.com/cfrg/draft-irtf-cfrg-bbs-blind-signatures) and regenerated the fixtures on 2–5 Nov
 * 2026, after -05 was published (30 Oct 2026). This file follows §5.4, and all eleven corrected
 * SHA-256 proof fixtures (upstream commit 56e54dd, in test/vectors/cfrg-blind-fixtures-56e54dd)
 * match it byte for byte, challenges with committed messages included.
 *
 * Where this file is stricter than the draft (each case fails closed):
 *   - A RAW message must encode an integer below r. The draft passes OS2IP(value) through unchecked.
 *   - BlindSign rejects a commitment_with_proof whose length is not 112 + 32·M.
 *   - BlindProofVerify rejects a BBS proof length that is not 272 + 32·U.
 *   - Commit rejects a secret_prover_blind of 0 (it would leave the commitment unblinded).
 *   - At most MAX_MESSAGES signed scalars in total, as in bbs-cfrg.ts.
 *
 * Draft -05 still calls the older BBS core API in places (ProofInit taking the random scalars and
 * the undisclosed indexes, ProofFinalize taking e, calculate_domain taking Q_1 apart). The math is
 * that of -15; this file passes the same values to the -15 functions of bbs-cfrg.ts.
 *
 * Signed scalars, in order: the Issuer's L messages, then the prover blind (index L), then the
 * Prover's M committed messages (index L + 1 + i). Their generators are (Q_1, H_1..H_L) from
 * api_id and (Q_2, J_1..J_M) from "BLIND_" || api_id, so the prover blind sits on Q_2.
 *
 * Proof generation is split as in bbs-cfrg.ts: blindProofInit (or coreProofInit) →
 * blindProofChallenge (or proofChallengeCalculate) → coreProofFinalize. The state answers one
 * challenge only (G-10) and exposes m~_j for every hidden index, committed messages included.
 */

import * as bbs from './bbs-cfrg';
import { BbsError, concatBytes, fr, octs, utf8 } from './bbs-cfrg';
import type { G1Point, ProofInitRes, ProofState, RandomScalarSource, Serializable } from './bbs-cfrg';

// ─────────────────────────────────────────────────────────────────────────────
// Interface identifiers (§4.2) and helpers
// ─────────────────────────────────────────────────────────────────────────────

/** api_id of the Blind BBS Interface (§4.2): ciphersuite_id || "BLIND_H2G_HM2S_". */
export const BLIND_API_ID = bbs.CIPHERSUITE_ID + 'BLIND_H2G_HM2S_';
/** Length of a commitment_with_proof with no committed message: C, s^ and the challenge. */
export const COMMITMENT_LEN_FLOOR = bbs.OCTET_POINT_LENGTH + 2 * bbs.OCTET_SCALAR_LENGTH; // 112

export type MessageFlag = 'HASH' | 'RAW';
/** A message of the Blind Interface (§5.1): HASH values are hashed to a scalar, RAW values are one. */
export interface BlindMessage {
  flag: MessageFlag;
  value: Uint8Array;
}
export const hashed = (value: Uint8Array): BlindMessage => ({ flag: 'HASH', value });
export const raw = (value: Uint8Array): BlindMessage => ({ flag: 'RAW', value });
/** A RAW message holding a scalar, e.g. HALP's ms. */
export const rawScalar = (x: bigint): BlindMessage => raw(bbs.i2osp(x, bbs.OCTET_SCALAR_LENGTH));

/** How a proof presents a message (§4.2.3). */
export type Disclosure = 'DISCLOSE' | 'HIDE' | 'COMMIT';

const EMPTY = new Uint8Array(0);

function invalid(why: string): never {
  throw new BbsError(why);
}

const h2sDst = (apiId: Uint8Array | string): Uint8Array => concatBytes(octs(apiId), utf8('H2S_'));
/** api_id of the blind generators (Q_2, J_1, ...): "BLIND_" || api_id. */
export const blindGeneratorsApiId = (apiId: Uint8Array | string = BLIND_API_ID): Uint8Array =>
  concatBytes(utf8('BLIND_'), octs(apiId));
/** (Y_0, Y_1) = create_generators(2, "COM_DIS_" || api_id) (§4.3.4). */
export const comDisGenerators = (apiId: Uint8Array | string = BLIND_API_ID): G1Point[] =>
  bbs.createGenerators(2, concatBytes(utf8('COM_DIS_'), octs(apiId)));

/** Position of the prover blind among the signed scalars. */
export const proverBlindIndex = (L: number): number => L;
/** Position of committed (blind) message i among the signed scalars. */
export const blindMessageIndex = (L: number, i: number): number => L + 1 + i;

/** (Q_1, H_1..H_L) and (Q_2, J_1..J_M) of the Blind Interface. */
function interfaceGenerators(L: number, M: number): { generators: G1Point[]; blindGenerators: G1Point[] } {
  if (!Number.isSafeInteger(L) || !Number.isSafeInteger(M) || L < 0 || M < 0) invalid('bad message count');
  if (L + 1 + M > bbs.MAX_MESSAGES) invalid(`more than ${bbs.MAX_MESSAGES} signed scalars`);
  return {
    generators: bbs.createGenerators(L + 1, BLIND_API_ID),
    blindGenerators: bbs.createGenerators(M + 1, blindGeneratorsApiId(BLIND_API_ID)),
  };
}

/** Every entry (holes included) must be DISCLOSE, HIDE or COMMIT. */
function assertDisclosures(ds: readonly Disclosure[], what: string): void {
  for (let i = 0; i < ds.length; i++) {
    const d = ds[i];
    if (d !== 'DISCLOSE' && d !== 'HIDE' && d !== 'COMMIT') invalid(`${what}: entry ${i} is not DISCLOSE, HIDE or COMMIT`);
  }
}
const indexesOf = (ds: readonly Disclosure[], want: Disclosure): number[] =>
  ds.flatMap((d, i) => (d === want ? [i] : []));

// ─────────────────────────────────────────────────────────────────────────────
// Messages to scalars (§5.1)
// ─────────────────────────────────────────────────────────────────────────────

/** messages_to_scalars (§5.1). A RAW value must be below r (stricter than the draft). */
export function messagesToScalars(messages: readonly BlindMessage[], apiId: Uint8Array | string = BLIND_API_ID): bigint[] {
  const dst = concatBytes(octs(apiId), utf8('MAP_MSG_TO_SCALAR_AS_HASH_'));
  const out: bigint[] = [];
  for (let i = 0; i < messages.length; i++) {
    const m = messages[i];
    if (!m || !(m.value instanceof Uint8Array)) invalid(`messages_to_scalars: message ${i} has no octet value`);
    if (m.flag === 'HASH') out.push(bbs.hashToScalar(m.value, dst));
    else if (m.flag === 'RAW') {
      const v = bbs.os2ip(m.value);
      if (v >= bbs.R_ORDER) invalid(`messages_to_scalars: RAW message ${i} is not below r`);
      out.push(v);
    } else invalid(`messages_to_scalars: message ${i} flag is neither HASH nor RAW`);
  }
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// Commitments (§4.1, §4.3.1, §4.3.2, §5.3, §5.5.1, §5.5.2)
// ─────────────────────────────────────────────────────────────────────────────

/** The proof that a commitment is well formed: (s^, (m^_1, ..., m^_M), challenge). */
export interface CommitmentProof {
  sHat: bigint;
  mHat: bigint[];
  challenge: bigint;
}

export interface CommitResult {
  /** C ‖ s^ ‖ m^_1..m^_M ‖ challenge, 112 + 32·M octets. Sent to the Signer. */
  commitmentWithProof: Uint8Array;
  /** Secret. The Prover keeps it for VerifyBlindSign and BlindProofGen (§8.1). */
  secretProverBlind: bigint;
}

/** calculate_blind_challenge (§5.3). */
export function calculateBlindChallenge(
  C: G1Point,
  Cbar: G1Point,
  generators: readonly G1Point[],
  apiId: Uint8Array | string = BLIND_API_ID,
): bigint {
  if (generators.length === 0) invalid('calculate_blind_challenge: no generators');
  return bbs.hashToScalar(bbs.serialize([generators.length - 1, ...generators, C, Cbar]), h2sDst(apiId));
}

/** commitment_with_proof_to_octets (§5.5.1). */
export function commitmentWithProofToOctets(C: G1Point, proof: CommitmentProof): Uint8Array {
  return concatBytes(bbs.serialize([C]), bbs.serialize([proof.sHat, ...proof.mHat, proof.challenge]));
}

/** octets_to_commitment_with_proof (§5.5.2). */
export function octetsToCommitmentWithProof(b: Uint8Array): { C: G1Point; proof: CommitmentProof } {
  if (!(b instanceof Uint8Array) || b.length < COMMITMENT_LEN_FLOOR) {
    invalid('octets_to_commitment_with_proof: shorter than 112 octets');
  }
  const C = bbs.octetsToPointE1(b.subarray(0, bbs.OCTET_POINT_LENGTH));
  if (C.is0()) invalid('octets_to_commitment_with_proof: C is the identity');
  // At least 2 scalars, because of the length floor.
  const s = bbs.octetsToScalars(b.subarray(bbs.OCTET_POINT_LENGTH), 'octets_to_commitment_with_proof');
  return { C, proof: { sHat: s[0], mHat: s.slice(1, s.length - 1), challenge: s[s.length - 1] } };
}

/** CoreCommit (§4.3.1). `randomScalars` gives (secret_prover_blind, s~, m~_1, ..., m~_M). */
export function coreCommit(
  blindGenerators: readonly G1Point[],
  committedMessageScalars: readonly bigint[],
  apiId: Uint8Array | string = BLIND_API_ID,
  randomScalars: RandomScalarSource = bbs.calculateRandomScalars,
): CommitResult {
  const M = committedMessageScalars.length;
  if (blindGenerators.length !== M + 1) invalid('CoreCommit: need M + 1 blind generators');
  committedMessageScalars.forEach((m, i) => bbs.assertScalar(m, `CoreCommit: message ${i}`));
  const rs = randomScalars(M + 2);
  if (rs.length !== M + 2) invalid('CoreCommit: need M + 2 random scalars');
  rs.forEach((x, i) => bbs.assertScalar(x, `CoreCommit: random scalar ${i}`));
  const [secretProverBlind, sTilde, ...mTilde] = rs;
  if (secretProverBlind === 0n) invalid('CoreCommit: secret_prover_blind is 0');

  const [Q2, ...J] = blindGenerators;
  const C = bbs.msmSecret([...J, Q2], [...committedMessageScalars, secretProverBlind]);
  const Cbar = bbs.msmSecret([...J, Q2], [...mTilde, sTilde]);
  const challenge = calculateBlindChallenge(C, Cbar, blindGenerators, apiId);
  const sHat = fr.add(sTilde, fr.mul(secretProverBlind, challenge));
  const mHat = mTilde.map((mt, i) => fr.add(mt, fr.mul(committedMessageScalars[i], challenge)));
  return { commitmentWithProof: commitmentWithProofToOctets(C, { sHat, mHat, challenge }), secretProverBlind };
}

export interface CommitOptions {
  /** Tests only: the draft's mocked random scalars. Leave unset in real use. */
  randomScalars?: RandomScalarSource;
}

/** Commit (§4.1.1): the Prover's commitment to the messages it wants signed blindly. */
export function commit(committedMessages: readonly BlindMessage[] = [], opts: CommitOptions = {}): CommitResult {
  const scalars = messagesToScalars(committedMessages, BLIND_API_ID);
  const { blindGenerators } = interfaceGenerators(0, scalars.length);
  return coreCommit(blindGenerators, scalars, BLIND_API_ID, opts.randomScalars);
}

/** CoreCommitVerify (§4.3.2). */
export function coreCommitVerify(
  C: G1Point,
  proof: CommitmentProof,
  blindGenerators: readonly G1Point[],
  apiId: Uint8Array | string = BLIND_API_ID,
): boolean {
  return bbs.failClosed(() => {
    const M = proof.mHat.length;
    if (blindGenerators.length !== M + 1) invalid('CoreCommitVerify: need M + 1 blind generators');
    [proof.sHat, proof.challenge, ...proof.mHat].forEach((x) => bbs.assertScalar(x, 'CoreCommitVerify: proof scalar'));
    const [Q2, ...J] = blindGenerators;
    const Cbar = bbs.msmPublic([...J, Q2, C], [...proof.mHat, proof.sHat, fr.neg(proof.challenge)]);
    return calculateBlindChallenge(C, Cbar, blindGenerators, apiId) === proof.challenge;
  });
}

/** deserialize_and_validate_commit (§4.1.2). An empty input means no commitment: the identity. */
export function deserializeAndValidateCommit(
  commitmentWithProof: Uint8Array,
  blindGenerators: readonly G1Point[],
  apiId: Uint8Array | string = BLIND_API_ID,
): G1Point {
  if (commitmentWithProof.length === 0) return bbs.G1.ZERO;
  const { C, proof } = octetsToCommitmentWithProof(commitmentWithProof);
  if (proof.mHat.length + 1 !== blindGenerators.length) {
    invalid('deserialize_and_validate_commit: the commitment does not match the blind generators');
  }
  if (!coreCommitVerify(C, proof, blindGenerators, apiId)) invalid('deserialize_and_validate_commit: the commitment proof does not verify');
  return C;
}

// ─────────────────────────────────────────────────────────────────────────────
// Blind signatures (§4.2.1, §4.2.2, §4.3.3, §5.2)
// ─────────────────────────────────────────────────────────────────────────────

/** B_calculate (§5.2): B = P1 + Q_1·domain + Σ H_i·msg_i + commitment, domain over all generators. */
export function bCalculate(
  PK: Uint8Array,
  generators: readonly G1Point[],
  blindGenerators: readonly G1Point[],
  commitment: G1Point,
  messageScalars: readonly bigint[],
  header: Uint8Array = EMPTY,
  apiId: Uint8Array | string = BLIND_API_ID,
): G1Point {
  const L = messageScalars.length;
  if (generators.length !== L + 1) invalid('B_calculate: need L + 1 generators');
  if (blindGenerators.length < 1) invalid('B_calculate: no blind generators');
  messageScalars.forEach((m, i) => bbs.assertScalar(m, `B_calculate: message ${i}`));
  const domain = bbs.calculateDomain(PK, [...generators, ...blindGenerators], header, apiId);
  const B = bbs.msmSecret([bbs.P1, ...generators], [1n, domain, ...messageScalars]).add(commitment);
  if (B.is0()) invalid('B_calculate: B is the identity');
  return B;
}

/** FinalizeBlindSign (§4.3.3): e = hash_to_scalar(serialize((SK, B))), A = B·1/(SK + e). */
export function finalizeBlindSign(SK: bigint, B: G1Point, apiId: Uint8Array | string = BLIND_API_ID): Uint8Array {
  bbs.assertNonZeroScalar(SK, 'FinalizeBlindSign: SK');
  if (B.is0()) invalid('FinalizeBlindSign: B is the identity');
  const e = bbs.hashToScalar(bbs.serialize([SK, B]), h2sDst(apiId));
  const k = fr.add(SK, e);
  if (k === 0n) invalid('FinalizeBlindSign: SK + e = 0');
  const A = bbs.mulG1(B, fr.inv(k));
  if (A.is0()) invalid('FinalizeBlindSign: A is the identity');
  return bbs.signatureToOctets({ A, e });
}

/** BlindSign (§4.2.1). An empty commitment_with_proof signs the Issuer's messages only. */
export function blindSign(
  SK: bigint,
  PK: Uint8Array,
  commitmentWithProof: Uint8Array = EMPTY,
  header: Uint8Array = EMPTY,
  messages: readonly BlindMessage[] = [],
): Uint8Array {
  let M = 0;
  if (commitmentWithProof.length !== 0) {
    const rest = commitmentWithProof.length - COMMITMENT_LEN_FLOOR;
    if (rest < 0 || rest % bbs.OCTET_SCALAR_LENGTH !== 0) invalid('BlindSign: commitment_with_proof is not 112 + 32·M octets');
    M = rest / bbs.OCTET_SCALAR_LENGTH;
  }
  const { generators, blindGenerators } = interfaceGenerators(messages.length, M);
  const commitment = deserializeAndValidateCommit(commitmentWithProof, blindGenerators, BLIND_API_ID);
  const scalars = messagesToScalars(messages, BLIND_API_ID);
  const B = bCalculate(PK, generators, blindGenerators, commitment, scalars, header, BLIND_API_ID);
  return finalizeBlindSign(SK, B, BLIND_API_ID);
}

/** VerifyBlindSign (§4.2.2). The Prover checks the signature over (messages, prover blind, committed messages). */
export function verifyBlindSign(
  PK: Uint8Array,
  signature: Uint8Array,
  header: Uint8Array = EMPTY,
  messages: readonly BlindMessage[] = [],
  blindMessages: readonly BlindMessage[] = [],
  secretProverBlind: bigint = 0n,
): boolean {
  return bbs.failClosed(() => {
    const { generators, blindGenerators } = interfaceGenerators(messages.length, blindMessages.length);
    bbs.assertScalar(secretProverBlind, 'VerifyBlindSign: secret_prover_blind');
    const scalars = [
      ...messagesToScalars(messages, BLIND_API_ID),
      secretProverBlind,
      ...messagesToScalars(blindMessages, BLIND_API_ID),
    ];
    return bbs.coreVerify(PK, signature, [...generators, ...blindGenerators], header, scalars, BLIND_API_ID);
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// Proofs with committed disclosure (§4.2.3, §4.2.4, §4.3.4, §4.3.5, §5.4, §5.5.3, §5.5.4)
// ─────────────────────────────────────────────────────────────────────────────

/** The draft's CommitmentInitRes (§4.3.4). */
export interface CommitmentInitRes {
  /** C_i = Y_0·s_i + Y_1·msg_idx, one per committed index. */
  commitments: G1Point[];
  /** C~_i (Prover) or C^_i (Verifier). */
  commitmentsProofs: G1Point[];
  commitmentIndexes: number[];
}

/** add_zkp_info (§4.2.3): lets the Prover reopen its commitments in another ZKP. Never send it. */
export interface AddZkpInfo {
  committedMessageScalars: bigint[];
  commitmentRands: bigint[];
}

export interface BlindProofResult {
  proof: Uint8Array;
  addZkpInfo: AddZkpInfo;
}

/**
 * Prover state between coreProofInit and coreProofFinalize. Single use (G-10): the second
 * finalize throws, and the first zeroes the secrets (the BBS state's too).
 */
export interface BlindProofState {
  /** The BBS part. Its mTilde holds m~_j for every hidden index, numbered as in the signed list. */
  readonly bbs: ProofState;
  readonly commitmentInit: CommitmentInitRes;
  finished: boolean;
  readonly secrets: { committedMessages: bigint[]; s: bigint[]; sTilde: bigint[] };
}

/** A decoded proof with committed disclosure. */
export interface BlindProof {
  bbsProof: bbs.Proof;
  commitments: G1Point[];
  sHat: bigint[];
}

/** proof_to_octets (§5.5.3): I2OSP(length(bbs_proof), 8) ‖ bbs_proof ‖ C_1..C_N ‖ s^_1..s^_N. */
export function proofToOctets(bbsProof: Uint8Array, commitments: readonly G1Point[], sHat: readonly bigint[]): Uint8Array {
  if (commitments.length !== sHat.length) invalid('proof_to_octets: commitments and responses differ in number');
  return concatBytes(bbs.i2osp(bbsProof.length, 8), bbsProof, bbs.serialize([...commitments, ...sHat]));
}

/** octets_to_proof (§5.5.4), for a proof with `commitmentsCount` committed messages. */
export function octetsToProof(b: Uint8Array, commitmentsCount: number): BlindProof {
  if (!(b instanceof Uint8Array) || b.length < 8) invalid('octets_to_proof: shorter than 8 octets');
  if (!Number.isSafeInteger(commitmentsCount) || commitmentsCount < 0) invalid('octets_to_proof: bad commitment count');
  const bbsLen = bbs.os2ip(b.subarray(0, 8));
  if (bbsLen > BigInt(b.length - 8)) invalid('octets_to_proof: the BBS proof length exceeds the input');
  let index = 8 + Number(bbsLen);
  const bbsProof = bbs.octetsToProof(b.subarray(8, index));
  const N = commitmentsCount;
  if (b.length !== index + N * (bbs.OCTET_POINT_LENGTH + bbs.OCTET_SCALAR_LENGTH)) {
    invalid('octets_to_proof: wrong length for the number of commitments');
  }
  const commitments: G1Point[] = [];
  for (let i = 0; i < N; i++) {
    const C = bbs.octetsToPointE1(b.subarray(index, index + bbs.OCTET_POINT_LENGTH));
    if (C.is0()) invalid('octets_to_proof: a commitment is the identity');
    commitments.push(C);
    index += bbs.OCTET_POINT_LENGTH;
  }
  const sHat = bbs.octetsToScalars(b.subarray(index), 'octets_to_proof');
  return { bbsProof, commitments, sHat };
}

/**
 * ProofChallengeCalculate (§5.4): the BBS challenge octets, then (N, ci_1, C_1, C~_1, ...), then ph.
 * N is hashed even when it is 0, as the text says; the -05 vectors leave it out (see the header).
 */
export function proofChallengeCalculate(
  init: ProofInitRes,
  com: CommitmentInitRes,
  disclosedMessages: readonly bigint[],
  disclosedIndexes: readonly number[],
  ph: Uint8Array = EMPTY,
  apiId: Uint8Array | string = BLIND_API_ID,
): bigint {
  const N = com.commitments.length;
  if (com.commitmentsProofs.length !== N || com.commitmentIndexes.length !== N) {
    invalid('ProofChallengeCalculate: commitment arrays differ in length');
  }
  const comArr: Serializable[] = [N];
  for (let i = 0; i < N; i++) comArr.push(com.commitmentIndexes[i], com.commitments[i], com.commitmentsProofs[i]);
  const cOcts = concatBytes(
    bbs.challengeArrayOctets(init, disclosedIndexes, disclosedMessages),
    bbs.serialize(comArr),
    bbs.i2osp(ph.length, 8),
    ph,
  );
  return bbs.hashToScalar(cOcts, h2sDst(apiId));
}

function assertDisjoint(disclosed: readonly number[], committed: readonly number[], what: string): void {
  const set = new Set(disclosed);
  if (committed.some((i) => set.has(i))) invalid(`${what}: an index is both disclosed and committed`);
}

/**
 * CoreProofGen up to the challenge (§4.3.4, steps 1–11). `randomScalars` is a source or the
 * 5 + U + 2N scalars (r1, r2, e~, r1~, r3~, m~_j1..m~_jU, s_1..s_N, s~_1..s~_N) themselves.
 */
export function coreProofInit(
  PK: Uint8Array,
  signature: bbs.Signature,
  generators: readonly G1Point[],
  header: Uint8Array,
  messages: readonly bigint[],
  disclosedIndexes: readonly number[],
  commitmentIndexes: readonly number[],
  apiId: Uint8Array | string = BLIND_API_ID,
  randomScalars: RandomScalarSource | readonly bigint[] = bbs.calculateRandomScalars,
): BlindProofState {
  const L = messages.length;
  bbs.assertIndexes(commitmentIndexes, L, 'CoreProofGen: commitment_indexes');
  bbs.assertIndexes(disclosedIndexes, L, 'CoreProofGen: disclosed_indexes');
  assertDisjoint(disclosedIndexes, commitmentIndexes, 'CoreProofGen');
  const N = commitmentIndexes.length;
  const U = L - disclosedIndexes.length;
  const all = typeof randomScalars === 'function' ? randomScalars(5 + U + 2 * N) : [...randomScalars];
  if (all.length !== 5 + U + 2 * N) invalid('CoreProofGen: need 5 + U + 2N random scalars');
  all.forEach((x, i) => bbs.assertScalar(x, `CoreProofGen: random scalar ${i}`));
  const s = all.slice(5 + U, 5 + U + N);
  const sTilde = all.slice(5 + U + N);

  const state = bbs.proofInit(PK, signature, generators, header, messages, disclosedIndexes, apiId, all.slice(0, 5 + U));
  const [Y0, Y1] = comDisGenerators(apiId);
  const commitments = commitmentIndexes.map((idx, i) => bbs.msmSecret([Y0, Y1], [s[i], messages[idx]]));
  if (commitments.some((C) => C.is0())) invalid('CoreProofGen: a commitment is the identity');
  // C~_i = Y_0·s~_i + Y_1·m~_k with j_k = idx: the m~ of that hidden message.
  const commitmentsProofs = commitmentIndexes.map((idx, i) =>
    bbs.msmSecret([Y0, Y1], [sTilde[i], state.mTilde.get(idx) as bigint]),
  );
  return {
    bbs: state,
    commitmentInit: { commitments, commitmentsProofs, commitmentIndexes: [...commitmentIndexes] },
    finished: false,
    secrets: { committedMessages: commitmentIndexes.map((i) => messages[i]), s, sTilde },
  };
}

/** The challenge of a state from coreProofInit (§5.4). */
export function coreProofChallenge(state: BlindProofState, ph: Uint8Array = EMPTY, apiId: Uint8Array | string = BLIND_API_ID): bigint {
  return proofChallengeCalculate(state.bbs.init, state.commitmentInit, state.bbs.disclosedMessages, state.bbs.disclosedIndexes, ph, apiId);
}

/** CoreProofGen after the challenge (§4.3.4, steps 14–19). Single use (G-10). */
export function coreProofFinalize(state: BlindProofState, challenge: bigint): BlindProofResult {
  if (state.finished) {
    throw new BbsError(
      'CoreProofFinalize: this proof state is already finished. Answering a second challenge with the same random scalars reveals the hidden messages and the commitment randomness (G-10); start again from the init step.',
    );
  }
  const bbsProof = bbs.proofFinalize(state.bbs, challenge);
  const { committedMessages, s, sTilde } = state.secrets;
  const sHat = sTilde.map((st, i) => fr.add(st, fr.mul(challenge, s[i])));
  const addZkpInfo: AddZkpInfo = { committedMessageScalars: [...committedMessages], commitmentRands: [...s] };
  state.finished = true;
  committedMessages.fill(0n);
  s.fill(0n);
  sTilde.fill(0n);
  return { proof: proofToOctets(bbsProof, state.commitmentInit.commitments, sHat), addZkpInfo };
}

/** CoreProofGen (§4.3.4). */
export function coreProofGen(
  PK: Uint8Array,
  signature: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array,
  ph: Uint8Array,
  messages: readonly bigint[],
  disclosedIndexes: readonly number[],
  commitmentIndexes: readonly number[],
  apiId: Uint8Array | string = BLIND_API_ID,
  randomScalars: RandomScalarSource = bbs.calculateRandomScalars,
): BlindProofResult {
  const sig = bbs.octetsToSignature(signature);
  const state = coreProofInit(PK, sig, generators, header, messages, disclosedIndexes, commitmentIndexes, apiId, randomScalars);
  return coreProofFinalize(state, coreProofChallenge(state, ph, apiId));
}

/** CoreProofVerify (§4.3.5). */
export function coreProofVerify(
  PK: Uint8Array,
  proof: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array,
  ph: Uint8Array,
  disclosedMessages: readonly bigint[],
  disclosedIndexes: readonly number[],
  commitmentIndexes: readonly number[],
  apiId: Uint8Array | string = BLIND_API_ID,
): boolean {
  return bbs.failClosed(() => {
    const W = bbs.octetsToPubkey(PK);
    const { bbsProof, commitments, sHat } = octetsToProof(proof, commitmentIndexes.length);
    const U = bbsProof.mHat.length;
    const R = disclosedIndexes.length;
    if (disclosedMessages.length !== R) invalid('CoreProofVerify: disclosed indexes and messages differ in length');
    const L = R + U;
    bbs.assertIndexes(commitmentIndexes, L, 'CoreProofVerify: commitment_indexes');
    bbs.assertIndexes(disclosedIndexes, L, 'CoreProofVerify: disclosed_indexes');
    assertDisjoint(disclosedIndexes, commitmentIndexes, 'CoreProofVerify');
    const position = new Map(bbs.complementIndexes(L, disclosedIndexes).map((j, k) => [j, k]));

    const init = bbs.proofVerifyInit(PK, bbsProof, generators, header, disclosedMessages, disclosedIndexes, apiId);
    const [Y0, Y1] = comDisGenerators(apiId);
    const cp = bbsProof.c;
    // C^_i = Y_0·s^_i + Y_1·m^_k − C_i·cp, with j_k = idx
    const commitmentsProofs = commitmentIndexes.map((idx, i) =>
      bbs.msmPublic([Y0, Y1, commitments[i]], [sHat[i], bbsProof.mHat[position.get(idx) as number], fr.neg(cp)]),
    );
    const challenge = proofChallengeCalculate(
      init,
      { commitments, commitmentsProofs, commitmentIndexes: [...commitmentIndexes] },
      disclosedMessages,
      disclosedIndexes,
      ph,
      apiId,
    );
    if (challenge !== cp) return false;
    return bbs.proofPairingCheck(bbsProof.Abar, bbsProof.Bbar, W);
  });
}

export interface BlindProofGenOptions {
  /** Tests only: the draft's mocked random scalars. Leave unset in real use. */
  randomScalars?: RandomScalarSource;
}

/** BlindProofGen (§4.2.3) up to the challenge. Committed messages keep index L + 1 + i in the state. */
export function blindProofInit(
  PK: Uint8Array,
  signature: Uint8Array,
  header: Uint8Array = EMPTY,
  issuerMessages: readonly BlindMessage[] = [],
  blindMessages: readonly BlindMessage[] = [],
  issuerMessageDisclosures: readonly Disclosure[] = [],
  blindMessageDisclosures: readonly Disclosure[] = [],
  secretProverBlind: bigint = 0n,
  opts: BlindProofGenOptions = {},
): BlindProofState {
  const L = issuerMessages.length;
  const M = blindMessages.length;
  if (issuerMessageDisclosures.length !== L) invalid('BlindProofGen: one issuer disclosure per issuer message');
  if (blindMessageDisclosures.length !== M) invalid('BlindProofGen: one blind disclosure per blind message');
  assertDisclosures(issuerMessageDisclosures, 'BlindProofGen: issuer_message_disclosures');
  assertDisclosures(blindMessageDisclosures, 'BlindProofGen: blind_message_disclosures');
  bbs.assertScalar(secretProverBlind, 'BlindProofGen: secret_prover_blind');

  const { generators, blindGenerators } = interfaceGenerators(L, M);
  const proofScalars = [
    ...messagesToScalars(issuerMessages, BLIND_API_ID),
    secretProverBlind,
    ...messagesToScalars(blindMessages, BLIND_API_ID),
  ];
  const disclosed = [
    ...indexesOf(issuerMessageDisclosures, 'DISCLOSE'),
    ...indexesOf(blindMessageDisclosures, 'DISCLOSE').map((i) => blindMessageIndex(L, i)),
  ];
  const committed = [
    ...indexesOf(issuerMessageDisclosures, 'COMMIT'),
    ...indexesOf(blindMessageDisclosures, 'COMMIT').map((i) => blindMessageIndex(L, i)),
  ];
  return coreProofInit(
    PK,
    bbs.octetsToSignature(signature),
    [...generators, ...blindGenerators],
    header,
    proofScalars,
    disclosed,
    committed,
    BLIND_API_ID,
    opts.randomScalars ?? bbs.calculateRandomScalars,
  );
}

/** The challenge of a state from blindProofInit. HALP puts its own transcript in `ph` (decision D2). */
export function blindProofChallenge(state: BlindProofState, ph: Uint8Array = EMPTY): bigint {
  return coreProofChallenge(state, ph, BLIND_API_ID);
}

/** BlindProofGen (§4.2.3). Returns the proof and add_zkp_info (keep the latter private). */
export function blindProofGen(
  PK: Uint8Array,
  signature: Uint8Array,
  header: Uint8Array = EMPTY,
  ph: Uint8Array = EMPTY,
  issuerMessages: readonly BlindMessage[] = [],
  blindMessages: readonly BlindMessage[] = [],
  issuerMessageDisclosures: readonly Disclosure[] = [],
  blindMessageDisclosures: readonly Disclosure[] = [],
  secretProverBlind: bigint = 0n,
  opts: BlindProofGenOptions = {},
): BlindProofResult {
  const state = blindProofInit(
    PK, signature, header, issuerMessages, blindMessages,
    issuerMessageDisclosures, blindMessageDisclosures, secretProverBlind, opts,
  );
  return coreProofFinalize(state, blindProofChallenge(state, ph));
}

/**
 * BlindProofVerify (§4.2.4). `messageDisclosures` lists DISCLOSE / HIDE / COMMIT for the Issuer's
 * messages and then the committed ones (the prover blind is not listed). `disclosedMessages` are the
 * disclosed ones in that order.
 */
export function blindProofVerify(
  PK: Uint8Array,
  proof: Uint8Array,
  header: Uint8Array = EMPTY,
  ph: Uint8Array = EMPTY,
  issuerKnownMessagesNo = 0,
  disclosedMessages: readonly BlindMessage[] = [],
  messageDisclosures: readonly Disclosure[] = [],
): boolean {
  return bbs.failClosed(() => {
    if (!(proof instanceof Uint8Array) || proof.length < 8) return false;
    if (!Number.isSafeInteger(issuerKnownMessagesNo) || issuerKnownMessagesNo < 0) return false;
    const bbsLen = bbs.os2ip(proof.subarray(0, 8));
    if (bbsLen < BigInt(bbs.PROOF_LEN_FLOOR) || bbsLen > BigInt(proof.length - 8)) return false;
    const rest = Number(bbsLen) - bbs.PROOF_LEN_FLOOR;
    if (rest % bbs.OCTET_SCALAR_LENGTH !== 0) return false;
    const proofMsgsNo = rest / bbs.OCTET_SCALAR_LENGTH + disclosedMessages.length;
    if (proofMsgsNo === 0) return false;
    const total = proofMsgsNo - 1;
    if (issuerKnownMessagesNo > total) return false;
    if (messageDisclosures.length !== total) return false;
    assertDisclosures(messageDisclosures, 'BlindProofVerify: message_disclosures');
    const disclosed = indexesOf(messageDisclosures, 'DISCLOSE');
    const committed = indexesOf(messageDisclosures, 'COMMIT');
    if (disclosed.length !== disclosedMessages.length) return false;
    const proofIndex = (i: number): number => (i < issuerKnownMessagesNo ? i : i + 1);

    const { generators, blindGenerators } = interfaceGenerators(issuerKnownMessagesNo, total - issuerKnownMessagesNo);
    const scalars = messagesToScalars(disclosedMessages, BLIND_API_ID);
    return coreProofVerify(
      PK, proof, [...generators, ...blindGenerators], header, ph, scalars,
      disclosed.map(proofIndex), committed.map(proofIndex), BLIND_API_ID,
    );
  });
}
