/**
 * bbs-pseudonym.ts — BBS per-verifier linkability (pseudonyms) as specified by
 * draft-irtf-cfrg-bbs-per-verifier-linkability-05, ciphersuite BLS12-381-SHA-256 only, on the Blind
 * BBS code in bbs-cfrg-blind.ts and the BBS -15 core in bbs-cfrg.ts.
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists (docs/pq-migration-plan.md, Phase 3)
 * ----------------------------------------------------
 * This is the CFRG standard pseudonym, built as the BASELINE for the Phase 4 crossover comparison.
 * HALP does not use it: HALP's nullifier Nf = low252(Poseidon(ms, domainHash)), its pseudonym
 * P = Poseidon(ms, nonce, domainHash) and its Groth16 circuit are unchanged, and no HALP module
 * imports this file (nor does src/index.ts export it). Section numbers are those of the -05 draft.
 *
 * Checked against the draft's BLS12-381-SHA-256 vectors (§13.1): test/bbs-pseudonym.test.ts, with
 * the vectors copied into test/vectors/bbs-nym-05-sha256.json. Generators, all 4 commitments, all 7
 * signatures and all 16 proofs (N = 1 and N = 10 nym secrets) match byte for byte.
 *
 * The pseudonym (§5 with the DSTs of §8.3)
 *   OP = hash_to_curve_g1(context_id, api_id)
 *   z  = hash_to_scalar(context_id, api_id || "VECT_NYM_SECRETS")
 *   pseudonym = OP · Σ_{i=0}^{N-1} nym_secrets[i] · z^i
 * The N nym secrets are the last N signed scalars and are never disclosed or committed. The Prover
 * commits to its share prover_nyms; the Signer adds signer_nym_entropy to the last one, so
 * nym_secrets[-1] = prover_nyms[-1] + signer_nym_entropy. N is bound into the signature through the
 * header: every step signs and proves under header || I2OSP(N, 8), so a proof that claims another N
 * fails (§11.2). Against a quantum computer, up to N pseudonyms of one Prover (from N contexts) stay
 * unlinkable even with unlimited computing power, and N + 1 can be linked; with N = 1, two contexts
 * already link (§10.1, checked by the test). HALP's hash-based pseudonym has no such bound (its hiding
 * is computational instead), which is what Phase 4 weighs against cost.
 *
 * Where the -05 text disagrees with its vectors or with itself, this file follows the vectors and the
 * math (docs/pq-claim.md §5.2):
 *   - §5 writes hash_to_curve_g1(context_id) and hash_to_scalar(context_id) without DSTs; §8.3 gives
 *     api_id and api_id || "VECT_NYM_SECRETS". This file follows §8.3; the vectors agree.
 *   - BlindSignWithNym (§7.1.2) derives M = (length − 80)/32, which is already the commitment's
 *     generator count (Q_2 and one J per committed scalar), then creates M + 1 blind generators: one
 *     too many. deserialize_and_validate_commit refuses that count, and blind_generators[-1] would be
 *     a generator no committed scalar uses. This file creates the generators Blind BBS uses, so the
 *     entropy lands on the J of the last prover nym; the printed B and every signature confirm it.
 *   - §10.1 says both "if N > M the pseudonyms will be unlinkable" (M pooled pseudonyms) and "not more
 *     than N" contexts. The second is exact: N pseudonyms of one Prover are unlinkable.
 *   - The §13 mocked random scalars use DSTs with the BBS api_id ("…H2G_HM2S_COMMIT_MOCK_…"), not the
 *     PSEUDONYM one. That only matters for tests; the test passes the printed DSTs.
 *
 * Where this file is stricter than the draft (each case fails closed):
 *   - Every operation needs at least one nym secret; the draft checks N ≥ 1 only when verifying.
 *   - BlindSignWithNym refuses an empty commitment (the Signer would then know the whole nym
 *     secret), a length_nym_vector above the number of committed scalars, and signer_nym_entropy = 0.
 *   - context_id must be a non-empty octet string.
 *   - A pseudonym must decode canonically and be neither the identity nor the base point BP1 (§4.3
 *     defines pseudonyms as neither); the draft checks only the identity.
 *   - Everything bbs-cfrg-blind.ts checks: RAW messages below r, commitment and proof lengths,
 *     at most MAX_MESSAGES signed scalars.
 *
 * Signed scalars, in order: the Issuer's L messages, the prover blind (index L), the Prover's M
 * committed messages (index L + 1 + i), then the N nym secrets (index L + 1 + M + i). Generators:
 * (Q_1, H_1..H_L) from api_id and (Q_2, J_1..J_{M+N}) from "BLIND_" || api_id.
 *
 * Proof generation is split as in the other two files: proofInitWithNym (or coreProofInitWithNym)
 * → proofChallengeWithNym (or proofWithPseudonymChallengeCalculate) → coreProofFinalizeWithNym.
 * The state answers one challenge only (G-10).
 */

import * as bbs from './bbs-cfrg';
import * as blind from './bbs-cfrg-blind';
import { BbsError, concatBytes, fr, octs, utf8 } from './bbs-cfrg';
import type { G1Point, ProofInitRes, RandomScalarSource, Serializable } from './bbs-cfrg';
import type { AddZkpInfo, BlindMessage, BlindProofState, CommitmentInitRes, CommitResult, Disclosure } from './bbs-cfrg-blind';

// ─────────────────────────────────────────────────────────────────────────────
// Interface identifier (§7) and helpers
// ─────────────────────────────────────────────────────────────────────────────

/** api_id of the pseudonym Interface (§7): ciphersuite_id || "H2G_HM2S_PSEUDONYM_". */
export const NYM_API_ID = bbs.CIPHERSUITE_ID + 'H2G_HM2S_PSEUDONYM_';

const EMPTY = new Uint8Array(0);

function invalid(why: string): never {
  throw new BbsError(why);
}

function assertNymCount(n: number, what: string): void {
  if (!Number.isSafeInteger(n) || n < 1) invalid(`${what}: the nym vector length must be an integer of at least 1`);
  if (n > bbs.MAX_MESSAGES) invalid(`${what}: more than ${bbs.MAX_MESSAGES} nym secrets`);
}

function assertContextId(contextId: Uint8Array, what: string): void {
  if (!(contextId instanceof Uint8Array) || contextId.length === 0) invalid(`${what}: context_id must be a non-empty octet string`);
}

/** header || I2OSP(N, 8): binds the length of the nym vector into the signature (§7.1.2, §11.2). */
export function combinedHeader(header: Uint8Array, lengthNymVector: number): Uint8Array {
  assertNymCount(lengthNymVector, 'combined_header');
  return concatBytes(header, bbs.i2osp(lengthNymVector, 8));
}

/** (Q_1, H_1..H_L) from api_id and (Q_2, J_1..J_K) from "BLIND_" || api_id, K = M + N. */
function nymGenerators(L: number, K: number): { generators: G1Point[]; blindGenerators: G1Point[] } {
  if (!Number.isSafeInteger(L) || !Number.isSafeInteger(K) || L < 0 || K < 0) invalid('bad message count');
  if (L + 1 + K > bbs.MAX_MESSAGES) invalid(`more than ${bbs.MAX_MESSAGES} signed scalars`);
  return {
    generators: bbs.createGenerators(L + 1, NYM_API_ID),
    blindGenerators: bbs.createGenerators(K + 1, blind.blindGeneratorsApiId(NYM_API_ID)),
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

/** Indexes must be valid, disjoint, and below the first nym secret (nyms are never disclosed or committed). */
function assertProofIndexes(L: number, n: number, disclosed: readonly number[], committed: readonly number[], what: string): void {
  bbs.assertIndexes(committed, L, `${what}: commitment_indexes`);
  bbs.assertIndexes(disclosed, L, `${what}: disclosed_indexes`);
  const set = new Set(disclosed);
  if (committed.some((i) => set.has(i))) invalid(`${what}: an index is both disclosed and committed`);
  const firstNym = L - n;
  if ([...disclosed, ...committed].some((i) => i >= firstNym)) invalid(`${what}: a nym secret would be disclosed or committed`);
}

// ─────────────────────────────────────────────────────────────────────────────
// Issuance (§7.1)
// ─────────────────────────────────────────────────────────────────────────────

export interface CommitWithNymOptions {
  /** Tests only: the draft's mocked random scalars. Leave unset in real use. */
  randomScalars?: RandomScalarSource;
}

/**
 * CommitWithNym (§7.1.1): commit to the blind messages followed by the Prover's nym share. Returns
 * Blind BBS's (commitment_with_proof, secret_prover_blind); the commitment is 112 + 32·(M + N) octets.
 */
export function commitWithNym(
  blindMessages: readonly BlindMessage[],
  proverNyms: readonly bigint[],
  opts: CommitWithNymOptions = {},
): CommitResult {
  assertNymCount(proverNyms.length, 'CommitWithNym: prover_nyms');
  proverNyms.forEach((x, i) => bbs.assertScalar(x, `CommitWithNym: prover_nyms[${i}]`));
  const scalars = [...blind.messagesToScalars(blindMessages, NYM_API_ID), ...proverNyms];
  const { blindGenerators } = nymGenerators(0, scalars.length);
  return blind.coreCommit(blindGenerators, scalars, NYM_API_ID, opts.randomScalars ?? bbs.calculateRandomScalars);
}

/**
 * B of BlindSignWithNym (§7.1.2, steps 6–10): Blind BBS's B under header || I2OSP(N, 8), plus the
 * signer entropy on the last blind generator, i.e. on the J of the last prover nym.
 */
export function bCalculateWithNym(
  PK: Uint8Array,
  generators: readonly G1Point[],
  blindGenerators: readonly G1Point[],
  commitment: G1Point,
  messageScalars: readonly bigint[],
  header: Uint8Array,
  lengthNymVector: number,
  signerNymEntropy: bigint,
): G1Point {
  bbs.assertScalar(signerNymEntropy, 'BlindSignWithNym: signer_nym_entropy');
  const B = blind.bCalculate(PK, generators, blindGenerators, commitment, messageScalars, combinedHeader(header, lengthNymVector), NYM_API_ID);
  return B.add(bbs.mulG1(blindGenerators[blindGenerators.length - 1], signerNymEntropy));
}

/**
 * BlindSignWithNym (§7.1.2). `lengthNymVector` is the N the Prover declares with its commitment;
 * `signerNymEntropy` should be fresh per Prover (§11.1) and goes back to the Prover with the signature.
 */
export function blindSignWithNym(
  SK: bigint,
  PK: Uint8Array,
  commitmentWithProof: Uint8Array,
  lengthNymVector: number,
  signerNymEntropy: bigint,
  header: Uint8Array = EMPTY,
  messages: readonly BlindMessage[] = [],
): Uint8Array {
  assertNymCount(lengthNymVector, 'BlindSignWithNym: length_nym_vector');
  bbs.assertNonZeroScalar(signerNymEntropy, 'BlindSignWithNym: signer_nym_entropy');
  if (!(commitmentWithProof instanceof Uint8Array) || commitmentWithProof.length === 0) {
    invalid('BlindSignWithNym: no commitment, so no prover nyms (the Signer would know the nym secret)');
  }
  const rest = commitmentWithProof.length - blind.COMMITMENT_LEN_FLOOR;
  if (rest < 0 || rest % bbs.OCTET_SCALAR_LENGTH !== 0) invalid('BlindSignWithNym: commitment_with_proof is not 112 + 32·M octets');
  // M committed scalars (blind messages, then prover nyms) need Q_2 and J_1..J_M: M + 1 generators,
  // not the draft's "M + 1" with its M already one larger (see the file header).
  const M = rest / bbs.OCTET_SCALAR_LENGTH;
  if (lengthNymVector > M) invalid('BlindSignWithNym: length_nym_vector exceeds the number of committed scalars');
  const { generators, blindGenerators } = nymGenerators(messages.length, M);
  const commitment = blind.deserializeAndValidateCommit(commitmentWithProof, blindGenerators, NYM_API_ID);
  const scalars = blind.messagesToScalars(messages, NYM_API_ID);
  const B = bCalculateWithNym(PK, generators, blindGenerators, commitment, scalars, header, lengthNymVector, signerNymEntropy);
  return blind.finalizeBlindSign(SK, B, NYM_API_ID);
}

/**
 * VerifyFinalizeWithNym (§7.1.3): checks the signature and returns nym_secrets, i.e. prover_nyms
 * with the Signer's entropy added to the last one. Throws BbsError (INVALID) if it does not verify.
 */
export function verifyFinalizeWithNym(
  PK: Uint8Array,
  signature: Uint8Array,
  header: Uint8Array,
  messages: readonly BlindMessage[],
  blindMessages: readonly BlindMessage[],
  proverNyms: readonly bigint[],
  signerNymEntropy: bigint = 0n,
  secretProverBlind: bigint = 0n,
): bigint[] {
  const N = proverNyms.length;
  assertNymCount(N, 'VerifyFinalizeWithNym: prover_nyms');
  proverNyms.forEach((x, i) => bbs.assertScalar(x, `VerifyFinalizeWithNym: prover_nyms[${i}]`));
  bbs.assertScalar(signerNymEntropy, 'VerifyFinalizeWithNym: signer_nym_entropy');
  bbs.assertScalar(secretProverBlind, 'VerifyFinalizeWithNym: secret_prover_blind');
  const { generators, blindGenerators } = nymGenerators(messages.length, blindMessages.length + N);
  const nymSecrets = [...proverNyms];
  nymSecrets[N - 1] = fr.add(proverNyms[N - 1], signerNymEntropy);
  const scalars = [
    ...blind.messagesToScalars(messages, NYM_API_ID),
    secretProverBlind,
    ...blind.messagesToScalars(blindMessages, NYM_API_ID),
    ...nymSecrets,
  ];
  if (!bbs.coreVerify(PK, signature, [...generators, ...blindGenerators], combinedHeader(header, N), scalars, NYM_API_ID)) {
    invalid('VerifyFinalizeWithNym: the signature does not verify');
  }
  return nymSecrets;
}

// ─────────────────────────────────────────────────────────────────────────────
// Pseudonyms (§4.3, §5, §8.3)
// ─────────────────────────────────────────────────────────────────────────────

/** (pseudonym, context_id, U): U is Ut when proving (§8.3.1) and Uv when verifying (§8.3.2). */
export interface PseudonymInitRes {
  pseudonym: G1Point;
  contextId: Uint8Array;
  U: G1Point;
}

/** OP and z of a context (§8.3): the pseudonym's base point and evaluation point. */
function contextBase(contextId: Uint8Array, apiId: Uint8Array | string): { OP: G1Point; z: bigint } {
  assertContextId(contextId, 'pseudonym');
  const api = octs(apiId);
  return {
    OP: bbs.hashToCurveG1(contextId, api),
    z: bbs.hashToScalar(contextId, concatBytes(api, utf8('VECT_NYM_SECRETS'))),
  };
}

/** Σ v_i · z^i mod r, by Horner's rule (§8.3 allows any evaluation order). */
function polyEval(v: readonly bigint[], z: bigint): bigint {
  let acc = 0n;
  for (let i = v.length - 1; i >= 0; i--) acc = fr.add(fr.mul(acc, z), v[i]);
  return acc;
}

/** §4.3: a pseudonym is a point of G1 other than the identity and the base point BP1. */
function assertPseudonymPoint(P: G1Point, what: string): void {
  if (P.is0()) invalid(`${what}: the pseudonym is the identity`);
  if (P.equals(bbs.G1.BASE)) invalid(`${what}: the pseudonym is the base point BP1`);
}

/** point_to_octets_g1 of a pseudonym (§4.3): 48 octets. */
export const pseudonymToOctets = (P: G1Point): Uint8Array => bbs.pointToOctetsE1(P);

/** octets_to_point_g1 of a pseudonym (§4.3): canonical, in G1, neither the identity nor BP1. */
export function octetsToPseudonym(b: Uint8Array): G1Point {
  const P = bbs.octetsToPointE1(b);
  assertPseudonymPoint(P, 'octets_to_pseudonym');
  return P;
}

/** The pseudonym of `nymSecrets` for a context (§5, with the DSTs of §8.3). */
export function calculatePseudonym(contextId: Uint8Array, nymSecrets: readonly bigint[], apiId: Uint8Array | string = NYM_API_ID): G1Point {
  assertNymCount(nymSecrets.length, 'CalculatePseudonym: nym_secrets');
  nymSecrets.forEach((x, i) => bbs.assertScalar(x, `CalculatePseudonym: nym_secrets[${i}]`));
  const { OP, z } = contextBase(contextId, apiId);
  const P = bbs.mulG1(OP, polyEval(nymSecrets, z));
  assertPseudonymPoint(P, 'CalculatePseudonym');
  return P;
}

/** PseudonymProofInit (§8.3.1). `randomScalars` are the m~ of the nym secrets. */
export function pseudonymProofInit(
  contextId: Uint8Array,
  nymSecrets: readonly bigint[],
  randomScalars: readonly bigint[],
  apiId: Uint8Array | string = NYM_API_ID,
): PseudonymInitRes {
  assertNymCount(nymSecrets.length, 'PseudonymProofInit: nym_secrets');
  if (randomScalars.length !== nymSecrets.length) invalid('PseudonymProofInit: need one random scalar per nym secret');
  [...nymSecrets, ...randomScalars].forEach((x) => bbs.assertScalar(x, 'PseudonymProofInit: scalar'));
  const { OP, z } = contextBase(contextId, apiId);
  const pseudonym = bbs.mulG1(OP, polyEval(nymSecrets, z));
  const Ut = bbs.mulG1(OP, polyEval(randomScalars, z));
  assertPseudonymPoint(pseudonym, 'PseudonymProofInit');
  if (Ut.is0()) invalid('PseudonymProofInit: Ut is the identity');
  return { pseudonym, contextId: contextId.slice(), U: Ut };
}

/** PseudonymProofVerifyInit (§8.3.2): Uv = OP · Σ m^_i z^i − pseudonym · cp. */
export function pseudonymProofVerifyInit(
  pseudonym: G1Point,
  contextId: Uint8Array,
  nymSecretCommitments: readonly bigint[],
  proofChallenge: bigint,
  apiId: Uint8Array | string = NYM_API_ID,
): PseudonymInitRes {
  assertPseudonymPoint(pseudonym, 'PseudonymProofVerifyInit');
  assertNymCount(nymSecretCommitments.length, 'PseudonymProofVerifyInit: nym_secret_commitments');
  [...nymSecretCommitments, proofChallenge].forEach((x) => bbs.assertScalar(x, 'PseudonymProofVerifyInit: scalar'));
  const { OP, z } = contextBase(contextId, apiId);
  const Uv = bbs.msmPublic([OP, pseudonym], [polyEval(nymSecretCommitments, z), fr.neg(proofChallenge)]);
  if (Uv.is0()) invalid('PseudonymProofVerifyInit: Uv is the identity');
  return { pseudonym, contextId: contextId.slice(), U: Uv };
}

/**
 * ProofWithPseudonymChallengeCalculate (§9.1): serialize(R, i1, msg_i1, ..., Abar, Bbar, D, T1, T2,
 * pseudonym, Ut, domain) ‖ serialize(N, ci_1, C_1, C~_1, ...) ‖ I2OSP(length(ph), 8) ‖ ph, hashed
 * with api_id || "H2S_". context_id enters only through OP, hence through Ut.
 */
export function proofWithPseudonymChallengeCalculate(
  init: ProofInitRes,
  com: CommitmentInitRes,
  nym: PseudonymInitRes,
  disclosedMessages: readonly bigint[],
  disclosedIndexes: readonly number[],
  ph: Uint8Array = EMPTY,
  apiId: Uint8Array | string = NYM_API_ID,
): bigint {
  const R = disclosedIndexes.length;
  if (disclosedMessages.length !== R) invalid('ProofWithPseudonymChallengeCalculate: disclosed indexes and messages differ in length');
  const N = com.commitments.length;
  if (com.commitmentsProofs.length !== N || com.commitmentIndexes.length !== N) {
    invalid('ProofWithPseudonymChallengeCalculate: commitment arrays differ in length');
  }
  const cArr: Serializable[] = [R];
  disclosedIndexes.forEach((i, k) => cArr.push(i, disclosedMessages[k]));
  cArr.push(init.Abar, init.Bbar, init.D, init.T1, init.T2, nym.pseudonym, nym.U, init.domain);
  const comArr: Serializable[] = [N];
  for (let i = 0; i < N; i++) comArr.push(com.commitmentIndexes[i], com.commitments[i], com.commitmentsProofs[i]);
  const cOcts = concatBytes(bbs.serialize(cArr), bbs.serialize(comArr), bbs.i2osp(ph.length, 8), ph);
  return bbs.hashToScalar(cOcts, concatBytes(octs(apiId), utf8('H2S_')));
}

// ─────────────────────────────────────────────────────────────────────────────
// Proofs with a pseudonym (§7.2, §7.3, §8.1, §8.2)
// ─────────────────────────────────────────────────────────────────────────────

/** Prover state between coreProofInitWithNym and coreProofFinalizeWithNym. Single use (G-10). */
export interface NymProofState {
  /** The Blind BBS part. Its bbs.mTilde holds m~_j for every hidden index, the nym secrets' included. */
  readonly blind: BlindProofState;
  /** (pseudonym, context_id, Ut). */
  readonly nym: PseudonymInitRes;
  readonly lengthNymSecrets: number;
}

export interface NymProofResult {
  /** Blind BBS proof format (§5.5.3 of the Blind draft): I2OSP(len, 8) ‖ BBS proof ‖ C_i ‖ s^_i. */
  proof: Uint8Array;
  /** point_to_octets_g1(pseudonym), 48 octets. Sent with the proof. */
  pseudonym: Uint8Array;
  /** add_zkp_info (§7.2): reopens the committed disclosures. Never send it. */
  addZkpInfo: AddZkpInfo;
}

/**
 * CoreProofGenWithNym up to the challenge (§8.1, steps 1–17). The nym secrets are the last
 * `lengthNymSecrets` proof scalars. `randomScalars` is a source or the 5 + U + 2N scalars
 * (r1, r2, e~, r1~, r3~, m~_j1..m~_jU, s_1..s_N, s~_1..s~_N); the nym secrets' m~ (the last
 * length_nym_secrets of the m~ block) also blind the pseudonym proof.
 */
export function coreProofInitWithNym(
  PK: Uint8Array,
  signature: bbs.Signature,
  generators: readonly G1Point[],
  header: Uint8Array,
  contextId: Uint8Array,
  proofScalars: readonly bigint[],
  disclosedIndexes: readonly number[],
  commitmentIndexes: readonly number[],
  lengthNymSecrets: number,
  apiId: Uint8Array | string = NYM_API_ID,
  randomScalars: RandomScalarSource | readonly bigint[] = bbs.calculateRandomScalars,
): NymProofState {
  const L = proofScalars.length;
  assertNymCount(lengthNymSecrets, 'CoreProofGenWithNym: length_nym_secrets');
  if (lengthNymSecrets > L) invalid('CoreProofGenWithNym: more nym secrets than proof scalars');
  assertContextId(contextId, 'CoreProofGenWithNym');
  assertProofIndexes(L, lengthNymSecrets, disclosedIndexes, commitmentIndexes, 'CoreProofGenWithNym');
  const state = blind.coreProofInit(
    PK, signature, generators, combinedHeader(header, lengthNymSecrets), proofScalars,
    disclosedIndexes, commitmentIndexes, apiId, randomScalars,
  );
  const nymIndexes = Array.from({ length: lengthNymSecrets }, (_, i) => L - lengthNymSecrets + i);
  const nym = pseudonymProofInit(
    contextId,
    nymIndexes.map((j) => proofScalars[j]),
    nymIndexes.map((j) => state.bbs.mTilde.get(j) as bigint),
    apiId,
  );
  return { blind: state, nym, lengthNymSecrets };
}

/** The challenge of a state from coreProofInitWithNym (§9.1). */
export function coreProofChallengeWithNym(state: NymProofState, ph: Uint8Array = EMPTY, apiId: Uint8Array | string = NYM_API_ID): bigint {
  const b = state.blind;
  return proofWithPseudonymChallengeCalculate(b.bbs.init, b.commitmentInit, state.nym, b.bbs.disclosedMessages, b.bbs.disclosedIndexes, ph, apiId);
}

/** CoreProofGenWithNym after the challenge (§8.1, steps 20–25). Single use (G-10). */
export function coreProofFinalizeWithNym(state: NymProofState, challenge: bigint): NymProofResult {
  const { proof, addZkpInfo } = blind.coreProofFinalize(state.blind, challenge);
  return { proof, pseudonym: pseudonymToOctets(state.nym.pseudonym), addZkpInfo };
}

/** CoreProofGenWithNym (§8.1). */
export function coreProofGenWithNym(
  PK: Uint8Array,
  signature: Uint8Array,
  generators: readonly G1Point[],
  header: Uint8Array,
  ph: Uint8Array,
  contextId: Uint8Array,
  proofScalars: readonly bigint[],
  disclosedIndexes: readonly number[],
  commitmentIndexes: readonly number[],
  lengthNymSecrets: number,
  apiId: Uint8Array | string = NYM_API_ID,
  randomScalars: RandomScalarSource = bbs.calculateRandomScalars,
): NymProofResult {
  const state = coreProofInitWithNym(
    PK, bbs.octetsToSignature(signature), generators, header, contextId, proofScalars,
    disclosedIndexes, commitmentIndexes, lengthNymSecrets, apiId, randomScalars,
  );
  return coreProofFinalizeWithNym(state, coreProofChallengeWithNym(state, ph, apiId));
}

/** CoreProofVerifyWithNym (§8.2). `pseudonym` is point_to_octets_g1 of the pseudonym. */
export function coreProofVerifyWithNym(
  PK: Uint8Array,
  proof: Uint8Array,
  pseudonym: Uint8Array,
  contextId: Uint8Array,
  lengthNymVector: number,
  generators: readonly G1Point[],
  header: Uint8Array,
  ph: Uint8Array,
  disclosedMessages: readonly bigint[],
  disclosedIndexes: readonly number[],
  commitmentIndexes: readonly number[],
  apiId: Uint8Array | string = NYM_API_ID,
): boolean {
  return bbs.failClosed(() => {
    const W = bbs.octetsToPubkey(PK);
    const P = octetsToPseudonym(pseudonym);
    const { bbsProof, commitments, sHat } = blind.octetsToProof(proof, commitmentIndexes.length);
    const U = bbsProof.mHat.length;
    const R = disclosedIndexes.length;
    if (disclosedMessages.length !== R) invalid('CoreProofVerifyWithNym: disclosed indexes and messages differ in length');
    const L = R + U;
    if (!Number.isSafeInteger(lengthNymVector) || lengthNymVector < 1 || lengthNymVector > U) {
      invalid('CoreProofVerifyWithNym: length_nym_vector is not in 1..U');
    }
    assertProofIndexes(L, lengthNymVector, disclosedIndexes, commitmentIndexes, 'CoreProofVerifyWithNym');
    const position = new Map(bbs.complementIndexes(L, disclosedIndexes).map((j, k) => [j, k]));

    const init = bbs.proofVerifyInit(PK, bbsProof, generators, combinedHeader(header, lengthNymVector), disclosedMessages, disclosedIndexes, apiId);
    const [Y0, Y1] = blind.comDisGenerators(apiId);
    const cp = bbsProof.c;
    // C^_i = Y_0·s^_i + Y_1·m^_k − C_i·cp, with j_k = idx
    const commitmentsProofs = commitmentIndexes.map((idx, i) =>
      bbs.msmPublic([Y0, Y1, commitments[i]], [sHat[i], bbsProof.mHat[position.get(idx) as number], fr.neg(cp)]),
    );
    // The nym secrets are the last length_nym_vector hidden scalars: hats[-length_nym_vector].
    const nym = pseudonymProofVerifyInit(P, contextId, bbsProof.mHat.slice(U - lengthNymVector), cp, apiId);
    const challenge = proofWithPseudonymChallengeCalculate(
      init,
      { commitments, commitmentsProofs, commitmentIndexes: [...commitmentIndexes] },
      nym,
      disclosedMessages,
      disclosedIndexes,
      ph,
      apiId,
    );
    if (challenge !== cp) return false;
    return bbs.proofPairingCheck(bbsProof.Abar, bbsProof.Bbar, W);
  });
}

export interface NymProofGenOptions {
  /** Tests only: the draft's mocked random scalars. Leave unset in real use. */
  randomScalars?: RandomScalarSource;
}

/** ProofGenWithNym (§7.2) up to the challenge. The nym secrets keep index L + 1 + M + i in the state. */
export function proofInitWithNym(
  PK: Uint8Array,
  signature: Uint8Array,
  header: Uint8Array,
  nymSecrets: readonly bigint[],
  contextId: Uint8Array,
  issuerMessages: readonly BlindMessage[] = [],
  blindMessages: readonly BlindMessage[] = [],
  issuerMessageDisclosures: readonly Disclosure[] = [],
  blindMessageDisclosures: readonly Disclosure[] = [],
  secretProverBlind: bigint = 0n,
  opts: NymProofGenOptions = {},
): NymProofState {
  const L = issuerMessages.length;
  const M = blindMessages.length;
  const N = nymSecrets.length;
  if (issuerMessageDisclosures.length !== L) invalid('ProofGenWithNym: one issuer disclosure per issuer message');
  if (blindMessageDisclosures.length !== M) invalid('ProofGenWithNym: one blind disclosure per blind message');
  assertDisclosures(issuerMessageDisclosures, 'ProofGenWithNym: issuer_message_disclosures');
  assertDisclosures(blindMessageDisclosures, 'ProofGenWithNym: blind_message_disclosures');
  assertNymCount(N, 'ProofGenWithNym: nym_secrets');
  nymSecrets.forEach((x, i) => bbs.assertScalar(x, `ProofGenWithNym: nym_secrets[${i}]`));
  bbs.assertScalar(secretProverBlind, 'ProofGenWithNym: secret_prover_blind');
  assertContextId(contextId, 'ProofGenWithNym');

  const { generators, blindGenerators } = nymGenerators(L, M + N);
  const proofScalars = [
    ...blind.messagesToScalars(issuerMessages, NYM_API_ID),
    secretProverBlind,
    ...blind.messagesToScalars(blindMessages, NYM_API_ID),
    ...nymSecrets,
  ];
  // Only issuer and blind messages can be disclosed or committed; the nym secrets never are.
  const disclosed = [
    ...indexesOf(issuerMessageDisclosures, 'DISCLOSE'),
    ...indexesOf(blindMessageDisclosures, 'DISCLOSE').map((i) => blind.blindMessageIndex(L, i)),
  ];
  const committed = [
    ...indexesOf(issuerMessageDisclosures, 'COMMIT'),
    ...indexesOf(blindMessageDisclosures, 'COMMIT').map((i) => blind.blindMessageIndex(L, i)),
  ];
  return coreProofInitWithNym(
    PK, bbs.octetsToSignature(signature), [...generators, ...blindGenerators], header, contextId,
    proofScalars, disclosed, committed, N, NYM_API_ID, opts.randomScalars ?? bbs.calculateRandomScalars,
  );
}

/** The challenge of a state from proofInitWithNym. */
export function proofChallengeWithNym(state: NymProofState, ph: Uint8Array = EMPTY): bigint {
  return coreProofChallengeWithNym(state, ph, NYM_API_ID);
}

/** ProofGenWithNym (§7.2): the proof, the pseudonym for `contextId`, and add_zkp_info (keep it private). */
export function proofGenWithNym(
  PK: Uint8Array,
  signature: Uint8Array,
  header: Uint8Array,
  ph: Uint8Array,
  nymSecrets: readonly bigint[],
  contextId: Uint8Array,
  issuerMessages: readonly BlindMessage[] = [],
  blindMessages: readonly BlindMessage[] = [],
  issuerMessageDisclosures: readonly Disclosure[] = [],
  blindMessageDisclosures: readonly Disclosure[] = [],
  secretProverBlind: bigint = 0n,
  opts: NymProofGenOptions = {},
): NymProofResult {
  const state = proofInitWithNym(
    PK, signature, header, nymSecrets, contextId, issuerMessages, blindMessages,
    issuerMessageDisclosures, blindMessageDisclosures, secretProverBlind, opts,
  );
  return coreProofFinalizeWithNym(state, proofChallengeWithNym(state, ph));
}

/**
 * ProofVerifyWithNym (§7.3). `messageDisclosures` lists DISCLOSE / HIDE / COMMIT for the Issuer's
 * messages and then the committed ones (neither the prover blind nor the nym secrets are listed);
 * `disclosedMessages` are the disclosed ones in that order. `lengthNymVector` is the N the Verifier
 * expects; a proof made with another N fails, because N is part of the signed header.
 */
export function proofVerifyWithNym(
  PK: Uint8Array,
  proof: Uint8Array,
  header: Uint8Array,
  ph: Uint8Array,
  pseudonym: Uint8Array,
  contextId: Uint8Array,
  lengthNymVector: number,
  issuerKnownMessagesNo = 0,
  disclosedMessages: readonly BlindMessage[] = [],
  messageDisclosures: readonly Disclosure[] = [],
): boolean {
  return bbs.failClosed(() => {
    if (!(proof instanceof Uint8Array) || proof.length < 8) return false;
    if (!Number.isSafeInteger(issuerKnownMessagesNo) || issuerKnownMessagesNo < 0) return false;
    if (!Number.isSafeInteger(lengthNymVector) || lengthNymVector < 1) return false;
    const bbsLen = bbs.os2ip(proof.subarray(0, 8));
    if (bbsLen < BigInt(bbs.PROOF_LEN_FLOOR) || bbsLen > BigInt(proof.length - 8)) return false;
    const rest = Number(bbsLen) - bbs.PROOF_LEN_FLOOR;
    if (rest % bbs.OCTET_SCALAR_LENGTH !== 0) return false;
    const proofMsgsNo = rest / bbs.OCTET_SCALAR_LENGTH + disclosedMessages.length;
    if (proofMsgsNo === 0) return false;
    const total = proofMsgsNo - 1 - lengthNymVector;
    if (total < 0) return false;
    if (issuerKnownMessagesNo > total) return false;
    if (messageDisclosures.length !== total) return false;
    assertDisclosures(messageDisclosures, 'ProofVerifyWithNym: message_disclosures');
    const disclosed = indexesOf(messageDisclosures, 'DISCLOSE');
    const committed = indexesOf(messageDisclosures, 'COMMIT');
    if (disclosed.length !== disclosedMessages.length) return false;
    const proofIndex = (i: number): number => (i < issuerKnownMessagesNo ? i : i + 1);

    const { generators, blindGenerators } = nymGenerators(issuerKnownMessagesNo, total - issuerKnownMessagesNo + lengthNymVector);
    const scalars = blind.messagesToScalars(disclosedMessages, NYM_API_ID);
    return coreProofVerifyWithNym(
      PK, proof, pseudonym, contextId, lengthNymVector, [...generators, ...blindGenerators], header, ph,
      scalars, disclosed.map(proofIndex), committed.map(proofIndex), NYM_API_ID,
    );
  });
}
