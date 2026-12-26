/**
 * HALP wallet SDK — Stack N (hidden-ms binding).
 *
 *   Issuance : BlindIssuance  (holderCommit → issuerBlindSign → holderUnblind)
 *   Login    : Groth16Committed.openCommittedProver (wallet) / loadVerifierKey (website)
 *              AuthOrchestrator.proveAuth / toWire / parseAuthPackage / verifyLogin
 *              Leg A = BbsNoble hidden-ms PoK, Leg B = Groth16 over circuits/halp-auth.circom with
 *              ms as a committed public input, linked to Leg A by one shared Schnorr response (A1)
 *
 * The legacy Stack L (mattr BBS+, static Baby JubJub commitment) was removed;
 * it is recoverable from the git tag `stack-l-final`. Leg B moved from BN254 / Baby JubJub
 * to BLS12-381 / Jubjub in 2026-12 (docs/leg-b-curve-migration.md). Leg C (the cross-group proof
 * into a Jubjub commitment) was replaced by the D-link on 2026-12-26 (docs/a1-migration.md).
 */

// ── Stack N protocol modules (namespaced) ────────────────────────────────────
export * as BbsNoble from './bbs-noble';                 // BBS+ on BLS12-381: blind issuance + transcript PoK (Leg A)
export * as BlindIssuance from './blind-issuance';       // blind BBS+ issuance (wallet ↔ issuer)
export * as Groth16Committed from './groth16-committed'; // Groth16 with ms as a committed public input (D, C'); key checks incl. the δ1 pin
export * as AuthOrchestrator from './auth-orchestrator'; // Leg A + Groth16 + D-link under one Fiat–Shamir challenge

// ── Supporting utilities ─────────────────────────────────────────────────────
export { default as MasterSecretManager, MasterSecretManager as MasterSecretManagerClass } from './master-secret-manager'; // singleton instance (as before)
export type { MasterSecretMetadata } from './master-secret-manager';
export { PoseidonHash, poseidonHash, POSEIDON_MAX_INPUTS } from './poseidon-hash'; // circuit-matching Poseidon over BLS12-381 Fr (the circuit's hash)
export { NullifierManager } from './nullifier-manager';
export type { NullifierData } from './nullifier-manager';
export { credentialToMessages, getMessageLabels } from './bbs-proof-utils';
export * from './crypto-utils';                          // FieldOperations (ms uniform mod q), G1Operations, …
export { canonicalizeDomain, domainFromOrigin, loginDomain, DomainError, DomainMismatchError } from './domain'; // G-12: one login-domain definition
export { utcDay, dayEndMs, isDay, loginDay, DAY_MS, DAY_GRACE_MS, DayMismatchError } from './domain'; // daily IDs: the day comes from the wallet's own clock
export type { IdScope } from './domain';
export * from './id-scope';       // daily IDs: what a login proves for (loginTarget), and the ID type pinned per website
export * from './storage';        // G-4: append-only JSONL logs (+ hash chain), openLog(HALP_DATA_DIR)
export * from './secrets';        // required secrets (≥ 32 bytes, dev → random), constant-time compare
export * from './registry-auth';  // G-1b: Ed25519-signed registry writes
export * from './vk-pin';         // R-3: VK_SHA256 pinning of the Groth16 verification key
