/**
 * HALP wallet SDK — Stack N (hidden-ms cross-group binding).
 *
 *   Issuance : BlindIssuance  (holderCommit → issuerBlindSign → holderUnblind)
 *   Login    : AuthOrchestrator.proveAuth / verifyAuth / snarkLegBInputs
 *              Leg A = BbsNoble hidden-ms PoK, Leg C = CrossGroup (bounded),
 *              Leg B = Groth16 over circuits/halp-auth.circom (snarkjs, caller-side)
 *
 * The legacy Stack L (mattr BBS+, static Baby JubJub commitment) was removed;
 * it is recoverable from the git tag `stack-l-final`.
 */

// ── Stack N protocol modules (namespaced) ────────────────────────────────────
export * as BbsNoble from './bbs-noble';                 // BBS+ on BLS12-381: blind issuance + transcript PoK (Leg A)
export * as BabyJub from './babyjub-noble';              // Baby JubJub over @noble/curves (generators match the circuit)
export * as CrossGroup from './crossgroup-bounded';      // Leg C: bounded-response cross-group equality (shipped)
export * as CrossGroupBits from './crossgroup-eq-bits';  // Leg C baseline: bit decomposition (evaluation only)
export * as BlindIssuance from './blind-issuance';       // blind BBS+ issuance (wallet ↔ issuer)
export * as AuthOrchestrator from './auth-orchestrator'; // Legs A + C under one Fiat–Shamir challenge

// ── Supporting utilities ─────────────────────────────────────────────────────
export { default as MasterSecretManager, MasterSecretManager as MasterSecretManagerClass } from './master-secret-manager'; // singleton instance (as before)
export type { MasterSecretMetadata } from './master-secret-manager';
export { PoseidonHash } from './poseidon-hash';          // circuit-matching Poseidon (nullifier masked to 252 bits)
export { NullifierManager } from './nullifier-manager';
export type { NullifierData } from './nullifier-manager';
export { credentialToMessages, getMessageLabels } from './bbs-proof-utils';
export * from './crypto-utils';                          // FieldOperations (MS_BITS = 128), G1Operations, …
export { canonicalizeDomain, domainFromOrigin, loginDomain, DomainError, DomainMismatchError } from './domain'; // G-12: one login-domain definition
export * from './storage';        // G-4: append-only JSONL logs (+ hash chain), openLog(HALP_DATA_DIR)
export * from './secrets';        // required secrets (≥ 32 bytes, dev → random), constant-time compare
export * from './registry-auth';  // G-1b: Ed25519-signed registry writes
export * from './vk-pin';         // R-3: VK_SHA256 pinning of the Groth16 verification key
