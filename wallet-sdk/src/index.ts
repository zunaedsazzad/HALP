export { default as CredentialManager } from './credential-manager';
export { default as ProofGenerator } from './proof-generator';
export * from './pseudonym-deriver';
export { default as EnhancedCredentialManager } from './credential-manager-enhanced';
export { default as MasterSecretManager } from './master-secret-manager';
export { default as CommitmentProtocol } from './commitment-protocol';
export { TrustedSetup, default as PublicParametersManager } from './public-parameters';
export * from './crypto-utils';

// Baby JubJub Commitment (unified commitment scheme)
export { 
  default as BabyJubCommitment,
  BabyJubCommitment as BabyJubCommitmentClass,
  BabyJubPoint,
  BabyJubCommitmentData,
  BabyJubSchnorrProof
} from './babyjub-commitment';

// Authentication Protocol Exports
export { default as PoseidonHash } from './poseidon-hash';
export { default as NullifierManager } from './nullifier-manager';
export { default as AuthProofGenerator, AuthProofGenerator as AuthProofGeneratorClass } from './auth-proof-generator';
export * from './auth-types';
export * from './bbs-proof-utils';

// Hybrid Proof Generation (SNARK + BBS+)
export {
  default as HybridProofGenerator,
  HybridProofGenerator as HybridProofGeneratorClass,
  HybridAuthProof,
  HybridAuthPackage,
  SnarkPublicInputs,
  StoredCredential,
  BBSSelectiveDisclosureProof
} from './hybrid-proof-generator';

// ── Option 1: hidden-ms cross-group binding (Stages 1–3) ──────────────────────
// Namespaced to avoid name collisions with the legacy exports above.
export * as BbsNoble from './bbs-noble';          // hand-rolled BBS+ (blind issuance + transcript PoK)
export * as BabyJub from './babyjub-noble';       // Baby JubJub over @noble/curves
export * as CrossGroup from './crossgroup-bounded';   // Leg C: bounded-response cross-group equality
export * as CrossGroupBits from './crossgroup-eq-bits'; // Leg C baseline: bit decomposition (slow; evaluation only)
export * as BlindIssuance from './blind-issuance'; // blind BBS+ issuance (wallet ↔ issuer)
export * as AuthOrchestrator from './auth-orchestrator'; // Legs A+C under one Fiat–Shamir challenge

