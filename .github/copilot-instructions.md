# HALP System - AI Agent Instructions

Full reference: [HALP_SYSTEM_OVERVIEW.md](../HALP_SYSTEM_OVERVIEW.md).

## System Overview

HALP is a **privacy-preserving authentication system** over W3C Verifiable Credentials:
- **Blind BBS+ issuance** on BLS12-381 (`wallet-sdk/src/bbs-noble.ts`, `blind-issuance.ts`, hand-rolled on `@noble/curves`); the master secret `ms` is BBS+ message 0 and the issuer never sees it
- **Groth16 SNARK** (`snarkjs`, `circuits/halp-auth.circom`) for per-session pseudonyms and per-domain nullifiers (no revocation proof inside: the verifier checks a ban list)
- **Cross-group equality proof (Leg C)** (`crossgroup-bounded.ts`) binding the BBS+ `ms` to the SNARK's per-session Jubjub commitment, under **one Fiat–Shamir challenge** (`auth-orchestrator.ts`)
- **Per-domain ban lists** of revoked nullifiers (`registry-service`); the verifier looks `Nf` up at every login and fails closed
- **Poseidon** (`PoseidonHash` in `wallet-sdk`) wherever values must match the circuit

`@mattrglobal/bbs-signatures` and the static-commitment design ("Stack L") were removed; they live only at git tag `stack-l-final`. Do not reintroduce them.

## Architecture & Service Boundaries

| Component | Port | Technology | Responsibility | Status |
|---|---|---|---|---|
| `wallet-sdk` | - | TypeScript lib | All protocol crypto | complete, tested |
| `registry-service` | 3003 | Fastify | Per-domain ban lists, signed writes, audit log | running |
| `verifier-service` | 3002 | Fastify | Challenges, revocation, IDS, sessions/JWT | running; `/proof/verify/hybrid` = 501 |
| `issuer-service` | 3001 | Fastify | DID, request queue | running; `/credentials/approve` = 501 |
| `wallet-service` | 3004 | Express | Credential storage | running; `/request-credential`, `/authenticate` = 501 |

The 501 routes are Stage 5/6: wire `BlindIssuance` (issuer/wallet) and `AuthOrchestrator.proveAuth/verifyAuth` + Groth16 (wallet/verifier).

## Critical Cryptographic Flows

### Issuance
1. Wallet `holderCommit(ms)` → `{C = h0^s'·h1^ms, PoK}`
2. Issuer `issuerBlindSign(sk, msg, VC)` → `{A, e, s''}`
3. Wallet `holderUnblind` → signature `(A, e, s)` over `[ms, attrs…]`

### Authentication
1. Verifier issues `{challengeId, challenge}`
2. Wallet: `proveAuth` (Leg A hidden-`ms` BBS+ proof + Leg C, one challenge) and Groth16 (Leg B) on the fresh `C_bj` via `snarkLegBInputs`
3. Verifier: `verifyAuth` with a **pinned** issuer key, `groth16.verify`, nonce single-use, ban-list lookup of `Nf`

## Developer Workflows

```bash
cd wallet-sdk && npm install && npm run build      # build FIRST: services depend on file:../wallet-sdk
npx tsc -p tsconfig.test.json && for t in _tbuild/test/*.test.js; do node $t; done; rm -rf _tbuild
node e2e-halp.mjs                                  # full login (Leg A, D-link, Groth16) + mix-and-match rejections
../evaluation/run-all.sh                           # whole evaluation → evaluation/results/ (tables, figures)
cd ../registry-service && npm run dev              # likewise for each service
```

Circuit (only if modifying `circuits/halp-auth.circom`): `circuits/build-circuit.sh`, then copy
`halp-auth.wasm`, `halp-auth_final.zkey`, `verification_key.json` to `wallet-sdk/circuits/` and
`verification_key.json` to `verifier-service/circuits/` (the benches load it from there).

## Key Implementation Patterns

- **BBS+ scalar layout**: scalar 0 = `ms` (never revealed), scalar i+1 = `messageToScalar(credentialToMessages(VC)[i])` (`bbs-proof-utils.ts`). Signer, prover and verifier must agree.
- **Nullifier**: `Poseidon(ms, domainHash) mod 2^252` (`PoseidonHash.deriveNullifier`); the circuit's `LessThan(252)` needs the mask.
- **`ms` range**: `< 2^128` (`FieldOperations.MS_BITS`). The circuit's `Num2Bits(129)` is what makes Leg C sound — never relax it.
- **SNARK inputs** are decimal strings, not hex; public-signal order is in `verifier-service/src/services/auth-checks.ts`.
- **Never send** `AuthPackage.blindingFactorHex` to the verifier.
- Poseidon: always `circomlibjs` (`PoseidonHash.init()` before sync use).

### Environment Variables
- `JWT_SECRET`: verifier JWT signing secret (set by `scripts/start-all-services.ps1`)
- `REGISTRY_SERVICE_URL`: override registry endpoint (default `http://localhost:3003`)

## Common Pitfalls

1. Build `wallet-sdk` before the services.
2. Registry service initializes its tree asynchronously at startup.
3. In-memory state everywhere: restarts drop keys, credentials, challenges and the tree.
4. `BigInt` serialization: `.toString()` for decimal, `.toString(16).padStart(64,'0')` for hex.
