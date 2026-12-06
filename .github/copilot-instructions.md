# HALP System - AI Agent Instructions

## System Overview

HALP is a **privacy-preserving authentication system** implementing W3C Verifiable Credentials with:
- **zk-SNARK proofs** (Groth16 via `snarkjs`) for anonymous authentication
- **BBS+ signatures** (`@mattrglobal/bbs-signatures`) for selective disclosure
- **Indexed Merkle Trees** for nullifier registry (replay protection)
- **Poseidon hashing** (`circomlibjs`) for circuit-compatible cryptography

## Architecture & Service Boundaries

```
wallet-sdk (core crypto) → wallet-service (:3004) → issuer-service (:3001)
                                                  → verifier-service (:3002)
                                                  → registry-service (:3003)
```

| Service | Port | Technology | Key Responsibility |
|---------|------|------------|-------------------|
| `issuer-service` | 3001 | Fastify | Issues W3C VCs with BBS+ signatures |
| `verifier-service` | 3002 | Fastify | Verifies SNARK proofs, issues JWT tokens |
| `registry-service` | 3003 | Fastify | Merkle tree for nullifier tracking |
| `wallet-service` | 3004 | Express | Web UI + credential management |
| `wallet-sdk` | - | TypeScript lib | Core crypto, proof generation (used by all services) |

## Critical Cryptographic Flows

### Credential Issuance (see [CREDENTIAL_ISSUANCE_FLOW.md](../CREDENTIAL_ISSUANCE_FLOW.md))
1. Wallet generates `commitment = Poseidon(masterSecret, blindingFactor)`
2. Issuer signs credential with BBS+ including commitment as `message[0]`
3. This binds credential to holder's master secret

### Authentication (see [AUTHENTICATION_FLOW.md](../AUTHENTICATION_FLOW.md))
1. Verifier issues challenge with current `registryRoot`
2. Wallet generates SNARK proof (`circuits/halp-auth.circom`)
3. Verifier validates SNARK + checks nullifier not in registry

## Developer Workflows

### Starting Services
```powershell
.\scripts\start-all-services.ps1   # Starts all 4 services as background jobs
Get-Job                            # Check status
Receive-Job -Name issuer -Keep     # View logs
Stop-Job *; Remove-Job *           # Stop all
```

### Building Components
```powershell
# wallet-sdk must be built FIRST (other services depend on it)
cd wallet-sdk && npm run build

# Services use ts-node-dev in dev mode
cd issuer-service && npm run dev
```

### Circuit Compilation (only if modifying `circuits/halp-auth.circom`)
```powershell
cd circuits
.\build-circuit.ps1 -UseHermezPtau  # Downloads production Powers of Tau
# Outputs: halp-auth.wasm, halp-auth_final.zkey, verification_key.json
```

### Testing
```powershell
.\scripts\smoke-test.ps1           # Quick health check
.\scripts\test-full-flow.ps1       # Full E2E with real SNARK proofs
```

## Key Implementation Patterns

### Poseidon Hash (Circuit Compatibility)
Always use `circomlibjs` for Poseidon - never roll your own:
```typescript
// wallet-sdk/src/poseidon-hash.ts pattern
import { buildPoseidon } from 'circomlibjs';
await PoseidonHash.init();  // Required before use
const hash = PoseidonHash.hash2(a, b);
```

### BBS+ Message Array Order
When signing with commitment binding, message order is critical:
```typescript
// issuer-service/src/services/bbs-plus-signer.ts
const messages = [commitmentBytes, ...credentialMessages];  // commitment is message[0]
```

### SNARK Circuit Inputs
Circuit expects decimal strings, not hex (see `hybrid-proof-generator.ts:349`):
```typescript
// Convert BigInt to decimal string for snarkjs
const circuitInputs = {
  masterSecret: masterSecret.toString(),  // decimal, NOT hex
  // ...
};
```

### Environment Variables
- `JWT_SECRET`: Shared secret for JWT token validation (set by `start-all-services.ps1`)
- `REGISTRY_SERVICE_URL`: Override registry endpoint (default: `http://localhost:3003`)

## File Organization Conventions

- Service entry: `src/app.ts` (Fastify setup)
- Routes: `src/routes/*.ts` (endpoint handlers)
- Services: `src/services/*.ts` (business logic)
- Circuit artifacts: `circuits/build/` → copied to `wallet-sdk/circuits/`

## Common Pitfalls

1. **Build Order**: Always build `wallet-sdk` before services (they use `file:../wallet-sdk`)
2. **Poseidon Init**: Call `PoseidonHash.init()` before any hash operations
3. **Merkle Tree Init**: Registry service initializes tree asynchronously at startup
4. **Circuit Files**: `halp-auth.wasm` and `halp-auth_final.zkey` must be in `wallet-sdk/circuits/`
5. **BigInt Serialization**: Use `.toString()` for decimal, `.toString(16).padStart(64,'0')` for hex
