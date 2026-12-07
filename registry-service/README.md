Registry service (Fastify + TypeScript)

Run:

npm install
npm run dev

Revocation registry: **one indexed Merkle tree per domainHash** (G-1b), writes signed by that domain's
verifier (Ed25519), and a hash-chained audit log replayed at every start (G-4).

Required configuration (refuses to start without it unless `NODE_ENV=development`):

| Variable | Meaning |
|---|---|
| `REGISTRY_VERIFIERS` | JSON `[{"domain":"bank.example","publicKey":"<base64 Ed25519 public key>"}]` — who may ban in which domain. Generate a pair with `node -e "console.log(require('wallet-sdk').generateRegistryKeyPair())"`; the seed goes to that verifier's `VERIFIER_REGISTRY_KEY` |
| `HALP_DATA_DIR` | directory for `registry-audit.jsonl` (append-only, fsync, hash-chained). A broken chain or a root that does not replay stops the service |

Endpoints: `GET /merkle/root?domainHash=…`, `POST /merkle/proof {leaf, domainHash}`,
`POST /nullifiers/check {nullifier, domainHash}`, `POST /nullifiers/register` (signed: `domainHash,
nullifier, ts, nonce, reason, signature` — see `wallet-sdk/src/registry-auth.ts`; 401 / 403 / 409),
`GET /nullifiers/stats`. The static UI's register form is unsigned and is refused (Stage 6 UI work).
