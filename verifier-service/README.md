Verifier service (Fastify + TypeScript)

Run:

npm install
VERIFIER_DOMAIN=localhost npm run dev      # required (G-12): the exact host wallets reach this verifier at

Required configuration (the service refuses to start without the first three):

| Variable | Rule | Development (`NODE_ENV=development`) |
|---|---|---|
| `VERIFIER_DOMAIN` | the exact host wallets reach this verifier at (G-12) | `localhost` + warning |
| `JWT_SECRET` | ≥ 32 bytes, not a known placeholder (G-9); `openssl rand -base64 48` | random per process + warning |
| `ADMIN_API_KEY` | ≥ 32 bytes, not a known placeholder (G-2) | random per process, printed once + warning |
| `ISSUER_PUBLIC_KEYS` | comma-separated compressed G2 hex of the trusted issuers; needed to verify any proof (503 otherwise) | — |
| `VERIFIER_REGISTRY_KEY` | base64 Ed25519 seed; the registry lists its public key for this domain (G-1b). `node -e "console.log(require('wallet-sdk').generateRegistryKeyPair())"` | random per process; the line to paste into the registry's `REGISTRY_VERIFIERS` is printed |
| `VK_SHA256` | SHA-256 fingerprint of the trusted Groth16 verification key (R-3): the value in `circuits/verification_key.sha256`. Missing or mismatched → refuses to start | trusts the key on disk and prints its hash |
| `HALP_DATA_DIR` | directory for the challenges / nonces / sessions / revocations logs (G-4) | memory only + warning |
| `REGISTRY_SERVICE_URL` | registry base URL; challenges are refused (503) while it is unreachable (G-8) | `http://localhost:3003` |

`VERIFIER_DOMAIN` is required. It is canonicalized (`wallet-sdk` `canonicalizeDomain`) and is the ONLY domain
this verifier issues challenges for and accepts proofs for; a client-supplied `domain` must canonicalize to it
or the request gets 400. Without it the service refuses to start, unless `NODE_ENV=development`, in which case
it falls back to `localhost` with a loud warning.
