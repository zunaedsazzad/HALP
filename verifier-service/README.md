Verifier service (Fastify + TypeScript)

Run:

npm install
VERIFIER_DOMAIN=localhost npm run dev      # required (G-12): the exact host wallets reach this verifier at

Required configuration (the service refuses to start without the first three):

| Variable | Rule | Development (`NODE_ENV=development`) |
|---|---|---|
| `VERIFIER_DOMAIN` | the exact host wallets reach this verifier at (G-12) | `localhost` + warning |
| `VERIFIER_ID_SCOPE` | optional: `permanent` (default) = one ID per holder, the same at every login; `daily` = a new ID per holder every UTC day (`docs/daily-ids.md`). Anything else refuses to start. Choose it before the first login: wallets pin the type, and bans do not carry over | `permanent` |
| `JWT_SECRET` | ≥ 32 bytes, not a known placeholder (G-9); `openssl rand -base64 48` | random per process + warning |
| `ADMIN_API_KEY` | ≥ 32 bytes, not a known placeholder (G-2) | random per process, printed once + warning |
| `ISSUER_PUBLIC_KEYS` | comma-separated compressed G2 hex of the trusted issuers; needed to verify any proof (503 otherwise) | — |
| `VERIFIER_REGISTRY_KEY` | base64 Ed25519 seed; the registry lists its public key for this domain (G-1b). `node -e "console.log(require('wallet-sdk').generateRegistryKeyPair())"` | random per process; the line to paste into the registry's `REGISTRY_VERIFIERS` is printed |
| `VK_SHA256_D1` | SHA-256 fingerprint of the trusted Groth16 verification key WITH δ1 (R-3; A1 since 2026-12-26): the value in `circuits/verification_key_with_delta1.sha256`. The service loads `circuits/verification_key_with_delta1.json` and also checks γ2 = G2 generator, δ1 valid with e(δ1,g2) = e(g1,δ2), IC_ms ≠ 0. Missing, mismatched or failing a check → refuses to start. (`VK_SHA256` alone is refused: it does not cover δ1) | trusts the key on disk (after the checks) and prints its hash |
| `HALP_DATA_DIR` | directory for the challenges / nonces / sessions / revocations logs (G-4), and with daily IDs one `daily-bans-<day>.jsonl` per day, deleted 10 minutes after the day ends | memory only + warning |
| `REGISTRY_SERVICE_URL` | registry base URL; challenges are refused (503) while it is unreachable (G-8) | `http://localhost:3003` |

`VERIFIER_DOMAIN` is required. It is canonicalized (`wallet-sdk` `canonicalizeDomain`) and is the ONLY domain
this verifier issues challenges for and accepts proofs for; a client-supplied `domain` must canonicalize to it
or the request gets 400. Without it the service refuses to start, unless `NODE_ENV=development`, in which case
it falls back to `localhost` with a loud warning.
