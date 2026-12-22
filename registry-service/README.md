Registry service (Fastify + TypeScript)

Run:

npm install
npm run dev

Revocation registry: **one ban list per domainHash** (G-1b), writes signed by that domain's
verifier (Ed25519), and a hash-chained audit log replayed at every start (G-4). The verifier asks
`/nullifiers/check` at every login; the login circuit does not check bans. (Until 2026-12-23 each list
was an indexed Merkle tree with an in-circuit non-membership proof. An audit log from that design is
refused at start: its nullifiers no longer match.)

Required configuration (refuses to start without it unless `NODE_ENV=development`):

| Variable | Meaning |
|---|---|
| `REGISTRY_VERIFIERS` | JSON `[{"domain":"bank.example","publicKey":"<base64 Ed25519 public key>"}]` — who may ban in which domain. Generate a pair with `node -e "console.log(require('wallet-sdk').generateRegistryKeyPair())"`; the seed goes to that verifier's `VERIFIER_REGISTRY_KEY` |
| `HALP_DATA_DIR` | directory for `registry-audit.jsonl` (append-only, fsync, hash-chained). A broken chain or a malformed record stops the service |

Endpoints: `POST /nullifiers/check {nullifier, domainHash}` → `{used}`,
`POST /nullifiers/register` (signed: `domainHash,
nullifier, ts, nonce, reason, signature` — see `wallet-sdk/src/registry-auth.ts`; 401 / 403 / 409),
`GET /nullifiers/stats`. The static page shows counts and can check one value; it cannot ban.
