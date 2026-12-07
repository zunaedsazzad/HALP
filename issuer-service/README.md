Issuer service (Fastify + TypeScript, port 3001)

- src/app.ts: entry
- src/routes: credential request queue (/credentials/*), DID (/did/*)
- src/services: DID and key management

BBS+ blind signing (wallet-sdk BlindIssuance) is pending; /credentials/approve answers 501.

Issuance policy (R-2): one pending request and one live credential per vetted identity; re-issuance
after revocation waits a cool-down. Required configuration (refuses to start without it unless
`NODE_ENV=development`):

| Variable | Meaning |
|---|---|
| `ISSUER_IDENTITY_ATTRIBUTE` | the claim field holding the vetted identity (e.g. `nationalId`); requests without it get 400 |
| `ISSUER_POLICY_SECRET` | ≥ 32 bytes; identities are stored only as HMAC-SHA256 under it (`openssl rand -base64 48`) |
| `ISSUER_REISSUE_COOLDOWN_DAYS` | optional, default 30 |
| `HALP_DATA_DIR` | directory for the `issuance-policy.jsonl` log (G-4) |

Stage 5 must call `issuancePolicy().recordIssued(...)` from `/approve` and `recordRevoked(...)` from
issuer-side revocation (`src/services/issuance-policy.ts`).

Run:

npm install
npm run dev
