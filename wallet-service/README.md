# HALP Wallet Service (Express, port 3004)

Holder-side HTTP wrapper around `wallet-sdk`.

```bash
npm install
npm run dev
```

## Endpoints (`/api/wallet`)

| Method | Path | Status |
|---|---|---|
| POST | `/store` | Store a credential `{credential}` |
| GET | `/credentials` | List stored credentials |
| GET | `/credentials/:id` | Get one credential |
| DELETE | `/credentials/:id` | Delete a credential |
| POST | `/request-credential` | **501** — blind issuance (`BlindIssuance.holderCommit` → issuer → `holderUnblind`), Stage 5 |
| POST | `/authenticate` | **501** — `AuthOrchestrator.proveAuth` + Groth16 → verifier `/proof/verify/hybrid`, Stage 6 |
| GET | `/authenticate/status` | Readiness |

Credentials are kept in memory; the master secret is managed by `wallet-sdk`'s `MasterSecretManager`
(keytar, with an in-memory fallback). The static UI in `public/` still references some removed
legacy routes and will be updated with Stage 5/6.

The legacy anonymous-request flow (static Baby JubJub commitment, mattr BBS+) was removed;
see git tag `stack-l-final`.
