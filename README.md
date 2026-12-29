# HALP

Anonymous authentication from blind-issued BBS+ credentials (BLS12-381) and a Groth16 SNARK
(BLS12-381) that takes the credential's secret as a committed public input. One Schnorr equation links the
two under one Fiat–Shamir challenge ([docs/a1-migration.md](docs/a1-migration.md)).
Per-session pseudonyms; one ID (nullifier) per website, or optionally one per website and day
([docs/daily-ids.md](docs/daily-ids.md)); and revocation by a per-domain ban list the
verifier checks at every login (not proved inside the SNARK).

Start with [HALP_SYSTEM_OVERVIEW.md](HALP_SYSTEM_OVERVIEW.md) for the full protocol, data flow,
module map and open defects. Older design rationale (before the committed input): [docs/option1_hidden_ms_link_proof.md](docs/option1_hidden_ms_link_proof.md).

## Layout

| Path | What |
|---|---|
| `wallet-sdk/` | The protocol: `bbs-noble`, `blind-issuance`, `groth16-committed`, `auth-orchestrator`, `id-scope`; tests, `e2e-halp.mjs`, benches and the paper-table generator (overview §9) |
| `circuits/` | `halp-auth.circom` (`HalpAuth()`, 1,125 constraints, compiled with `--prime bls12381` against the vendored circomlib fork in `circuits/vendor/circomlib-bls12381/`) and its Groth16 build (dev-only key until the R-3 ceremony) |
| `registry-service/` (3003) | Per-domain ban lists of revoked nullifiers, signed writes, audit log |
| `verifier-service/` (3002) | Challenges, revocation (bans on daily IDs are kept here), IDS, sessions; Stack N verification pending |
| `issuer-service/` (3001) | DID, credential request queue; blind signing pending |
| `wallet-service/` (3004) | Credential storage; blind issuance + login pending |
| `evaluation/` | `run-all.sh` runs the whole evaluation; `results/` holds the measurements, tables (`tables/RESULTS.md`, LaTeX) and figures of the last run (2026-12-28; zk-promises 2026-12-29) |

Issuance and login run in-process today (`wallet-sdk/e2e-halp.mjs`); the HTTP routes for them
answer 501 until Stage 5/6 integration. The removed legacy implementation (mattr BBS+ with a static
Baby JubJub commitment) is preserved at git tag `stack-l-final`.

## Quick check

```bash
cd wallet-sdk && npm install && npm run build && node e2e-halp.mjs
```
