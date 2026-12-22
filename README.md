# HALP

Anonymous authentication from blind-issued BBS+ credentials (BLS12-381) and a Groth16 SNARK
(BLS12-381, with the commitment it opens on Jubjub; BN254 and Baby JubJub until 2026-12-17), tied
together by a cross-group equality proof under one Fiat–Shamir challenge.
Per-session pseudonyms, per-domain static nullifiers, and revocation by a per-domain ban list the
verifier checks at every login (not proved inside the SNARK).

Start with [HALP_SYSTEM_OVERVIEW.md](HALP_SYSTEM_OVERVIEW.md) for the full protocol, data flow,
module map and open defects. Design rationale: [docs/option1_hidden_ms_link_proof.md](docs/option1_hidden_ms_link_proof.md).

## Layout

| Path | What |
|---|---|
| `wallet-sdk/` | The protocol: `bbs-noble`, `blind-issuance`, `jubjub-noble`, `crossgroup-bounded`, `auth-orchestrator`; tests, `e2e-halp.mjs`, benches, paper-table generator |
| `circuits/` | `halp-auth.circom` (`HalpAuth(129)`, 7,288 constraints, compiled with `--prime bls12381` against the vendored circomlib fork in `circuits/vendor/circomlib-bls12381/`) and its Groth16 build (dev-only key until the R-3 ceremony) |
| `registry-service/` (3003) | Per-domain ban lists of revoked nullifiers, signed writes, audit log |
| `verifier-service/` (3002) | Challenges, revocation, IDS, sessions; Stack N verification pending |
| `issuer-service/` (3001) | DID, credential request queue; blind signing pending |
| `wallet-service/` (3004) | Credential storage; blind issuance + login pending |
| `eval_figures/`, `paper/` | Measured CSVs, figures, generated LaTeX tables |

Issuance and login run in-process today (`wallet-sdk/e2e-halp.mjs`); the HTTP routes for them
answer 501 until Stage 5/6 integration. The removed legacy implementation (mattr BBS+ with a static
Baby JubJub commitment) is preserved at git tag `stack-l-final`.

## Quick check

```bash
cd wallet-sdk && npm install && npm run build && node e2e-halp.mjs
```
