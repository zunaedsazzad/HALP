// mds-wide.mjs — the cheap MDS checks for every width the TypeScript side uses (t = 2..17:
// domainHash/hashMany up to 16 inputs, poseidon-hash.ts:88,169-179). Cauchy structure (all x_i,
// y_j distinct, x_i + y_j != 0 => MDS by construction) and the Krylov invariant-subspace check of
// lib-poseidon.mjs for M^l, l <= 4t. The exhaustive square-submatrix check (poseidon-params.mjs,
// t <= 5) is exponential in t and not repeated here. BN254 rows are circomlib's own matrices.
import { writeFileSync } from 'fs';
import { P_BN254, Q_BLS, plainConstants, noInvariantSubspace } from './lib-poseidon.mjs';
const md = (a, p) => ((a % p) + p) % p;
const res = {};
const t0 = Date.now();
for (let t = 2; t <= 17; t++) {
  res[t] = {};
  for (const [name, p] of [['bls12381', Q_BLS], ['bn254_control', P_BN254]]) {
    const { M } = plainConstants(p, t);
    // Cauchy check: M[i][j] = 1/(x_i + y_j). Recover s_ij = 1/M[i][j]; distinct rows/cols and no zero.
    const S = M.map((row) => row.map((v) => { let r = 1n, b = md(v, p), e = p - 2n; while (e > 0n) { if (e & 1n) r = (r * b) % p; b = (b * b) % p; e >>= 1n; } return r; }));
    const cauchyRank1 = S.every((row, i) => row.every((s, j) => md(s - S[i][0] - S[0][j] + S[0][0], p) === 0n));
    const nonzero = M.every((row) => row.every((v) => v !== 0n));
    const rowsDistinct = new Set(S.map((r) => r[0].toString())).size === t;
    const colsDistinct = new Set(S[0].map((v) => v.toString())).size === t;
    res[t][name] = { cauchy: cauchyRank1 && nonzero && rowsDistinct && colsDistinct, noInvariantSubspace: noInvariantSubspace(M, p) };
  }
}
const out = { generated: new Date().toISOString(), ms: Date.now() - t0, results: res };
writeFileSync(new URL('./mds-wide.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
for (const [t, r] of Object.entries(res)) console.log(t, JSON.stringify(r));
console.log('ms', out.ms);
