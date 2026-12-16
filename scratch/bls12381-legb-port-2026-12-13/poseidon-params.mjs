// poseidon-params.mjs — generate Poseidon constants over the BLS12-381 scalar field and test the method.
//
//   1. Regenerate circomlib's shipped BN254 constants (C, M; t = 2..17) with the same generator.
//      A byte-for-byte match shows the generator IS the reference method circomlib used
//      (poseidon_constants_old.circom:1-2 names generate_parameters_grain.sage).
//   2. Re-derive circomlib's optimized tables (C, S, M, P) from them with the ported optimizer.
//   3. Hash equality: circomlibjs buildPoseidon == plain noble permutation == optimized form (BN254),
//      and plain == optimized on BLS12-381.
//   4. MDS checks on the new BLS12-381 matrices (and, as a control, on circomlib's BN254 ones).
//   5. Write circomlib-bls12381/circomlib/circuits/poseidon_constants.circom (t = 2..5) and KATs.
//
// Usage: node scratch/bls12381-legb-port-2026-12-13/poseidon-params.mjs   (no network, ~1 min)
import { createRequire } from 'module';
import { writeFileSync, mkdirSync } from 'fs';
import { randomBytes } from 'crypto';
import * as L from './lib-poseidon.mjs';

const HERE = new URL('./', import.meta.url).pathname;
const SDK = '/home/zunaed/Desktop/research/Halp_system/wallet-sdk/';
const require = createRequire(SDK + 'package.json');
const CL = SDK + 'node_modules/circomlibjs/src/';
const plainBN = require(CL + 'poseidon_constants.json');
const optBN = require(CL + 'poseidon_constants_opt.json');
const { buildPoseidon } = require('circomlibjs');
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const B = (s) => BigInt(s);
const eqArr = (a, b) => a.length === b.length && a.every((x, i) => B(x) === B(b[i]));
const eqMat = (a, b) => a.length === b.length && a.every((r, i) => eqArr(r, b[i]));
const rnd = (p) => BigInt('0x' + randomBytes(48).toString('hex')) % p;

const out = { generated: new Date().toISOString(), node: process.version };
const T_ALL = Array.from({ length: 16 }, (_, i) => i + 2);

// 1 + 2: BN254 regeneration
let t0 = performance.now();
out.bn254Regeneration = {};
for (const t of T_ALL) {
  const k = L.plainConstants(L.P_BN254, t);
  const o = L.optConstants(L.P_BN254, t);
  out.bn254Regeneration[t] = {
    plainC: eqArr(k.C, plainBN.C[t - 2]),
    plainM: eqMat(k.M, plainBN.M[t - 2]),
    optC: eqArr(o.C, optBN.C[t - 2]),
    optS: eqArr(o.S, optBN.S[t - 2]),
    optM: eqMat(o.M, optBN.M[t - 2]),
    optP: eqMat(o.P, optBN.P[t - 2]),
  };
}
const allBN = Object.values(out.bn254Regeneration).every((r) => Object.values(r).every(Boolean));
out.bn254RegenerationAllMatch = allBN;
out.bn254RegenerationMs = +(performance.now() - t0).toFixed(0);
log(`BN254: generator + optimizer reproduce circomlib's tables for t=2..17: ${allBN} (${out.bn254RegenerationMs} ms)`);
for (const [t, r] of Object.entries(out.bn254Regeneration)) if (!Object.values(r).every(Boolean)) log('  mismatch at t =', t, r);

// 3: hash equality
const cl = await buildPoseidon();
const F = cl.F;
let okBN = 0, okBLS = 0;
const N3 = 25;
for (let i = 0; i < N3; i++) {
  for (const n of [1, 2, 3, 4, 16]) {
    const xb = Array.from({ length: n }, () => rnd(L.P_BN254));
    const ref = F.toObject(cl(xb.map((x) => F.e(x))));
    const a = L.poseidonHash(L.P_BN254, xb);
    const b = L.poseidonOptHash(L.P_BN254, L.optConstants(L.P_BN254, n + 1), xb);
    if (ref === a && a === b) okBN++;
    const xq = Array.from({ length: n }, () => rnd(L.Q_BLS));
    if (L.poseidonHash(L.Q_BLS, xq) === L.poseidonOptHash(L.Q_BLS, L.optConstants(L.Q_BLS, n + 1), xq)) okBLS++;
  }
}
out.hashEquality = {
  bn254_circomlibjs_eq_plain_eq_opt: `${okBN}/${N3 * 5}`,
  bls12381_plain_eq_opt: `${okBLS}/${N3 * 5}`,
  widths: [2, 3, 4, 5, 17],
};
log('hash equality', out.hashEquality);

// 4: MDS checks, t ≤ 5: exhaustive submatrix check; invariant-subspace (Krylov) check for M^r,
//    r = 1..4t; and the stricter irreducible-minimal-polynomial condition for M^l, l = 1..2t
//    (sufficient, not necessary: circomlib's accepted BN254 t = 5 matrix fails it).
t0 = performance.now();
out.mdsChecks = {};
for (const t of [2, 3, 4, 5]) {
  const Mbls = L.plainConstants(L.Q_BLS, t).M;
  const Mbn = plainBN.M[t - 2].map((r) => r.map(B));
  out.mdsChecks[t] = {
    bls12381: {
      mds: L.isMDS(Mbls, L.Q_BLS),
      noInvariantSubspace: L.noInvariantSubspace(Mbls, L.Q_BLS),
      irreducibleMinpoly: L.minpolyIrreducibleUpTo(Mbls, L.Q_BLS),
    },
    bn254_circomlib_control: {
      mds: L.isMDS(Mbn, L.P_BN254),
      noInvariantSubspace: L.noInvariantSubspace(Mbn, L.P_BN254),
      irreducibleMinpoly: L.minpolyIrreducibleUpTo(Mbn, L.P_BN254),
    },
  };
}
out.mdsChecksMs = +(performance.now() - t0).toFixed(0);
log('MDS checks', JSON.stringify(out.mdsChecks));

// 5: KATs + circom file
out.katBLS12381 = {
  note: 'circomlib convention: state [0, ...inputs], output state[0]; R_F = 8, R_P from circomlib (prototype choice)',
  'Poseidon([1,2])': '0x' + L.poseidonHash(L.Q_BLS, [1n, 2n]).toString(16),
  'Poseidon([1,2,3])': '0x' + L.poseidonHash(L.Q_BLS, [1n, 2n, 3n]).toString(16),
  'Poseidon([0,0,0])': '0x' + L.poseidonHash(L.Q_BLS, [0n, 0n, 0n]).toString(16),
};
out.katBN254Control = {
  'Poseidon([1,2]) circomlibjs': '0x' + F.toObject(cl([F.e(1n), F.e(2n)])).toString(16),
  'Poseidon([1,2]) this generator': '0x' + L.poseidonHash(L.P_BN254, [1n, 2n]).toString(16),
};
log('KAT', out.katBLS12381);

const dir = HERE + 'circomlib-bls12381/circomlib/circuits/';
mkdirSync(dir, { recursive: true });
const header =
  '// GENERATED by scratch/bls12381-legb-port-2026-12-13/poseidon-params.mjs — do not edit.\n' +
  '// Poseidon over the BLS12-381 scalar field q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001.\n' +
  '// Round constants: Grain LFSR (Poseidon paper App. F) via @noble/curves grainGenConstants, n = 255 bits,\n' +
  '// alpha = 5, R_F = 8, R_P from circomlib\'s table (NOT yet confirmed with calc_round_numbers.py for n = 255).\n' +
  '// MDS: Cauchy matrix from the same LFSR stream. Optimized form: port of circomlibjs\n' +
  '// tools/poseidon_optimize_constants.js. The same code reproduces circomlib\'s BN254 tables exactly.\n';
writeFileSync(dir + 'poseidon_constants.circom', L.circomConstantsFile(L.Q_BLS, [2, 3, 4, 5], header));
writeFileSync(HERE + 'poseidon-params.json', JSON.stringify(out, null, 2));
log('wrote poseidon_constants.circom (t=2..5) and poseidon-params.json');
process.exit(0);
