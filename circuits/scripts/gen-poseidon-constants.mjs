#!/usr/bin/env node
/**
 * gen-poseidon-constants.mjs — HALP's Poseidon constants over the BLS12-381 scalar field, t = 2..17.
 *
 * One generator, two outputs. Both are checked in, and wallet-sdk/test/poseidon-bls12381.test.mjs
 * pins each file's SHA-256 and reruns this script with --check:
 *
 *   circuits/vendor/circomlib-bls12381/circuits/poseidon_constants.circom
 *       circomlib's optimized layout (POSEIDON_C / _S / _M / _P), read by the vendored poseidon.circom.
 *   wallet-sdk/src/poseidon-constants-bls12381.ts
 *       the plain reference form (round constants per round, and the MDS matrix), fed to
 *       @noble/curves `poseidon()` by wallet-sdk/src/poseidon-hash.ts.
 *
 * Method (docs/leg-b-curve-migration.md §3; prototype scratch/bls12381-legb-port-2026-12-13/lib-poseidon.mjs):
 *   - x^5 S-box, R_F = 8, R_P from circomlib's table (poseidon.circom:75), index t − 2. On BLS12-381
 *     the authors' round calculators give R_P = 56 (t = 2..5) and 57 (t = 6..17); raised to a
 *     multiple of t (generate_parameters_grain.sage:4) that is circomlib's table exactly.
 *   - Round constants and the Cauchy MDS matrix: Grain LFSR (Poseidon paper App. F), through
 *     @noble/curves 2.0.1 `grainGenConstants` (a wallet-sdk dependency). Same parameters as
 *     `sage generate_parameters_grain.sage 1 0 255 <t> 8 <R_P> <q>` at hadeshash@208b5a16.
 *   - Optimized form (C, S, M, P): BigInt port of circomlibjs 0.1.7
 *     tools/poseidon_optimize_constants.js, with the prime as a parameter instead of BN254.
 *
 * Self-checks, all run before anything is written or compared (any failure aborts):
 *   1. Reference: for every t, SHA-256 of the plain constants equals the digest recorded for the
 *      authors' generate_parameters_grain.sage (algorithms 1-3 included) in
 *      scratch/bls12381-legb-port-2026-12-13/reference-emulate.json (2026-12-13).
 *   2. Control: the same code on BN254 reproduces circomlibjs's shipped plain and optimized
 *      tables for every t = 2..17.
 *   3. For every t on BLS12-381, the optimized form hashes deterministic inputs exactly like the
 *      plain form (so the circuit's constants and the SDK's constants define one function).
 *
 * Usage (from anywhere; nothing is downloaded):
 *   node circuits/scripts/gen-poseidon-constants.mjs           regenerate and write both files
 *   node circuits/scripts/gen-poseidon-constants.mjs --check   regenerate in memory; exit 1 unless
 *                                                              both files on disk are identical
 */
import { createHash } from 'crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { dirname, relative, resolve } from 'path';
import { fileURLToPath, pathToFileURL } from 'url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SDK_MODULES = resolve(ROOT, 'wallet-sdk', 'node_modules');
const nobleImport = (p) => import(pathToFileURL(resolve(SDK_MODULES, '@noble', 'curves', p)).href);
const { grainGenConstants, poseidon } = await nobleImport('abstract/poseidon.js');
const { Field } = await nobleImport('abstract/modular.js');

export const OUT_CIRCOM = resolve(ROOT, 'circuits/vendor/circomlib-bls12381/circuits/poseidon_constants.circom');
export const OUT_TS = resolve(ROOT, 'wallet-sdk/src/poseidon-constants-bls12381.ts');

/** BLS12-381 scalar field order q (the field the Groth16 circuit and Jubjub's coordinates live in). */
export const Q_BLS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
/** BN254 scalar field order, used only for the circomlibjs control in self-check 2. */
const P_BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const R_F = 8;
/** circomlib's partial-round table (poseidon.circom:75), index t − 2. */
export const R_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68];
export const WIDTHS = R_P.map((_, i) => i + 2);

/**
 * SHA-256 of JSON.stringify({ C: flat round constants, M: MDS rows }) with every value as
 * 0x + 64 hex digits, as the authors' generate_parameters_grain.sage produced them for q
 * (scratch/bls12381-legb-port-2026-12-13/reference-emulate.json, generator.bls12381[t].digest).
 */
const REFERENCE_DIGESTS = {
  2: '5f650ab20d748b7b8dd011d1b0af66abd6792e0b2fe4506cf1f45f7c1f629d2d',
  3: '1e4af4bab5f98b3a53524f055a31948f676dd88107a87600d686bf368382628f',
  4: 'fdf2c32c52885ed6b024e16d4a3a504aeb58e1f4be39c59b499adf88ea39dde7',
  5: '287d743a7c95c223723da852763ed151a78ecda326ec22b193dd645ee3f12e50',
  6: '87781963f809dc5dd7547ef1645ef1673d113fdf3e317779743319f2b91fe926',
  7: '37602c3997748590cb450ffdba8683a6e40f2462d73b935b185cbd5a79ac5f9d',
  8: 'dab4c03edfa5208c50e05e14d05ae3bfe044ba5b120100f1fb316c0cdf167688',
  9: '40077148678db70402033f8e392efebcf5d31bd76c341709d2114806ed28cf51',
  10: '47adab46b0db5849e6f3c3945b79a4d45a19eaad84c63af0a20fabae208dc66b',
  11: 'bfa8d22bffc66c064e105a3597bfebd058c7bc50e182d48feaaa0c3525a0854e',
  12: 'de386ab47fb7b98746a003f2fe64cb7446e5907b51250c865622d812ebd18953',
  13: '4cd93a719734ba7468521c51193cbb6fab26f0b0b0d8813d4df9f9c616866acf',
  14: 'ace9844bc5979e3bd3d64f72e38a523ce05201d48e1287e19fca357cb98eee82',
  15: '36975de2ddf9e516f68428d59bedb7c35b1dfe4005d6794fb6b0c9bdcf3dc7d6',
  16: '780ec960073748bf262392fcf9ad0ff3fdacb5f1397187ccca783511ebe37b56',
  17: '1bed70c0de1391f618bf13c4efb7f488431bae0a948b07f2c633166030578fa5',
};

// ── field helpers ─────────────────────────────────────────────────────────────
const md = (a, p) => ((a % p) + p) % p;
function powmod(b, e, p) {
  let r = 1n;
  b = md(b, p);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % p;
    b = (b * b) % p;
    e >>= 1n;
  }
  return r;
}
const inv = (a, p) => {
  if (md(a, p) === 0n) throw new Error('inverse of 0');
  return powmod(a, p - 2n, p);
};
const hex64 = (x) => '0x' + BigInt(x).toString(16).padStart(64, '0');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

// ── plain (reference) constants ───────────────────────────────────────────────
/** Round constants (R_F + R_P rows of t) and the t×t MDS matrix, as grainGenConstants emits them. */
export function plainConstants(p, t) {
  const Fp = Field(p);
  const { roundConstants, mds } = grainGenConstants({ Fp, t, roundsFull: R_F, roundsPartial: R_P[t - 2], sboxPower: 5 });
  return { Fp, t, rp: R_P[t - 2], Crounds: roundConstants, C: roundConstants.flat(), M: mds };
}

function plainHasher(p, t, k = plainConstants(p, t)) {
  const perm = poseidon({ Fp: k.Fp, t, roundsFull: R_F, roundsPartial: k.rp, sboxPower: 5, mds: k.M, roundConstants: k.Crounds });
  // circomlib convention: state = [0, ...inputs], output state[0]
  return (inputs) => perm([0n, ...inputs.map((x) => md(BigInt(x), p))])[0];
}

// ── optimized form (port of circomlibjs 0.1.7 tools/poseidon_optimize_constants.js) ─
function matInverse(A, p) {
  const m = A.length;
  const B = A.map((row, i) => [...row.map((x) => md(x, p)), ...Array.from({ length: m }, (_, j) => (i === j ? 1n : 0n))]);
  const n = 2 * m;
  let h = 0, k = 0;
  while (h < m && k < n) {
    let iMax = h;
    while (iMax < m && B[iMax][k] === 0n) iMax++;
    if (iMax === m) throw new Error('matrix is not invertible');
    [B[h], B[iMax]] = [B[iMax], B[h]];
    const ip = inv(B[h][k], p);
    for (let i = h + 1; i < m; i++) {
      const f = (B[i][k] * ip) % p;
      B[i][k] = 0n;
      for (let j = k + 1; j < n; j++) B[i][j] = md(B[i][j] - B[h][j] * f, p);
    }
    B[h][k] = 1n;
    for (let j = k + 1; j < n; j++) B[h][j] = (B[h][j] * ip) % p;
    h++;
    k++;
  }
  for (let i = m - 2; i >= 0; i--) {
    for (let i2 = i + 1; i2 < m; i2++) {
      const f = B[i][i2];
      for (let kk = m; kk < n; kk++) B[i][kk] = md(B[i][kk] - f * B[i2][kk], p);
      B[i][i2] = 0n;
    }
  }
  return B.map((row) => row.slice(-m));
}
const vecMulMat = (v, A, p) => v.map((_, j) => v.reduce((acc, vi, i) => (acc + vi * A[i][j]) % p, 0n));
const matMulVec = (A, v, p) => A.map((row) => row.reduce((acc, a, j) => (acc + a * v[j]) % p, 0n));
const matMul = (A, B, p) => A.map((row) => B[0].map((_, j) => row.reduce((acc, a, k) => (acc + a * B[k][j]) % p, 0n)));
const transpose = (A) => A[0].map((_, j) => A.map((row) => row[j]));

function convertConstants(p, t, C, M) {
  const nF = R_F, nP = R_P[t - 2];
  const Minv = matInverse(M, p);
  const res = C.slice(0, t);
  for (let r = 0; r < nF / 2 - 1; r++) res.push(...vecMulMat(C.slice((r + 1) * t, (r + 2) * t), Minv, p));
  const partialConst = [];
  let acc = C.slice((nF / 2 + nP) * t, (nF / 2 + nP) * t + t);
  for (let r = nF / 2 + nP - 1; r >= nF / 2; r--) {
    const accp = vecMulMat(acc, Minv, p);
    partialConst.push(accp[0]);
    accp[0] = 0n;
    acc = accp.map((a, k) => (a + C[r * t + k]) % p);
  }
  res.push(...vecMulMat(acc, Minv, p));
  for (let i = 0; i < partialConst.length; i++) res.push(partialConst[partialConst.length - 1 - i]);
  for (let r = nF / 2 + nP; r < nF + nP - 1; r++) res.push(...vecMulMat(C.slice((r + 1) * t, (r + 2) * t), Minv, p));
  return res;
}

function sparseFactorize(p, m) {
  const t = m.length;
  const mHat = m.slice(1).map((row) => row.slice(1));
  const mp = m.map((row, i) => row.map((x, j) => (i > 0 && j > 0 ? x : i === 0 && j === 0 ? 1n : 0n)));
  const w = m.slice(1).map((row) => row[0]);
  const wp = matMulVec(matInverse(mHat, p), w, p);
  return [mp, [m[0][0], ...wp, ...m[0].slice(1, t)]];
}

function calculatePS(p, t, M) {
  const sparse = [];
  let m = M;
  for (let i = 0; i < R_P[t - 2]; i++) {
    const [mp, mpp] = sparseFactorize(p, m);
    sparse.push(mpp);
    m = matMul(M, mp, p);
  }
  return { P: m, S: sparse.reverse().flat() };
}

/** circomlib optimized constants {C, S, M, P}; M and P are stored transposed, as circomlib does. */
export function optConstants(p, t, k = plainConstants(p, t)) {
  const oM = transpose(k.M);
  return { C: convertConstants(p, t, k.C, oM), M: oM, ...calculatePS(p, t, oM) };
}

/** Port of circomlibjs poseidon_opt.js: the computation poseidon.circom performs. */
function optHash(p, opt, inputs) {
  const t = inputs.length + 1;
  const nF = R_F, nP = R_P[t - 2];
  const { C, S, M, P } = opt;
  const pow5 = (a) => powmod(a, 5n, p);
  const mix = (st, X) => st.map((_, i) => st.reduce((acc, a, j) => (acc + X[j][i] * a) % p, 0n));
  let st = [0n, ...inputs.map((x) => md(BigInt(x), p))].map((a, i) => (a + C[i]) % p);
  for (let r = 0; r < nF / 2 - 1; r++) st = mix(st.map(pow5).map((a, i) => (a + C[(r + 1) * t + i]) % p), M);
  st = mix(st.map(pow5).map((a, i) => (a + C[(nF / 2) * t + i]) % p), P);
  for (let r = 0; r < nP; r++) {
    st[0] = (pow5(st[0]) + C[(nF / 2 + 1) * t + r]) % p;
    const s0 = st.reduce((acc, a, j) => (acc + S[(t * 2 - 1) * r + j] * a) % p, 0n);
    for (let k = 1; k < t; k++) st[k] = (st[k] + st[0] * S[(t * 2 - 1) * r + t + k - 1]) % p;
    st[0] = s0;
  }
  for (let r = 0; r < nF / 2 - 1; r++) st = mix(st.map(pow5).map((a, i) => (a + C[(nF / 2 + 1) * t + nP + r * t + i]) % p), M);
  return mix(st.map(pow5), M)[0];
}

// ── self-checks ───────────────────────────────────────────────────────────────
function check(cond, msg) {
  if (!cond) throw new Error('gen-poseidon-constants: self-check failed: ' + msg);
}

function selfChecks(plain, opt) {
  // 1. every width equals the authors' reference generator
  for (const t of WIDTHS) {
    const k = plain.get(t);
    const d = sha256(JSON.stringify({ C: k.C.map(hex64), M: k.M.map((r) => r.map(hex64)) }));
    check(d === REFERENCE_DIGESTS[t], `t=${t}: constants differ from the reference generator (digest ${d})`);
  }
  // 2. control: on BN254 the same code reproduces circomlibjs's shipped tables
  const cl = resolve(SDK_MODULES, 'circomlibjs', 'src');
  const plainBN = JSON.parse(readFileSync(resolve(cl, 'poseidon_constants.json'), 'utf8'));
  const optBN = JSON.parse(readFileSync(resolve(cl, 'poseidon_constants_opt.json'), 'utf8'));
  const eqArr = (a, b) => a.length === b.length && a.every((x, i) => BigInt(x) === BigInt(b[i]));
  const eqMat = (a, b) => a.length === b.length && a.every((r, i) => eqArr(r, b[i]));
  for (const t of WIDTHS) {
    const k = plainConstants(P_BN254, t);
    const o = optConstants(P_BN254, t, k);
    check(eqArr(k.C, plainBN.C[t - 2]) && eqMat(k.M, plainBN.M[t - 2]), `BN254 control t=${t}: plain tables differ from circomlibjs`);
    check(
      eqArr(o.C, optBN.C[t - 2]) && eqArr(o.S, optBN.S[t - 2]) && eqMat(o.M, optBN.M[t - 2]) && eqMat(o.P, optBN.P[t - 2]),
      `BN254 control t=${t}: optimized tables differ from circomlibjs`,
    );
  }
  // 3. optimized form == plain form on BLS12-381, deterministic inputs
  let s = 0x243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89n;
  const next = () => (s = (s * 6364136223846793005n + 1442695040888963407n) % Q_BLS);
  for (const t of WIDTHS) {
    const h = plainHasher(Q_BLS, t, plain.get(t));
    for (const inputs of [Array(t - 1).fill(0n), Array.from({ length: t - 1 }, (_, i) => BigInt(i + 1)), Array.from({ length: t - 1 }, next)]) {
      check(h(inputs) === optHash(Q_BLS, opt.get(t), inputs), `t=${t}: optimized form differs from plain form`);
    }
  }
}

// ── emitters ──────────────────────────────────────────────────────────────────
const SCRIPT = 'circuits/scripts/gen-poseidon-constants.mjs';
const PIN_TEST = 'wallet-sdk/test/poseidon-bls12381.test.mjs';

function circomFile(opt) {
  const hex = (x) => '0x' + x.toString(16);
  const flat = (arr) => '[\n            ' + arr.map(hex).join(',\n            ') + '\n        ]';
  const mat = (A) => '[\n' + A.map((r) => '            [\n                ' + r.map(hex).join(',\n                ') + '\n            ]').join(',\n') + '\n        ]';
  const fn = (name, pick, fmt, fallback) =>
    `function ${name}(t) {\n` +
    WIDTHS.map((t, i) => `    ${i ? '} else ' : ''}if (t == ${t}) {\n        return ${fmt(pick(opt.get(t)))};\n`).join('') +
    `    } else {\n        assert(0);\n        return ${fallback};\n    }\n}\n`;
  const header = [
    `// GENERATED by ${SCRIPT} — do not edit. Rerun the script; ${PIN_TEST} pins this file's SHA-256.`,
    `// Poseidon over the BLS12-381 scalar field q = 0x${Q_BLS.toString(16)},`,
    `// x^5 S-box, R_F = ${R_F}, R_P = circomlib's table, t = ${WIDTHS[0]}..${WIDTHS[WIDTHS.length - 1]}. Constants and MDS: Grain LFSR + Cauchy matrix,`,
    `// the same output as \`sage generate_parameters_grain.sage 1 0 255 <t> ${R_F} <R_P> <q>\` (hadeshash@208b5a16).`,
    '// Optimized layout (C, S, M, P): port of circomlibjs 0.1.7 tools/poseidon_optimize_constants.js.',
    '',
  ].join('\n');
  return [
    header,
    'pragma circom 2.0.0;\n',
    fn('POSEIDON_C', (o) => o.C, flat, '[0]'),
    fn('POSEIDON_S', (o) => o.S, flat, '[0]'),
    fn('POSEIDON_M', (o) => o.M, mat, '[[0]]'),
    fn('POSEIDON_P', (o) => o.P, mat, '[[0]]'),
  ].join('\n');
}

function tsModule(plain) {
  const big = (x) => hex64(x) + 'n';
  const out = [
    '/**',
    ` * poseidon-constants-bls12381.ts — GENERATED by ${SCRIPT}. Do not edit:`,
    ` * rerun the script. ${PIN_TEST} pins this file's SHA-256.`,
    ' *',
    ' * Poseidon (x^5 S-box) over the BLS12-381 scalar field q, in the plain reference form that',
    ' * @noble/curves `poseidon()` takes: for each state width t = 2..17, R_F + R_P rows of t round',
    ' * constants, and the t×t Cauchy MDS matrix M (the linear layer is state ← M·state).',
    ' *',
    ' * Hash convention (circomlib): state = [0, ...inputs], output state[0]; t = inputs + 1.',
    ` * R_F = ${R_F}; R_P is circomlib's table (poseidon.circom:75), which meets the authors' round calculators`,
    ' * on q (docs/leg-b-curve-migration.md §3). Constants: Grain LFSR, identical to the authors\'',
    ' * generate_parameters_grain.sage at hadeshash@208b5a16 for every t. The circuit uses the same',
    ' * constants in circomlib\'s optimized layout (circuits/vendor/circomlib-bls12381/circuits/poseidon_constants.circom).',
    ' */',
    '',
    '/** BLS12-381 scalar field order q. */',
    `export const POSEIDON_FIELD_MODULUS = ${big(Q_BLS)};`,
    `export const POSEIDON_ROUNDS_FULL = ${R_F};`,
    'export const POSEIDON_SBOX_POWER = 5;',
    `export const POSEIDON_WIDTHS: readonly number[] = [${WIDTHS.join(', ')}];`,
    '',
    'export interface PoseidonWidthConstants {',
    '  /** State width: number of inputs + 1. */',
    '  readonly t: number;',
    '  readonly roundsPartial: number;',
    '  /** R_F + R_P rows of t round constants. */',
    '  readonly roundConstants: readonly (readonly bigint[])[];',
    '  /** t×t MDS matrix; state ← M·state. */',
    '  readonly mds: readonly (readonly bigint[])[];',
    '}',
    '',
    'export const POSEIDON_CONSTANTS: Readonly<Record<number, PoseidonWidthConstants>> = {',
  ];
  for (const t of WIDTHS) {
    const k = plain.get(t);
    out.push(`  ${t}: {`, `    t: ${t},`, `    roundsPartial: ${k.rp},`, '    roundConstants: [');
    for (const row of k.Crounds) out.push(`      [${row.map(big).join(', ')}],`);
    out.push('    ],', '    mds: [');
    for (const row of k.M) out.push(`      [${row.map(big).join(', ')}],`);
    out.push('    ],', '  },');
  }
  out.push('};', '');
  return out.join('\n');
}

// ── main ──────────────────────────────────────────────────────────────────────
export function generate() {
  const plain = new Map(WIDTHS.map((t) => [t, plainConstants(Q_BLS, t)]));
  const opt = new Map(WIDTHS.map((t) => [t, optConstants(Q_BLS, t, plain.get(t))]));
  selfChecks(plain, opt);
  return { [OUT_CIRCOM]: circomFile(opt), [OUT_TS]: tsModule(plain) };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const checkOnly = process.argv.includes('--check');
  const t0 = performance.now();
  const files = generate();
  let bad = 0;
  for (const [path, text] of Object.entries(files)) {
    const rel = relative(ROOT, path);
    const digest = sha256(text);
    if (checkOnly) {
      const same = existsSync(path) && readFileSync(path, 'utf8') === text;
      if (!same) bad++;
      console.log(`${same ? 'ok      ' : 'DIFFERS '} ${rel}  sha256 ${digest}`);
    } else {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, text);
      console.log(`wrote ${rel}  (${Buffer.byteLength(text)} B, sha256 ${digest})`);
    }
  }
  console.log(`self-checks passed (reference digests t=2..17, BN254 circomlibjs control, optimized == plain); ${((performance.now() - t0) / 1000).toFixed(1)} s`);
  if (bad) {
    console.error(`${bad} file(s) differ from what ${SCRIPT} generates`);
    process.exit(1);
  }
}
