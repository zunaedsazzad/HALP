// lib-poseidon.mjs — Poseidon constants for HALP over any prime field, generated with the
// reference method (Grain LFSR round constants + Cauchy MDS, Poseidon paper App. F), plus the
// circomlib "optimized" form (sparse partial-round matrices) the circuit template consumes.
//
// Nothing here is downloaded. The Grain generator is @noble/curves 2.0.1 `grainGenConstants`
// (already a wallet-sdk dependency); the optimizer is a line-by-line BigInt port of circomlibjs
// 0.1.7 `tools/poseidon_optimize_constants.js` (also already installed), with the prime made a
// parameter instead of hard-coded BN254. poseidon-params.mjs checks both against circomlib's
// shipped BN254 tables before trusting them on BLS12-381.
import { pathToFileURL } from 'url';

const SDK = '/home/zunaed/Desktop/research/Halp_system/wallet-sdk/';
const noble = (p) => import(pathToFileURL(SDK + 'node_modules/@noble/curves/' + p).href);
const { grainGenConstants, poseidon } = await noble('abstract/poseidon.js');
const { Field } = await noble('abstract/modular.js');

export const P_BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const Q_BLS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
export const R_F = 8;
/** circomlib's partial-round table, index t-2 (poseidon.circom:75). Kept as-is for the prototype. */
export const R_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68];

const md = (a, p) => ((a % p) + p) % p;
export function powmod(b, e, p) {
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

/** Plain (reference) constants: C flat, t·(R_F+R_P) values; M[i][j] = 1/(x_i + y_j). */
export function plainConstants(p, t, rp = R_P[t - 2], skipMDS = 0) {
  const Fp = Field(p);
  const { roundConstants, mds } = grainGenConstants({ Fp, t, roundsFull: R_F, roundsPartial: rp, sboxPower: 5 }, skipMDS);
  return { Fp, t, rp, C: roundConstants.flat(), Crounds: roundConstants, M: mds };
}

/** circomlib hash convention: state = [0, ...inputs], output state[0]. Plain form, noble permutation. */
const hashers = new Map();
export function poseidonHash(p, inputs) {
  const t = inputs.length + 1;
  const key = `${p}:${t}`;
  if (!hashers.has(key)) {
    const k = plainConstants(p, t);
    hashers.set(key, poseidon({ Fp: k.Fp, t, roundsFull: R_F, roundsPartial: k.rp, sboxPower: 5, mds: k.M, roundConstants: k.Crounds }));
  }
  return hashers.get(key)([0n, ...inputs.map((x) => md(BigInt(x), p))])[0];
}

// ── matrices (port of circomlibjs tools/poseidon_optimize_constants.js) ───────
export function matInverse(A, p) {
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
export const matMul = (A, B, p) => A.map((row) => B[0].map((_, j) => row.reduce((acc, a, k) => (acc + a * B[k][j]) % p, 0n)));
export const transpose = (A) => A[0].map((_, j) => A.map((row) => row[j]));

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
export function optConstants(p, t) {
  const { C, M } = plainConstants(p, t);
  const oM = transpose(M);
  return { C: convertConstants(p, t, C, oM), M: oM, ...calculatePS(p, t, oM) };
}

/** Port of circomlibjs poseidon_opt.js, to check the optimized form against the plain one. */
export function poseidonOptHash(p, opt, inputs) {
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

// ── MDS checks ────────────────────────────────────────────────────────────────
function det(A, p) {
  const a = A.map((r) => r.map((x) => md(x, p)));
  const n = a.length;
  let d = 1n;
  for (let c = 0; c < n; c++) {
    let r = c;
    while (r < n && a[r][c] === 0n) r++;
    if (r === n) return 0n;
    if (r !== c) { [a[r], a[c]] = [a[c], a[r]]; d = md(-d, p); }
    d = (d * a[c][c]) % p;
    const ic = inv(a[c][c], p);
    for (let i = c + 1; i < n; i++) {
      const f = (a[i][c] * ic) % p;
      for (let j = c; j < n; j++) a[i][j] = md(a[i][j] - f * a[c][j], p);
    }
  }
  return d;
}
function* combos(n, k, start = 0, acc = []) {
  if (acc.length === k) { yield acc; return; }
  for (let i = start; i < n; i++) yield* combos(n, k, i + 1, [...acc, i]);
}
/** MDS ⟺ every square submatrix is non-singular. Exhaustive; use for small t only. */
export function isMDS(M, p) {
  const t = M.length;
  for (let k = 1; k <= t; k++)
    for (const rows of combos(t, k))
      for (const cols of combos(t, k))
        if (det(rows.map((i) => cols.map((j) => M[i][j])), p) === 0n) return false;
  return true;
}

// polynomials: coefficient arrays, lowest degree first
const trim = (a) => { a = a.slice(); while (a.length > 1 && a[a.length - 1] === 0n) a.pop(); return a; };
const isZeroPoly = (a) => a.length === 1 && a[0] === 0n;
function polyRem(a, b, p) {
  a = trim(a.map((x) => md(x, p)));
  b = trim(b.map((x) => md(x, p)));
  const db = b.length - 1;
  const il = inv(b[db], p);
  for (let i = a.length - 1; i >= db; i--) {
    const c = (a[i] * il) % p;
    if (c === 0n) continue;
    for (let j = 0; j <= db; j++) a[i - db + j] = md(a[i - db + j] - c * b[j], p);
  }
  return trim(a.slice(0, Math.max(db, 1)));
}
function polyMulMod(a, b, f, p) {
  const r = Array(a.length + b.length - 1).fill(0n);
  for (let i = 0; i < a.length; i++) for (let j = 0; j < b.length; j++) r[i + j] = (r[i + j] + a[i] * b[j]) % p;
  return polyRem(r, f, p);
}
function polyPowMod(b, e, f, p) {
  let r = [1n];
  b = polyRem(b, f, p);
  while (e > 0n) {
    if (e & 1n) r = polyMulMod(r, b, f, p);
    b = polyMulMod(b, b, f, p);
    e >>= 1n;
  }
  return r;
}
function polyGcd(a, b, p) {
  a = trim(a); b = trim(b);
  while (!isZeroPoly(b)) [a, b] = [b, polyRem(a, b, p)];
  return a;
}
/** Ben-Or: monic f of degree n is irreducible iff gcd(x^(p^i) − x, f) = 1 for i = 1..⌊n/2⌋. */
export function isIrreducible(f, p) {
  const n = f.length - 1;
  let xq = [0n, 1n];
  for (let i = 1; i <= Math.floor(n / 2); i++) {
    xq = polyPowMod(xq, p, f, p);
    const diff = xq.slice();
    while (diff.length < 2) diff.push(0n);
    diff[1] = md(diff[1] - 1n, p);
    if (polyGcd(f, trim(diff), p).length > 1) return false;
  }
  return true;
}
/** Characteristic polynomial (monic, lowest degree first) by Faddeev–LeVerrier. */
export function charpoly(A, p) {
  const n = A.length;
  const c = Array(n + 1).fill(0n);
  c[n] = 1n;
  let Mk = A.map((r) => r.map(() => 0n));
  for (let k = 1; k <= n; k++) {
    const AM = matMul(A, Mk, p);
    Mk = AM.map((r, i) => r.map((x, j) => (i === j ? (x + c[n - k + 1]) % p : x)));
    const AMk = matMul(A, Mk, p);
    let tr = 0n;
    for (let i = 0; i < n; i++) tr = (tr + AMk[i][i]) % p;
    c[n - k] = md(-tr * inv(BigInt(k), p), p);
  }
  return c;
}
/**
 * Sufficient check used here in place of the reference script's algorithms 1–3 (which need SageMath
 * and a download): the characteristic polynomial of M^l is irreducible (so it equals the minimal
 * polynomial and has maximum degree) for every l = 1..2t. An irreducible minimal polynomial means M^l
 * has no non-trivial invariant subspace.
 */
export function minpolyIrreducibleUpTo(M, p, L = 2 * M.length) {
  let A = M.map((r) => r.map((x) => md(x, p)));
  const Ml = A;
  for (let l = 1; l <= L; l++) {
    if (!isIrreducible(charpoly(A, p), p)) return { ok: false, failsAt: l };
    A = matMul(A, Ml, p);
  }
  return { ok: true, checkedUpTo: L };
}

function rank(vectors, p) {
  const a = vectors.map((v) => v.map((x) => md(x, p)));
  let r = 0;
  const cols = a[0].length;
  for (let c = 0; c < cols && r < a.length; c++) {
    let i = r;
    while (i < a.length && a[i][c] === 0n) i++;
    if (i === a.length) continue;
    [a[i], a[r]] = [a[r], a[i]];
    const ic = inv(a[r][c], p);
    for (let k = 0; k < a.length; k++) {
      if (k === r || a[k][c] === 0n) continue;
      const f = (a[k][c] * ic) % p;
      for (let j = c; j < cols; j++) a[k][j] = md(a[k][j] - f * a[r][j], p);
    }
    r++;
  }
  return r;
}
/**
 * Invariant-subspace check for the partial rounds (one S-box, on coordinate 0; the state maps
 * x ↦ M·x). A non-trivial subspace W with W ⊆ {x : x_0 = 0} and A·W ⊆ W passes any number of
 * partial rounds without touching the S-box. The largest such W is the orthogonal complement of
 * the Krylov space span{e_0, Aᵀe_0, (Aᵀ)²e_0, …}, so none exists iff that space has dimension t.
 * Checked for A = M^r, r = 1..4t (the iterative-trail range the reference script's algorithm 3
 * uses, as far as this reimplementation goes). Control: circomlib's BN254 matrices must pass.
 */
export function noInvariantSubspace(M, p, L = 4 * M.length) {
  const t = M.length;
  const Mm = M.map((r) => r.map((x) => md(x, p)));
  let A = Mm;
  for (let r = 1; r <= L; r++) {
    const At = transpose(A);
    const vs = [Array.from({ length: t }, (_, i) => (i === 0 ? 1n : 0n))];
    for (let k = 1; k < t; k++) vs.push(matMulVec(At, vs[k - 1], p));
    if (rank(vs, p) < t) return { ok: false, failsAt: r };
    A = matMul(A, Mm, p);
  }
  return { ok: true, checkedUpTo: L };
}

/** circomlib-layout constants file (POSEIDON_C/S/M/P) for the listed widths. */
export function circomConstantsFile(p, widths, header) {
  const hex = (x) => '0x' + x.toString(16);
  const flat = (arr) => '[\n            ' + arr.map(hex).join(',\n            ') + '\n        ]';
  const mat = (A) => '[\n' + A.map((r) => '            [\n                ' + r.map(hex).join(',\n                ') + '\n            ]').join(',\n') + '\n        ]';
  const opts = new Map(widths.map((t) => [t, optConstants(p, t)]));
  const fn = (name, pick, fmt, fallback) =>
    `function ${name}(t) {\n` +
    widths.map((t, i) => `    ${i ? '} else ' : ''}if (t == ${t}) {\n        return ${fmt(pick(opts.get(t)))};\n`).join('') +
    `    } else {\n        assert(0);\n        return ${fallback};\n    }\n}\n`;
  return [
    header,
    'pragma circom 2.0.0;\n',
    fn('POSEIDON_C', (o) => o.C, flat, '[0]'),
    fn('POSEIDON_S', (o) => o.S, flat, '[0]'),
    fn('POSEIDON_M', (o) => o.M, mat, '[[0]]'),
    fn('POSEIDON_P', (o) => o.P, mat, '[[0]]'),
  ].join('\n');
}
