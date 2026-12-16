// legc-params.mjs — Leg C (bounded cross-group proof) parameter limits on Baby JubJub (today)
// and on Jubjub (after the port). Reimplements the exact checks of assertParams and the wire
// size of proofSize in wallet-sdk/src/crossgroup-bounded.ts:166-223,617-618, with ℓ a parameter.
// Arithmetic only; nothing is measured or downloaded.
import { writeFileSync } from 'fs';
const CURVES = {
  babyjubjub: 2736030358979909402780800718157159386076813972158567259200215660948447373041n,
  jubjub: 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n,
};
const B = 129; // CIRCUIT_MS_BITS, halp-auth.circom:245 / HalpAuth(20,129)
const log2 = (x) => { const s = x.toString(2); return s.length - 1 + Math.log2(parseInt(s.slice(0, 53), 2) / 2 ** 52); };
const SETS = [
  ['DEFAULT', 128, 16, 8], ['BALANCED', 128, 8, 16], ['CONSERVATIVE', 128, 1, 128], ['lc64_R2', 128, 64, 2], ['lc128_R1', 128, 128, 1],
];
const out = { note: 'checks of assertParams (crossgroup-bounded.ts:192-223) with L_BITS = bitlen(ℓ)-1', B, curves: {} };
for (const [name, ell] of Object.entries(CURVES)) {
  const L_BITS = ell.toString(2).length - 1; // largest w with 2^w < ℓ (ℓ is not a power of 2)
  const c = { log2_ell: +log2(ell).toFixed(3), L_BITS, maxLcByCircuitBound: null, sets: {} };
  for (let lc = 1; lc < 200; lc++) if ((1n << BigInt(B + lc)) < ell) c.maxLcByCircuitBound = lc; // with zBits small
  for (const [sname, t, lc, R] of SETS) {
    const ls = L_BITS - 1 - t - lc; // maxLambdaS
    const z = t + lc + ls + 1;
    const errs = [];
    if (ls < 1) errs.push(`maxLambdaS = ${ls} < 1`);
    if (z > L_BITS) errs.push('no-wrap');
    if (t > B) errs.push('t > B');
    if ((1n << BigInt(z)) + (1n << BigInt(B + lc)) >= ell) errs.push(`circuit bound: 2^${z} + 2^${B + lc} >= ell`);
    if (R * lc < 128) errs.push('challenge space');
    const zBytes = Math.ceil(z / 8);
    c.sets[sname] = { t, lc, R, maxLambdaS: ls, zBits: z, zBytes, proofBytes: 160 + R * (48 + 32 + zBytes + 32 + 32), valid: errs.length === 0, errs };
  }
  out.curves[name] = c;
}
console.log(JSON.stringify(out, null, 1));
writeFileSync(new URL('./legc-params.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
