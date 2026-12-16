// PROXY estimate of a CFRG BBS-pseudonym presentation cost for N nym secrets.
// NOT the CFRG algorithm: uses HALP's own BBS+ (CDL16) prover with N+1 hidden messages
// (N nym scalars + 1 prover blind, as in per-verifier-linkability-05 §7.2) and adds the
// pseudonym work: one G1 mul OP·poly (prove) and one 2-term MSM (verify). Linear terms
// (one G1 mul per undisclosed message, prove and verify) dominate at large N, as in CFRG.
// Size uses the CFRG formula: 8 + 272 + 32·U + 48 (pseudonym), U = N + 1.
import { createRequire } from 'module';
import { resolve } from 'path';
const require = createRequire(import.meta.url);
const SDK = resolve(process.cwd(), '../wallet-sdk/dist');
const bbs = require(SDK + '/bbs-noble.js');
const { bls, mulG1, fAdd, fMul, fc } = bbs.curve;
const REPS = Number(process.env.REPS || 3);
const Ns = (process.env.NS || '1,10,100,1000').split(',').map(Number);
const out = [];
for (const N of Ns) {
  const L = N + 1;
  const scalars = Array.from({ length: L }, () => bbs.randScalar());
  const { sk, pk } = bbs.keyGen();
  const sig = bbs.sign(sk, scalars);
  bbs.getGenerators(L); // warm the generator cache
  const OP = bls.G1.hashToCurve(new TextEncoder().encode('ctx'), { DST: 'NYM_PROXY' });
  const z = bbs.randScalar();
  const pt = [], vt = [];
  for (let i = 0; i < REPS + 1; i++) {
    const c = bbs.randScalar();
    let t0 = performance.now();
    const { proof } = bbs.proveHidden(sig, scalars, [], c);
    let poly = 0n, zi = 1n;
    for (let j = 0; j < N; j++) { poly = fAdd(poly, fMul(scalars[j + 1], zi)); zi = fMul(zi, z); }
    const nym = OP.multiply(fc(poly));                // pseudonym
    const Tn = OP.multiply(fc(bbs.randScalar()));    // pseudonym-proof commitment
    const t1 = performance.now();
    const v = bbs.verifyHidden(pk, proof, {}, c);
    const chk = OP.multiply(fc(bbs.randScalar())).add(nym.multiply(fc(c))); // 2-term check
    const t2 = performance.now();
    if (!v.ok) throw new Error('verify failed');
    if (i > 0) { pt.push(t1 - t0); vt.push(t2 - t1); }
  }
  const mean = (a) => a.reduce((x, y) => x + y, 0) / a.length;
  const size = 8 + 272 + 32 * (N + 1) + 48;
  out.push({ N, proveMs: +mean(pt).toFixed(1), verifyMs: +mean(vt).toFixed(1), sizeB: size });
  console.log(`N=${N}  prove≈${mean(pt).toFixed(1)} ms  verify≈${mean(vt).toFixed(1)} ms  size=${size} B`);
}
require('fs').writeFileSync('bench/nym-proxy-estimate.json', JSON.stringify({ node: process.version, reps: REPS, rows: out }, null, 2));
process.exit(0);
