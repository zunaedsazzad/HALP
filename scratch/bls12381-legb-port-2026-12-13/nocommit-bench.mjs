// nocommit-bench.mjs — sizing proxy for the LegoGroth16 alternative (docs/leg-b-curve-migration.md §8).
//
// Times snarkjs Groth16 on BLS12-381 for (a) the correct port, halp-auth-bls12381.circom, and
// (b) the same circuit WITHOUT the in-circuit Jubjub commitment, halp-auth-bls12381-nocommit.circom.
// (b) is not a protocol: a commit-and-prove SNARK would add its own commitment work outside the
// R1CS (LegoGroth16: about one extra MSM over the committed wires), so (b) is a LOWER bound on the
// SNARK part of that design with this prover. Same method as the timing run
// (scratch/bls12381-legb-timing-2026-12-13/bench-curves.mjs:134-146): witness computed once,
// then groth16.prove(zkey, wtns) and groth16.verify, interleaved, after one warm-up each.
//
//   BUILD_DIR=<build.sh output>  PTAU=<prepared bls12381 ptau, power >= 15>  RUNS=5
//   node scratch/bls12381-legb-port-2026-12-13/nocommit-bench.mjs
import { createRequire } from 'module';
import { writeFileSync, existsSync, statSync } from 'fs';
import { randomBytes } from 'crypto';
import { cpus, loadavg } from 'os';
import * as LP from './lib-poseidon.mjs';
import { G as G_J, H as H_J, L_J, Pt as JPt } from './jubjub-gens.mjs';

const REPO = '/home/zunaed/Desktop/research/Halp_system/';
const SDK = REPO + 'wallet-sdk/';
const BUILD = (process.env.BUILD_DIR || '/tmp/claude-1000/s/887796205823/scratchpad/legb-port/build').replace(/\/$/, '') + '/';
const PTAU = process.env.PTAU;
const RUNS = Number(process.env.RUNS || 5);
const require = createRequire(SDK + 'package.json');
const snarkjs = require('snarkjs');
const { canonicalizeDomain } = require(SDK + 'dist/domain.js');
if (!PTAU || !existsSync(PTAU)) throw new Error('set PTAU to a prepared bls12381 ptau of power >= 15');

const q = LP.Q_BLS;
const MASK = (1n << 252n) - 1n;
const DOMAIN = canonicalizeDomain('https://relying-party.example.com');
const quiet = { info: () => {}, debug: () => {}, warn: (m) => console.log('WARN', m), error: (m) => console.log('ERR', m) };
const rnd = (m) => BigInt('0x' + randomBytes(48).toString('hex')) % m;
const dec = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Array.isArray(v) ? v.map(String) : String(v)]));
const stats = (a) => {
  const n = a.length, mean = a.reduce((s, x) => s + x, 0) / n;
  const sd = Math.sqrt(a.reduce((s, x) => s + (x - mean) ** 2, 0) / (n - 1 || 1));
  const s = [...a].sort((x, y) => x - y);
  return { n, mean: +mean.toFixed(1), std: +sd.toFixed(1), p50: +(n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2).toFixed(1), raw: a.map((x) => +x.toFixed(1)) };
};

/** PoseidonHash.domainChunks (poseidon-hash.ts:95-108), reduced mod q. */
function chunks(domain) {
  const bytes = Buffer.from(domain, 'utf-8');
  const out = [];
  for (let i = 0; i < bytes.length; i += 31) {
    const padded = Buffer.alloc(32);
    bytes.subarray(i, Math.min(i + 31, bytes.length)).copy(padded, 0);
    out.push(BigInt('0x' + padded.toString('hex')) % q);
  }
  return out;
}
const hash = (xs) => LP.poseidonHash(q, xs);
const jmul = (P, s) => (s % L_J === 0n ? JPt.ZERO : P.multiply(s % L_J));

const ms = rnd(1n << 128n), r = rnd(L_J);
const domainHash = hash(chunks(DOMAIN));
const sessionNonce = rnd(q);
let root = hash([0n, 0n, 0n]);
for (let i = 0; i < 20; i++) root = hash([root, 0n]);
const C = jmul(G_J, ms).add(jmul(H_J, r)).toAffine();
const common = {
  pseudonym: hash([ms, sessionNonce, domainHash]), nullifier: hash([ms, domainHash]) & MASK,
  registryRoot: root, challenge: rnd(q), domainHash, sessionNonce, masterSecret: ms,
  lowNullifier: 0n, lowNullifierNextValue: 0n, lowNullifierNextIdx: 0n,
  merkleSiblings: Array(20).fill(0n), merklePathIndices: Array(20).fill(0n),
};
const V = {
  port: {
    r1cs: BUILD + 'halp-auth-bls12381.r1cs', wasm: BUILD + 'halp-auth-bls12381_js/halp-auth-bls12381.wasm',
    zkey: BUILD + 'halp-auth-bls12381_0.zkey', inputs: { ...common, commitmentX: C.x, commitmentY: C.y, blindingFactor: r },
  },
  nocommit: {
    r1cs: BUILD + 'nocommit/halp-auth-bls12381-nocommit.r1cs', wasm: BUILD + 'nocommit/halp-auth-bls12381-nocommit_js/halp-auth-bls12381-nocommit.wasm',
    zkey: BUILD + 'nocommit/nocommit_0.zkey', inputs: common,
  },
};
const out = {
  date: new Date().toISOString(), machine: `${cpus()[0].model}, ${cpus().length} threads`, node: process.version,
  snarkjs: require(SDK + 'node_modules/snarkjs/package.json').version, loadAvgAtStart: loadavg().map((x) => +x.toFixed(2)),
  ptau: PTAU, runs: RUNS, note: 'nocommit = port minus the in-circuit Jubjub commitment; a lower bound for the SNARK part of a commit-and-prove design, not a protocol',
  variants: {},
};
for (const [k, v] of Object.entries(V)) {
  const info = await snarkjs.r1cs.info(v.r1cs, quiet);
  let zkeyNewMs = 'reused';
  if (!existsSync(v.zkey)) { const t0 = performance.now(); await snarkjs.zKey.newZKey(v.r1cs, PTAU, v.zkey, quiet); zkeyNewMs = +(performance.now() - t0).toFixed(0); }
  v.wtns = BUILD + `${k}-bench.wtns`;
  await snarkjs.wtns.calculate(dec(v.inputs), v.wasm, v.wtns);
  v.vk = await snarkjs.zKey.exportVerificationKey(v.zkey);
  out.variants[k] = { constraints: info.nConstraints, wires: info.nVars, publicInputs: info.nPubInputs, zkeyBytes: statSync(v.zkey).size, zkeyNewMs };
  console.log(k, JSON.stringify(out.variants[k]));
}
// warm-up
for (const v of Object.values(V)) { const pr = await snarkjs.groth16.prove(v.zkey, v.wtns); await snarkjs.groth16.verify(v.vk, pr.publicSignals, pr.proof); }
const pt = { port: [], nocommit: [] }, vt = { port: [], nocommit: [] }, ok = { port: true, nocommit: true }, sz = {};
for (let i = 0; i < RUNS; i++) {
  for (const [k, v] of Object.entries(V)) {
    let t0 = performance.now(); const pr = await snarkjs.groth16.prove(v.zkey, v.wtns); pt[k].push(performance.now() - t0);
    t0 = performance.now(); ok[k] = (await snarkjs.groth16.verify(v.vk, pr.publicSignals, pr.proof)) && ok[k]; vt[k].push(performance.now() - t0);
    sz[k] = JSON.stringify({ proof: pr.proof, publicSignals: pr.publicSignals }).length;
  }
}
for (const k of Object.keys(V)) Object.assign(out.variants[k], { proofsVerify: ok[k], proofJsonBytes: sz[k], proveMs: stats(pt[k]), verifyMs: stats(vt[k]) });
out.ratio_prove_nocommit_over_port = +(out.variants.nocommit.proveMs.mean / out.variants.port.proveMs.mean).toFixed(2);
writeFileSync(new URL('./nocommit-bench.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(JSON.stringify({ port: out.variants.port.proveMs, nocommit: out.variants.nocommit.proveMs, ratio: out.ratio_prove_nocommit_over_port }));
process.exit(0);
