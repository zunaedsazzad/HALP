// witness-bench.mjs — Leg B, correct BLS12-381 port: real witness, negative cases, witness timing,
// and (optionally) one Groth16 prove + verify to show the port produces VERIFYING proofs.
//
// Inputs are built the way the SDK would build them after the port: Poseidon over the BLS12-381
// scalar field (lib-poseidon.mjs, plain form via @noble/curves) and Jubjub commitments
// (@noble/curves jubjub, generators from jubjub-gens.mjs). Witness generation asserts every `===`
// in the circuit, so a successful witness shows the circuit's optimized Poseidon and its Jubjub
// arithmetic agree with the TypeScript side on these inputs.
//
// BN254 baseline: the SHIPPED circuit (circuits/build/halp-auth_js), with real BN254 inputs
// (circomlibjs Poseidon, dist/babyjub-noble.js commitment). Both timed with snarkjs.wtns.calculate
// into memory, interleaved, after a warm-up — the e2e harness's method (e2e-halp.mjs:237-239).
//
//   BUILD_DIR=<dir with halp-auth-bls12381_js and .r1cs>  RUNS=20
//   PTAU=<bls12381 prepared ptau, power >= 15>  → also groth16 setup (zkey_0) + prove + verify
//
// Usage: node scratch/bls12381-legb-port-2026-12-13/witness-bench.mjs
import { createRequire } from 'module';
import { writeFileSync, existsSync, statSync } from 'fs';
import { randomBytes } from 'crypto';
import { cpus, loadavg } from 'os';
import * as LP from './lib-poseidon.mjs';
import { G as G_J, H as H_J, L_J, Pt as JPt } from './jubjub-gens.mjs';

const REPO = '/home/zunaed/Desktop/research/Halp_system/';
const SDK = REPO + 'wallet-sdk/';
const BUILD = process.env.BUILD_DIR || '/tmp/claude-1000/s/887796205823/scratchpad/legb-port/build/';
const require = createRequire(SDK + 'package.json');
const snarkjs = require('snarkjs');
const { buildPoseidon } = require('circomlibjs');
const bj = require(SDK + 'dist/babyjub-noble.js');
const { canonicalizeDomain } = require(SDK + 'dist/domain.js');

const RUNS = Number(process.env.RUNS || 20);
const MASK = (1n << 252n) - 1n;
const q = LP.Q_BLS;
const p = LP.P_BN254;
const DOMAIN = canonicalizeDomain('https://relying-party.example.com');
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const quiet = { info: () => {}, debug: () => {}, warn: (m) => console.log('WARN', m), error: (m) => console.log('ERR', m) };
const rnd = (m) => BigInt('0x' + randomBytes(48).toString('hex')) % m;
const dec = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Array.isArray(v) ? v.map(String) : String(v)]));

/** PoseidonHash.domainChunks (poseidon-hash.ts:95-108), reduced mod the given field. */
function chunks(domain, m) {
  const bytes = Buffer.from(domain, 'utf-8');
  const out = [];
  for (let i = 0; i < bytes.length; i += 31) {
    const padded = Buffer.alloc(32);
    bytes.subarray(i, Math.min(i + 31, bytes.length)).copy(padded, 0);
    out.push(BigInt('0x' + padded.toString('hex')) % m);
  }
  return out;
}

function legBInputs(hash, field, commit, ms, r) {
  const domainHash = hash(chunks(DOMAIN, field));
  const sessionNonce = rnd(field);
  let root = hash([0n, 0n, 0n]);
  for (let i = 0; i < 20; i++) root = hash([root, 0n]);
  const C = commit(ms, r);
  return {
    pseudonym: hash([ms, sessionNonce, domainHash]),
    nullifier: hash([ms, domainHash]) & MASK,
    commitmentX: C.x, commitmentY: C.y,
    registryRoot: root, challenge: rnd(field), domainHash, sessionNonce,
    masterSecret: ms, blindingFactor: r,
    lowNullifier: 0n, lowNullifierNextValue: 0n, lowNullifierNextIdx: 0n,
    merkleSiblings: Array(20).fill(0n), merklePathIndices: Array(20).fill(0n),
  };
}

const hashBLS = (xs) => LP.poseidonHash(q, xs);
const jmul = (P, s) => (s % L_J === 0n ? JPt.ZERO : P.multiply(s % L_J));
const commitJ = (ms, r) => jmul(G_J, ms).add(jmul(H_J, r)).toAffine();
const blsInputs = (ms = BigInt('0x' + randomBytes(16).toString('hex')), r = rnd(L_J)) => legBInputs(hashBLS, q, commitJ, ms, r);

async function accepts(wasm, inputs) {
  try {
    await snarkjs.wtns.calculate(dec(inputs), wasm, { type: 'mem' });
    return true;
  } catch {
    return false;
  }
}
const stats = (a) => {
  const m = a.reduce((s, x) => s + x, 0) / a.length;
  const sd = Math.sqrt(a.reduce((s, x) => s + (x - m) ** 2, 0) / Math.max(1, a.length - 1));
  const s = [...a].sort((x, y) => x - y);
  return { n: a.length, mean: +m.toFixed(1), std: +sd.toFixed(1), p50: +s[Math.floor(s.length / 2)].toFixed(1), raw: a.map((v) => +v.toFixed(1)) };
};

async function main() {
  log(`node ${process.version} · ${cpus()[0].model.trim()} · ${cpus().length} threads · RUNS=${RUNS}`);
  const BLS = { wasm: BUILD + 'halp-auth-bls12381_js/halp-auth-bls12381.wasm', r1cs: BUILD + 'halp-auth-bls12381.r1cs' };
  const BN = { wasm: REPO + 'circuits/build/halp-auth_js/halp-auth.wasm', zkey: REPO + 'circuits/build/halp-auth_final.zkey' };
  const { execSync } = await import('child_process');
  const out = {
    date: new Date().toISOString(), buildDir: BUILD, runs: RUNS,
    machine: `${cpus()[0].model.trim()}, ${cpus().length} threads`, node: process.version,
    circom: execSync('circom --version').toString().trim(),
    snarkjs: require(SDK + 'node_modules/snarkjs/package.json').version,
    loadAvgAtStart: loadavg().map((x) => +x.toFixed(2)),
  };

  const r1 = await snarkjs.r1cs.info(BLS.r1cs, quiet);
  out.r1cs = { curve: r1.curve.name, constraints: r1.nConstraints, wires: r1.nVars, publicInputs: r1.nPubInputs, privateInputs: r1.nPrvInputs };
  log('BLS12-381 r1cs', out.r1cs);

  // ── correctness: honest witness + full R1CS check ──────────────────────────
  const honest = blsInputs();
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate(dec(honest), BLS.wasm, w);
  const tmpW = BUILD + 'bls-honest.wtns';
  await snarkjs.wtns.calculate(dec(honest), BLS.wasm, tmpW);
  out.honestWitness = { generated: true, r1csCheck: await snarkjs.wtns.check(BLS.r1cs, tmpW, quiet) };

  // honest users whose raw nullifier hash is >= 2^254 (the 254-bit Num2Bits_strict could not
  // decompose them): count how many of 20 fresh users that is, and that all of them pass
  let hi = 0, hiOk = 0;
  for (let i = 0; i < 20; i++) {
    const inp = blsInputs();
    const raw = hashBLS([inp.masterSecret, inp.domainHash]);
    if (raw >= 1n << 254n) { hi++; if (await accepts(BLS.wasm, inp)) hiOk++; }
  }
  out.honestHighNullifier = { usersWithRawNfAtLeast2pow254: `${hi}/20`, accepted: `${hiOk}/${hi}` };

  // ── negative cases (witness generation must fail) ─────────────────────────
  const ms = honest.masterSecret, r = honest.blindingFactor;
  const recompute = (m) => blsInputs(m, r);
  const neg = {};
  neg.tamperedPseudonym = await accepts(BLS.wasm, { ...honest, pseudonym: (honest.pseudonym + 1n) % q });
  neg.tamperedCommitment = await accepts(BLS.wasm, { ...honest, commitmentX: (honest.commitmentX + 1n) % q });
  neg.msEq2pow129 = await accepts(BLS.wasm, recompute(1n << 129n));
  // ms + ℓ_J opens the SAME commitment; Poseidon gives a different nullifier (the G-7/R-1 alias)
  const alias = recompute(ms + L_J);
  out.aliasSameCommitment = alias.commitmentX === honest.commitmentX && alias.commitmentY === honest.commitmentY;
  neg.msPlusEllJ = await accepts(BLS.wasm, alias);
  let unmasked;
  do { unmasked = blsInputs(); } while (hashBLS([unmasked.masterSecret, unmasked.domainHash]) < 1n << 252n);
  neg.unmaskedNullifier = await accepts(BLS.wasm, { ...unmasked, nullifier: hashBLS([unmasked.masterSecret, unmasked.domainHash]) });
  neg.bn254PoseidonPseudonym = await (async () => {
    const pos = await buildPoseidon();
    const P = pos.F.toObject(pos([ms, honest.sessionNonce % p, honest.domainHash % p].map((x) => pos.F.e(x))));
    return accepts(BLS.wasm, { ...honest, pseudonym: P });
  })();
  out.negativeCasesAccepted = neg; // every value must be false
  out.boundary = { msEq2pow129minus1: await accepts(BLS.wasm, recompute((1n << 129n) - 1n)), msZero: await accepts(BLS.wasm, recompute(0n)) };
  log('correctness', JSON.stringify({ honest: out.honestWitness, hi: out.honestHighNullifier, neg, boundary: out.boundary, alias: out.aliasSameCommitment }));

  // ── witness-generation timing, interleaved ────────────────────────────────
  const poseidonBN = await buildPoseidon();
  const F = poseidonBN.F;
  const hashBN = (xs) => F.toObject(poseidonBN(xs.map((x) => F.e(x))));
  const commitBJ = (m, rr) => bj.toPt(bj.commit(m, rr));
  const bnIn = dec(legBInputs(hashBN, p, commitBJ, BigInt('0x' + randomBytes(16).toString('hex')), rnd(bj.L_BJ)));
  const blsIn = dec(blsInputs());
  // Four builds: the Poseidon constants file's width coverage sets the wasm size (circomlib ships
  // widths 2..17; HALP uses 3 and 4), and snarkjs.wtns.calculate recompiles the wasm on every call.
  const V = {
    bn254_t2_17_shipped: { dir: REPO + 'circuits/build/halp-auth_js/', name: 'halp-auth', inputs: bnIn },
    bn254_t2_5: { dir: BUILD + 'bn-t2-5/halp-auth_js/', name: 'halp-auth', inputs: bnIn },
    bls12381_t2_5: { dir: BUILD + 'halp-auth-bls12381_js/', name: 'halp-auth-bls12381', inputs: blsIn },
    bls12381_t2_17: { dir: BUILD + 'bls-t2-17/halp-auth-bls12381_js/', name: 'halp-auth-bls12381', inputs: blsIn },
  };
  for (const v of Object.values(V)) {
    v.wasm = v.dir + v.name + '.wasm';
    // execution only: circom's generated witness_calculator.js, wasm compiled once
    const { readFileSync } = await import('fs');
    v.wc = await require(v.dir + 'witness_calculator.js')(readFileSync(v.wasm));
  }
  for (let i = 0; i < 3; i++) for (const v of Object.values(V)) {
    await snarkjs.wtns.calculate(v.inputs, v.wasm, { type: 'mem' });
    await v.wc.calculateWTNSBin(v.inputs, 0);
  }
  const full = Object.fromEntries(Object.keys(V).map((k) => [k, []]));
  const exec = Object.fromEntries(Object.keys(V).map((k) => [k, []]));
  for (let i = 0; i < RUNS; i++) {
    for (const [k, v] of Object.entries(V)) {
      let t0 = performance.now();
      await snarkjs.wtns.calculate(v.inputs, v.wasm, { type: 'mem' });
      full[k].push(performance.now() - t0);
      t0 = performance.now();
      await v.wc.calculateWTNSBin(v.inputs, 0);
      exec[k].push(performance.now() - t0);
    }
  }
  out.witnessMs = {
    method: 'interleaved; "wtnsCalculate" = snarkjs.wtns.calculate into memory (wasm compiled per call, the e2e-halp.mjs:237-239 method); "execOnly" = witness_calculator.calculateWTNSBin with the wasm compiled once',
    wtnsCalculate: Object.fromEntries(Object.entries(full).map(([k, a]) => [k, stats(a)])),
    execOnly: Object.fromEntries(Object.entries(exec).map(([k, a]) => [k, stats(a)])),
  };
  const ratio = (m, a, b) => +(out.witnessMs[m][a].mean / out.witnessMs[m][b].mean).toFixed(2);
  out.witnessRatios = {
    wtnsCalculate_bls_over_bn_same_coverage_t2_17: ratio('wtnsCalculate', 'bls12381_t2_17', 'bn254_t2_17_shipped'),
    wtnsCalculate_bls_over_bn_same_coverage_t2_5: ratio('wtnsCalculate', 'bls12381_t2_5', 'bn254_t2_5'),
    execOnly_bls_over_bn_t2_17: ratio('execOnly', 'bls12381_t2_17', 'bn254_t2_17_shipped'),
    execOnly_bls_over_bn_t2_5: ratio('execOnly', 'bls12381_t2_5', 'bn254_t2_5'),
  };
  out.wasmBytes = Object.fromEntries(Object.entries(V).map(([k, v]) => [k, statSync(v.wasm).size]));
  log('witness', JSON.stringify(Object.fromEntries(Object.entries(full).map(([k, a]) => [k, stats(a).mean]))), JSON.stringify(out.witnessRatios));

  // ── optional: Groth16 setup + one real BLS12-381 proof ────────────────────
  const PTAU = process.env.PTAU;
  if (PTAU && existsSync(PTAU)) {
    const zk = BUILD + 'halp-auth-bls12381_0.zkey';
    let t0 = performance.now();
    const created = !existsSync(zk);
    if (created) await snarkjs.zKey.newZKey(BLS.r1cs, PTAU, zk, quiet);
    out.zkeyNewMs = created ? +(performance.now() - t0).toFixed(0) : 'reused from an earlier run in BUILD_DIR';
    const vk = await snarkjs.zKey.exportVerificationKey(zk);
    const pr = [], vf = [];
    let proof, ok = true;
    for (let i = 0; i < 3; i++) {
      t0 = performance.now(); proof = await snarkjs.groth16.prove(zk, w); pr.push(performance.now() - t0);
      t0 = performance.now(); ok = ok && (await snarkjs.groth16.verify(vk, proof.publicSignals, proof.proof)); vf.push(performance.now() - t0);
    }
    const bad = [...proof.publicSignals];
    bad[1] = ((BigInt(bad[1]) + 1n) % q).toString();
    out.groth16 = {
      note: 'sanity check of the port, 3 runs, NOT a replacement for the timing table (scratch/bls12381-legb-timing-2026-12-13)',
      ptau: PTAU, zkeyBytes: statSync(zk).size, vkCurve: vk.curve,
      proofsVerify: ok, tamperedNullifierRejected: !(await snarkjs.groth16.verify(vk, bad, proof.proof)),
      proveMs: stats(pr), verifyMs: stats(vf), proofJsonBytes: Buffer.byteLength(JSON.stringify(proof)),
    };
    log('groth16', JSON.stringify({ ok, tamperedRejected: out.groth16.tamperedNullifierRejected, prove: out.groth16.proveMs.mean, verify: out.groth16.verifyMs.mean }));
  } else {
    out.groth16 = 'skipped (set PTAU to a prepared bls12381 ptau of power >= 15)';
  }

  writeFileSync(new URL('./witness-bench.json', import.meta.url), JSON.stringify(out, null, 2));
  log('wrote witness-bench.json');
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
