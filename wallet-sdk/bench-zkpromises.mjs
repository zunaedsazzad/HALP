/**
 * zk-promises (Shih et al., USENIX Security 2025) for the comparison with HALP; docs/zk-promises-comparison.md.
 *
 *   published.json, tuned.json   the Rust code, one core and all threads (evaluation/zkpromises/native)
 *   halp-circuit.json            HALP's circuit on the same Rust prover (Groth16 only; HALP's other parts have no Rust code)
 *   snarkjs-1core.json           "same-stack": zk-promises' own constraint systems, exported unchanged, proved with snarkjs and
 *   snarkjs-threads.json         verified with the tools HALP uses (noble decodes points, ffjavascript pairs); and HALP's circuit.
 *                                Not counted: building the witness (Rust only), so zk-promises gets its best case here.
 *   halp-now/                    e2e-halp.mjs again, right before, to see whether the machine is as fast as in bench-nym/
 *
 * Run (after evaluation/zkpromises/setup.sh, the two cargo builds and snark/build.mjs; run-all.sh does all of it):
 *   CORE=2 BENCH_OUT_DIR=<dir> node bench-zkpromises.mjs          ONLY=halp-now,published,tuned,halp-circuit,snarkjs for some parts
 */
import { createRequire } from 'module';
import { spawnSync, execFileSync } from 'child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'fs';
import { cpus, loadavg } from 'os';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';

const HERE = dirname(fileURLToPath(import.meta.url)), ZKP = join(HERE, '../evaluation/zkpromises'), BUILD = join(ZKP, 'snark/build');
const require = createRequire(import.meta.url);
const CORE = process.env.CORE ?? '2';
const OUT = resolve(process.env.BENCH_OUT_DIR ?? join(HERE, '../evaluation/results/bench-zkpromises'));
const HALP_REPS = 15, REPS = Number(process.env.REPS ?? 9), REPS_BIG = Number(process.env.REPS_BIG ?? 3), REPS_JS = Number(process.env.REPS_JS ?? 9), REPS_JS_SCAN = Number(process.env.REPS_JS_SCAN ?? 5);

function stats(a) { // as in bench-nym.mjs
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.ceil(p * s.length) - 1)];
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  return { n: a.length, median, p05: q(0.05), p95: q(0.95), mean: a.reduce((p, c) => p + c, 0) / a.length, raw: a };
}
const run = (cmd, args, env = {}) => {
  const r = spawnSync(cmd, args, { cwd: HERE, env: { ...process.env, ...env }, stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`${args.join(' ')} failed (${r.status ?? r.signal})`);
};

// ── snarkjs worker ───────────────────────────────────────────────────────────
async function snarkjsWorker() {
  const snarkjs = require('snarkjs');
  const gc = require(join(HERE, 'dist/groth16-committed.js'));
  const { bls12_381 } = require('@noble/curves/bls12-381.js');
  const G1 = bls12_381.G1.Point, G2 = bls12_381.G2.Point;
  const curve = await snarkjs.curves.getCurveFromName('bls12381');
  const single = process.env.ZKP_WORKER === '1core';
  if (single && curve.tm && !curve.tm.singleThread) throw new Error('snarkjs is not single-threaded; start with --import ./bench-single-thread.mjs');
  const C1 = curve.G1, C2 = curve.G2, q = curve.r;
  const mem = (p) => ({ type: 'mem', data: new Uint8Array(readFileSync(p)) });
  const b1 = (p) => C1.fromObject(p.map(BigInt)), b2 = (p) => C2.fromObject(p.map((x) => x.map(BigInt)));
  const encode = (p) => [gc.g1FromSnark(p.pi_a).toBytes(true), gc.g2FromSnark(p.pi_b).toBytes(true), gc.g1FromSnark(p.pi_c).toBytes(true)];
  const point = (P, bytes) => { const p = P.fromBytes(bytes); p.assertValidity(); return p; }; // as parseAuthPackage
  const scalar = (x) => { const u = new Uint8Array(32); for (let i = 0; i < 32; i++, x >>= 8n) u[i] = Number(x & 255n); return u; };
  const big = (u) => u.reduceRight((a, b) => (a << 8n) | BigInt(b), 0n);

  async function measure(name, zkeyFile, vk, witness, reps) {
    const zkey = mem(zkeyFile), T = { groth16: [], parse: [], verify: [], verifyWithParse: [] };
    const IC = vk.IC.map(b1), [alpha, beta, gamma, delta] = [b1(vk.vk_alpha_1), b2(vk.vk_beta_2), b2(vk.vk_gamma_2), b2(vk.vk_delta_2)];
    const icBytes = new Uint8Array(IC.length * C1.F.n8 * 2);
    IC.forEach((p, i) => icBytes.set(C1.toAffine(p), i * C1.F.n8 * 2));
    let bytes = 0;
    const check = async (proof, inputs) => {
      const K = new Uint8Array(IC.length * 32);
      [1n, ...inputs].forEach((k, i) => K.set(scalar(k), i * 32));
      const x = await C1.multiExpAffine(icBytes, K);
      return (await curve.pairingEq(C1.neg(proof.a), proof.b, x, gamma, proof.c, delta, alpha, beta)) === true;
    };
    for (let i = 0; i < reps + 1; i++) {
      const w = witness(i);
      let t0 = performance.now();
      const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, w);
      const groth16 = performance.now() - t0;
      const wire = Buffer.concat([...encode(proof), ...publicSignals.map((x) => scalar(BigInt(x)))]);
      bytes = wire.length;
      t0 = performance.now();
      const got = { a: b1(gc.g1ToSnark(point(G1, wire.subarray(0, 48)))), b: b2(gc.g2ToSnark(point(G2, wire.subarray(48, 144)))), c: b1(gc.g1ToSnark(point(G1, wire.subarray(144, 192)))) };
      const inputs = publicSignals.map((_, k) => big(wire.subarray(192 + 32 * k, 224 + 32 * k)));
      if (inputs.some((x) => x >= q)) throw new Error('value out of range');
      const parse = performance.now() - t0;
      t0 = performance.now();
      const ok = await check(got, inputs);
      const verify = performance.now() - t0;
      if (!ok) throw new Error(`${name}: an honest proof was refused`);
      if (await check(got, [(inputs[0] + 1n) % q, ...inputs.slice(1)])) throw new Error(`${name}: a proof for another input was accepted`);
      if (i) for (const [k, x] of Object.entries({ groth16, parse, verify, verifyWithParse: parse + verify })) T[k].push(x);
    }
    const s = { ...Object.fromEntries(Object.entries(T).map(([k, x]) => [k, stats(x)])), messageBytes: bytes };
    console.log(`  snarkjs ${process.env.ZKP_WORKER.padEnd(8)} ${name.padEnd(14)} groth16 ${s.groth16.median.toFixed(0).padStart(6)} ms  verify ${s.verifyWithParse.median.toFixed(1).padStart(5)} ms  ${bytes} B`);
    return s;
  }
  const steps = {};
  const halpWtns = mem(join(OUT, 'halp.wtns'));
  steps['halp-auth'] = await measure('HALP circuit', join(HERE, 'circuits/halp-auth_final.zkey'), JSON.parse(readFileSync(join(HERE, 'circuits/verification_key.json'), 'utf8')), () => halpWtns, REPS_JS);
  const circuits = JSON.parse(readFileSync(join(BUILD, 'circuits.json'), 'utf8'));
  for (const n of Object.keys(circuits)) {
    steps[n] = await measure(n, join(BUILD, `${n}.zkey`), JSON.parse(readFileSync(join(BUILD, `${n}.vkey.json`), 'utf8')), (i) => mem(join(BUILD, `${n}.${i}.wtns`)),
      !single ? 5 : n.startsWith('scan') ? REPS_JS_SCAN : REPS_JS);
  }
  writeFileSync(join(OUT, `snarkjs-${process.env.ZKP_WORKER}.json`), JSON.stringify({ threads: single ? 1 : cpus().length, circuits, steps }, null, 2));
}

/** One valid HALP witness (the proving time does not depend on its values). */
async function halpWitness() {
  const { snarkjs, PoseidonHash, FieldOperations, loginInput, PATHS, mem } = await import('./test/lib/a1-fixtures.mjs');
  await PoseidonHash.init();
  const ms = FieldOperations.randomMasterSecret(), dh = await PoseidonHash.domainHashAsync('relying-party.example.com');
  const i = loginInput({ ms }, dh);
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: String(i.pseudonym), nullifier: String(i.nullifier), challenge: '12345', domainHash: String(dh), sessionNonce: String(i.sessionNonce), masterSecret: String(ms) }, mem(PATHS.wasm), w);
  writeFileSync(join(OUT, 'halp.wtns'), w.data);
}

function orchestrate() {
  mkdirSync(join(OUT, 'halp-now'), { recursive: true });
  const only = process.env.ONLY?.split(',') ?? ['halp-now', 'published', 'tuned', 'halp-circuit', 'snarkjs'];
  const loadStart = loadavg()[0].toFixed(2), env = { REPS: String(REPS), REPS_BIG: String(REPS_BIG), CORE };
  const node1 = ['-c', CORE, process.execPath, '--import', './bench-single-thread.mjs'];
  if (only.includes('halp-now')) run('taskset', [...node1, 'e2e-halp.mjs'], { RUNS: String(HALP_REPS), BENCH_OUT_DIR: join(OUT, 'halp-now') });
  run(process.execPath, ['bench-zkpromises.mjs'], { ZKP_WORKER: 'halp-witness', BENCH_OUT_DIR: OUT });
  if (only.includes('published')) run(join(ZKP, 'native/target/release/zkp-bench'), ['published', join(OUT, 'published.json')], env);
  const native = join(ZKP, 'native/target/native/release/zkp-bench');
  if (only.includes('tuned')) run(native, ['tuned', join(OUT, 'tuned.json')], env);
  if (only.includes('halp-circuit')) run(native, ['halp', join(HERE, '../circuits/build/halp-auth.r1cs'), join(OUT, 'halp.wtns'), join(OUT, 'halp-circuit.json')], env);
  if (only.includes('snarkjs')) {
    run('taskset', [...node1, 'bench-zkpromises.mjs'], { ZKP_WORKER: '1core', BENCH_OUT_DIR: OUT });
    run(process.execPath, ['bench-zkpromises.mjs'], { ZKP_WORKER: 'threads', BENCH_OUT_DIR: OUT });
  }
  writeFileSync(join(OUT, 'run.json'), JSON.stringify({ generatedAt: new Date().toISOString(), cpu: cpus()[0].model.trim(), pinnedCore: CORE,
    zkPromisesCommit: execFileSync('git', ['-C', join(ZKP, 'vendor/zk-promises'), 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    rustc: execFileSync('rustc', ['--version'], { cwd: join(ZKP, 'native'), encoding: 'utf8' }).trim(), parts: only, loadStart, loadEnd: loadavg()[0].toFixed(2), config: env }, null, 2));
  console.log(`→ ${OUT}`);
}

const W = process.env.ZKP_WORKER;
if (W) (W === 'halp-witness' ? halpWitness() : snarkjsWorker()).then(() => process.exit(0), (e) => { console.error(e); process.exit(1); });
else orchestrate();
