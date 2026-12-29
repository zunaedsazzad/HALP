/**
 * ShadowPath's SMT status relation ("same stack": our port, snarkjs) next to HALP; docs/shadowpath-comparison.md.
 *   CORE=2 node bench.mjs [outdir]      after build.mjs and test.mjs, on an idle machine; about 2 minutes
 * Timed: witness, Groth16 proof, decoding (noble, with subgroup checks) and verifying (ffjavascript pairings), as for HALP,
 * FAB and zk-promises. Not timed: fetching the registry, updating the tree, finding the path, the five values of x.
 */
import { spawnSync } from 'child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'fs';
import { cpus, loadavg } from 'os';
import { join, resolve } from 'path';
import { OUT, ROOT, Q, Registry, credential, lookup, present, require } from './lib.mjs';
const SDK = join(ROOT, 'wallet-sdk'), RES = resolve(process.argv[2] ?? join(ROOT, 'evaluation/results/bench-shadowpath')), CORE = process.env.CORE ?? '2';
const W = process.env.SP_WORKER, snarkjs = require('snarkjs');
mkdirSync(join(RES, 'halp-now'), { recursive: true });
const stats = (a) => { const s = [...a].sort((x, y) => x - y), q = (p) => s[Math.ceil(p * s.length) - 1], n = s.length;
  return { n, median: n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2, p05: q(0.05), p95: q(0.95), raw: a }; };

if (W) {
  const gc = require(join(SDK, 'dist/groth16-committed.js')), { bls12_381 } = require('@noble/curves/bls12-381.js');
  const curve = await snarkjs.curves.getCurveFromName('bls12381'), C1 = curve.G1, C2 = curve.G2;
  if (W === '1core' && curve.tm && !curve.tm.singleThread) throw new Error('snarkjs is not single-threaded');
  const b1 = (p) => C1.fromObject(p.map(BigInt)), b2 = (p) => C2.fromObject(p.map((x) => x.map(BigInt)));
  const vk = JSON.parse(readFileSync(join(OUT, 'smt.vkey.json'), 'utf8')), IC = new Uint8Array(vk.IC.length * C1.F.n8 * 2);
  vk.IC.forEach((p, i) => IC.set(C1.toAffine(b1(p)), i * C1.F.n8 * 2));
  const [al, be, ga, de] = [b1(vk.vk_alpha_1), b2(vk.vk_beta_2), b2(vk.vk_gamma_2), b2(vk.vk_delta_2)];
  const le = (x) => { const u = new Uint8Array(32); for (let i = 0; i < 32; i++, x >>= 8n) u[i] = Number(x & 255n); return u; };
  const big = (u) => u.reduceRight((a, b) => (a << 8n) | BigInt(b), 0n);
  const point = (P, b) => { const p = P.fromBytes(b); p.assertValidity(); return p; };
  const check = async (p, x) => { const K = new Uint8Array(vk.IC.length * 32); [1n, ...x].forEach((k, i) => K.set(le(k), i * 32));
    return curve.pairingEq(C1.neg(p.a), p.b, await C1.multiExpAffine(IC, K), ga, p.c, de, al, be); };
  const mem = (p) => ({ type: 'mem', data: new Uint8Array(readFileSync(p)) });
  const zkey = mem(join(OUT, 'smt.zkey')), wasm = mem(join(OUT, 'shadowpath-smt_js/shadowpath-smt.wasm'));
  const reg = new Registry(); for (let i = 0; i < 100; i++) reg.revoke(lookup(credential().vcid));
  const T = { witness: [], groth16: [], prove: [], parse: [], verify: [], verifyWithParse: [] }; let bytes;
  for (let i = 0; i <= Number(process.env.REPS ?? 9); i++) {
    const input = present(reg, credential()), w = { type: 'mem' }, t = [performance.now()];
    await snarkjs.wtns.calculate(input, wasm, w); t.push(performance.now());
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, w); t.push(performance.now());
    const wire = Buffer.concat([gc.g1FromSnark(proof.pi_a).toBytes(true), gc.g2FromSnark(proof.pi_b).toBytes(true), gc.g1FromSnark(proof.pi_c).toBytes(true), ...publicSignals.map((x) => le(BigInt(x)))]);
    bytes = wire.length; if (!i) writeFileSync(join(RES, 'smt.wtns'), w.data);
    t.push(performance.now());
    const got = { a: b1(gc.g1ToSnark(point(bls12_381.G1.Point, wire.subarray(0, 48)))), b: b2(gc.g2ToSnark(point(bls12_381.G2.Point, wire.subarray(48, 144)))), c: b1(gc.g1ToSnark(point(bls12_381.G1.Point, wire.subarray(144, 192)))) };
    const x = publicSignals.map((_, k) => big(wire.subarray(192 + 32 * k, 224 + 32 * k))); if (x.some((v) => v >= Q)) throw new Error('range');
    t.push(performance.now()); const ok = await check(got, x); t.push(performance.now());
    if (ok !== true || (await check(got, [x[0] + 1n, ...x.slice(1)])) === true) throw new Error('verification is wrong');
    if (i) { T.witness.push(t[1] - t[0]); T.groth16.push(t[2] - t[1]); T.prove.push(t[2] - t[0]); T.parse.push(t[4] - t[3]); T.verify.push(t[5] - t[4]); T.verifyWithParse.push(t[5] - t[3]); }
  }
  const o = { threads: W === '1core' ? 1 : cpus().length, circuit: JSON.parse(readFileSync(join(OUT, 'size.json'), 'utf8')), messageBytes: bytes, ...Object.fromEntries(Object.entries(T).map(([k, v]) => [k, stats(v)])) };
  writeFileSync(join(RES, `smt-${W}.json`), JSON.stringify(o, null, 2));
  console.log(W, Object.keys(T).map((k) => `${k} ${o[k].median.toFixed(1)} [${o[k].p05.toFixed(1)}-${o[k].p95.toFixed(1)}]`).join('  '), bytes, 'B'); process.exit(0);
}
const run = (cmd, args, env = {}) => { const r = spawnSync(cmd, args, { cwd: SDK, env: { ...process.env, ...env }, stdio: ['ignore', 'inherit', 'inherit'] }); if (r.status !== 0) throw new Error(`${cmd} ${args} failed`); };
const loadStart = loadavg()[0], pin = ['-c', CORE, process.execPath, '--import', './bench-single-thread.mjs'], me = process.argv[1];
run('taskset', [...pin, 'e2e-halp.mjs'], { RUNS: '15', BENCH_OUT_DIR: join(RES, 'halp-now') });
run('taskset', [...pin, me, RES], { SP_WORKER: '1core' });
run(process.execPath, [me, RES], { SP_WORKER: 'threads' });
const native = join(ROOT, 'evaluation/zkpromises/native/target/native/release/zkp-bench'); // the same Rust prover as in the zk-promises comparison
run(native, ['halp', join(OUT, 'shadowpath-smt.r1cs'), join(RES, 'smt.wtns'), join(RES, 'smt-rust.json')], { REPS: '9', CORE });
run(native, ['halp', join(ROOT, 'circuits/build/halp-auth.r1cs'), join(ROOT, 'evaluation/results/bench-zkpromises/halp.wtns'), join(RES, 'halp-rust.json')], { REPS: '9', CORE });
writeFileSync(join(RES, 'run.json'), JSON.stringify({ generatedAt: new Date().toISOString(), cpu: cpus()[0].model.trim(), node: process.version, pinnedCore: CORE, loadStart, loadEnd: loadavg()[0] }, null, 2));
