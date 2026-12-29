/**
 * FAB (Soler et al., IEEE OJCS 2026) for the comparison with HALP; docs/fab-comparison-plan.md.
 *
 *   native-1core/, native-12threads/   the Rust code: published, tuned, corrected (evaluation/fab/native)
 *   circom.json                        "same-stack": the corrected circuits in circom, proved with snarkjs on one core,
 *                                      with the tools HALP uses: snarkjs' wtns + groth16.prove; noble to decode points;
 *                                      ffjavascript's pairing to verify. Not counted: hashing x and finding the tree
 *                                      path (under 0.1 ms per realm in Rust), so FAB gets its best case here.
 *
 * R = trusted realms (one more proof each), d = depth of the blocklist tree. HALP is not measured here: its numbers
 * come from bench-nym in the same run of evaluation/run-all.sh.
 *
 * Run (after evaluation/fab/setup.sh, the two cargo builds and circom/build.mjs; run-all.sh does all of it):
 *   CORE=2 BENCH_OUT_DIR=<dir> node bench-fab.mjs
 *   REPS=2 REPS_BIG=1 RS=0,1 DS=10 FILLS=0 node bench-fab.mjs       # quick look
 */
import { createRequire } from 'module';
import { spawnSync, execFileSync } from 'child_process';
import { mkdirSync, readFileSync, writeFileSync, rmSync } from 'fs';
import { cpus, loadavg } from 'os';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { randomBytes } from 'crypto';

const HERE = dirname(fileURLToPath(import.meta.url)), FAB = join(HERE, '../evaluation/fab'), BUILD = join(FAB, 'circom/build');
const require = createRequire(import.meta.url);
const CORE = process.env.CORE ?? '2';
const OUT = resolve(process.env.BENCH_OUT_DIR ?? join(HERE, '../evaluation/results/bench-fab'));
const list = (name, d) => (process.env[name] ?? d).split(',').map(Number);
const REPS = Number(process.env.REPS ?? 15), REPS_BIG = Number(process.env.REPS_BIG ?? 5), DEPTH = Number(process.env.DEPTH ?? 20);
const RS = list('RS', '0,1,2,5,10,20,100'), DS = list('DS', '10,16,20,26,30');
const RS_CIRCOM = RS.filter((r) => r <= 20), BIG_CIRCOM = 10; // from this R on, REPS_BIG logins (as in Rust)
const RUST = { published: 'target/release/fab-bench', tuned: 'target/native/release/fab-bench', corrected: 'target/native/release/fab-bench' };

function stats(a) { // as in bench-nym.mjs
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.ceil(p * s.length) - 1)];
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  return { n: a.length, median, p05: q(0.05), p95: q(0.95), mean: a.reduce((p, c) => p + c, 0) / a.length, raw: a };
}
const run = (cmd, args, env) => {
  const r = spawnSync(cmd, args, { cwd: HERE, env: { ...process.env, ...env }, stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`${args.join(' ')} failed (${r.status ?? r.signal})`);
};

// ── same-stack worker (one core) ─────────────────────────────────────────────
async function circomWorker() {
  const snarkjs = require('snarkjs');
  const gc = require(join(HERE, 'dist/groth16-committed.js'));
  const { bls12_381 } = require('@noble/curves/bls12-381.js');
  const G1 = bls12_381.G1.Point, G2 = bls12_381.G2.Point;
  const curve = await snarkjs.curves.getCurveFromName('bls12381');
  if (curve.tm && !curve.tm.singleThread) throw new Error('snarkjs is not single-threaded; start with --import ./bench-single-thread.mjs');
  const { Fr } = curve, C1 = curve.G1, C2 = curve.G2;
  const mem = (p) => ({ type: 'mem', data: new Uint8Array(readFileSync(p)) });
  const b1 = (p) => C1.fromObject(p.map(BigInt)), b2 = (p) => C2.fromObject(p.map((x) => x.map(BigInt)));

  function circuit(name) {
    const vk = JSON.parse(readFileSync(join(BUILD, `${name}.vkey.json`), 'utf8'));
    return { zkey: mem(join(BUILD, `${name}.zkey`)), wasm: mem(join(BUILD, `${name}_js/${name}.wasm`)),
      IC: vk.IC.map(b1), alpha: b1(vk.vk_alpha_1), beta: b2(vk.vk_beta_2), gamma: b2(vk.vk_gamma_2), delta: b2(vk.vk_delta_2) };
  }
  const t = { wtns: 0, groth16: 0 };
  async function prove(c, input) {
    const w = { type: 'mem' };
    let t0 = performance.now();
    await snarkjs.wtns.calculate(input, c.wasm, w);
    t.wtns += performance.now() - t0; t0 = performance.now();
    const { proof } = await snarkjs.groth16.prove(c.zkey, w);
    t.groth16 += performance.now() - t0;
    return proof;
  }
  const encode = (p) => [gc.g1FromSnark(p.pi_a).toBytes(true), gc.g2FromSnark(p.pi_b).toBytes(true), gc.g1FromSnark(p.pi_c).toBytes(true)];
  // as parseAuthPackage: decompress, curve equation, prime-order subgroup
  const point = (P, bytes) => { const p = P.fromBytes(bytes); p.assertValidity(); return p; };
  const decode = (b) => {
    const [A, B, C] = [point(G1, b.subarray(0, 48)), point(G2, b.subarray(48, 144)), point(G1, b.subarray(144, 192))];
    return { a: b1(gc.g1ToSnark(A)), b: b2(gc.g2ToSnark(B)), c: b1(gc.g1ToSnark(C)) };
  };
  const scalar = (x) => { const u = new Uint8Array(32); for (let i = 0; i < 32; i++, x >>= 8n) u[i] = Number(x & 255n); return u; };
  const q = curve.r;
  const msm = (pts, ks) => {
    const P = new Uint8Array(pts.length * C1.F.n8 * 2), K = new Uint8Array(ks.length * 32);
    pts.forEach((p, i) => P.set(C1.toAffine(p), i * C1.F.n8 * 2)); ks.forEach((k, i) => K.set(scalar(((k % q) + q) % q), i * 32));
    return C1.multiExpAffine(P, K);
  };
  /** All proofs of a login in one multi-pairing (random linear combination, 128-bit), as the Rust harness does. */
  async function verify(groups) {
    const pairs = [];
    let first = true;
    for (const [c, items] of groups) {
      if (!items.length) continue;
      const rs = items.map(() => { const r = first ? 1n : BigInt('0x' + randomBytes(16).toString('hex')); first = false; return r; });
      const ic = c.IC.map((_, j) => items.reduce((s, [inputs], i) => (s + rs[i] * (j ? BigInt(inputs[j - 1]) : 1n)) % q, 0n));
      items.forEach(([, p], i) => pairs.push(C1.neg(rs[i] === 1n ? p.a : C1.timesScalar(p.a, scalar(rs[i]))), p.b));
      pairs.push(await msm(c.IC, ic), c.gamma);
      pairs.push(items.length === 1 && rs[0] === 1n ? items[0][1].c : await msm(items.map(([, p]) => p.c), rs), c.delta);
      pairs.push(rs.length === 1 && rs[0] === 1n ? c.alpha : C1.timesScalar(c.alpha, scalar(rs.reduce((a, b) => a + b, 0n))), c.beta);
    }
    return (await curve.pairingEq(...pairs)) === true;
  }

  const auth = circuit('fab-auth');
  const vecs = JSON.parse(readFileSync(process.env.FAB_VECTORS, 'utf8'));
  async function logins(d, R, n) {
    const block = circuit(`fab-block-${d}`), v = vecs[d], T = { prove: [], wtns: [], groth16: [], parse: [], verify: [], verifyEach: [] };
    let bytes = 0;
    for (let i = 0; i < n + 1; i++) {
      const l = v.logins[i], realms = v.logins[i].realms.slice(0, R);
      if (realms.length !== R) throw new Error('not enough realms in the vectors');
      t.wtns = t.groth16 = 0;
      let t0 = performance.now();
      const proofs = [await prove(auth, { pseudonym: l.id, seed: l.seed, issuer: v.issuer, x: l.x, e: l.e, s: l.s })];
      for (const r of realms) proofs.push(await prove(block, { pseudonym: l.id, seed: l.seed, seed2: r.seed, root: r.free.root, x: l.x,
        lower: r.free.lower, upper: r.free.upper, path: r.free.path, index: r.free.path.map((_, k) => Math.floor(r.free.index / 2 ** k) & 1) }));
      const proveMs = performance.now() - t0;
      const wire = Buffer.concat([scalar(BigInt(l.id)), ...proofs.flatMap(encode)]);
      bytes = wire.length;
      t0 = performance.now();
      const got = Array.from({ length: R + 1 }, (_, k) => decode(wire.subarray(32 + 192 * k, 224 + 192 * k)));
      const id = wire.subarray(0, 32).reduceRight((a, b) => (a << 8n) | BigInt(b), 0n);
      const parseMs = performance.now() - t0;
      const a = (x) => [[x, l.seed, ...v.issuer], got[0]], b = (x) => realms.map((r, k) => [[x, l.seed, r.seed, r.free.root], got[k + 1]]);
      t0 = performance.now();
      const ok = await verify([[auth, [a(id)]], [block, b(id)]]);
      const verifyMs = performance.now() - t0;
      t0 = performance.now();
      let each = await verify([[auth, [a(id)]]]);
      for (const x of b(id)) each &&= await verify([[block, [x]]]);
      const eachMs = performance.now() - t0;
      if (!ok || !each) throw new Error('an honest login was refused');
      if (await verify([[auth, [a(id + 1n)]], [block, b(id)]]) || (R && await verify([[auth, [a(id)]], [block, b(id + 1n)]]))) throw new Error('a login with another ID was accepted');
      if (i) for (const [k, x] of Object.entries({ prove: proveMs, wtns: t.wtns, groth16: t.groth16, parse: parseMs, verify: verifyMs, verifyEach: eachMs })) T[k].push(x);
    }
    const s = Object.fromEntries(Object.entries(T).map(([k, x]) => [k, stats(x)]));
    s.verifyWithParse = stats(T.parse.map((x, i) => x + T.verify[i]));
    s.loginBytes = bytes;
    console.log(`  FAB same-stack R=${String(R).padEnd(3)} d=${d}  prove ${s.prove.median.toFixed(0).padStart(6)} ms  verify ${s.verify.median.toFixed(1).padStart(6)} ms  ${bytes} B`);
    return s;
  }
  const byRealms = {}, byDepth = {};
  for (const R of RS_CIRCOM) byRealms[R] = await logins(DEPTH, R, R >= BIG_CIRCOM ? REPS_BIG : REPS);
  for (const d of DS) byDepth[d] = await logins(d, 1, REPS);
  writeFileSync(join(OUT, 'circom.json'), JSON.stringify({ variant: 'same-stack', depth: DEPTH, reps: REPS,
    circuits: JSON.parse(readFileSync(join(BUILD, 'circuits.json'), 'utf8')), byRealms, byDepth }, null, 2));
}

// ── orchestrator ─────────────────────────────────────────────────────────────
function orchestrate() {
  mkdirSync(OUT, { recursive: true });
  const only = process.env.ONLY?.split(',') ?? ['native-1core', 'native-12threads', 'circom'];
  const loadStart = loadavg()[0].toFixed(2);
  const common = { RS: RS.join(), DS: DS.join(), DEPTH: String(DEPTH), REPS: String(REPS), REPS_BIG: String(REPS_BIG) };
  for (const [dir, threads] of [['native-1core', 1], ['native-12threads', cpus().length]]) {
    if (!only.includes(dir)) continue;
    mkdirSync(join(OUT, dir), { recursive: true });
    for (const [variant, bin] of Object.entries(RUST)) {
      const cmd = [join(FAB, 'native', bin), variant, join(OUT, dir, `${variant}.json`)];
      console.log(`── ${dir} ${variant}`);
      if (threads === 1) run('taskset', ['-c', CORE, ...cmd], { ...common, RAYON_NUM_THREADS: '1' });
      else run(cmd[0], cmd.slice(1), { ...common, RAYON_NUM_THREADS: String(threads) });
    }
  }
  if (only.includes('circom')) {
    console.log('── circom, one core');
    const file = join(OUT, 'vectors.tmp.json'), vecs = {};
    for (const d of new Set([DEPTH, ...DS])) {
      const part = join(OUT, `vectors-${d}.tmp.json`);
      execFileSync(join(FAB, 'native', RUST.corrected), ['vectors', part], { env: { ...process.env, DEPTH: String(d), VEC_LOGINS: String(REPS + 1),
        VEC_REALMS: String(d === DEPTH ? Math.max(1, ...RS_CIRCOM) : 1) } });
      vecs[d] = JSON.parse(readFileSync(part, 'utf8')); rmSync(part);
    }
    writeFileSync(file, JSON.stringify(vecs));
    run('taskset', ['-c', CORE, process.execPath, '--import', './bench-single-thread.mjs', 'bench-fab.mjs'], { BENCH_FAB_WORKER: '1', FAB_VECTORS: file, BENCH_OUT_DIR: OUT });
    rmSync(file);
  }
  writeFileSync(join(OUT, 'run.json'), JSON.stringify({ generatedAt: new Date().toISOString(), cpu: cpus()[0].model.trim(), pinnedCore: CORE,
    fabCommit: execFileSync('git', ['-C', join(FAB, 'vendor/mls_fab'), 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    rustc: execFileSync('rustc', ['--version'], { cwd: join(FAB, 'native'), encoding: 'utf8' }).trim(), loadStart, loadEnd: loadavg()[0].toFixed(2), config: common }, null, 2));
  console.log(`→ ${OUT}`);
}

if (process.env.BENCH_FAB_WORKER) circomWorker().then(() => process.exit(0), (e) => { console.error(e); process.exit(1); });
else orchestrate();
