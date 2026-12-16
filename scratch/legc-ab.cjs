/**
 * Controlled before/after for Leg C (plan Phase 1a): the OLD operating points (λs = 88/104/118)
 * and the NEW ones (λs = 105/113/120), timed interleaved in ONE process, same arithmetic,
 * same ms. Both parameter sets still pass assertParams, so only λs (and the bytes of z) differ.
 *
 *   node scratch/legc-ab.cjs            (after `cd wallet-sdk && npm run build`)
 *   N=60 NC=20 node scratch/legc-ab.cjs
 * Writes scratch/bench-phase1-2026-12-09/legc-ab.json.
 */
const path = require('path');
const fs = require('fs');
const { performance } = require('perf_hooks');
const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'wallet-sdk', 'dist');
const cgb = require(path.join(DIST, 'crossgroup-bounded.js'));
const { curve } = require(path.join(DIST, 'bbs-noble.js'));
const { fc, fAdd, fMul } = curve;

const N = Number(process.env.N || 60);      // samples per point, default and balanced
const NC = Number(process.env.NC || 20);    // samples per point, conservative (≈ 0.4 s each)
const rand = (n) => BigInt('0x' + require('crypto').randomBytes(n).toString('hex'));

const POINTS = [
  ['default', { t: 128, lc: 16, ls: 88, R: 8 }, cgb.PARAMS_DEFAULT, N],
  ['balanced', { t: 128, lc: 8, ls: 104, R: 16 }, cgb.PARAMS_BALANCED, N],
  ['conservative', { t: 128, lc: 1, ls: 118, R: 128 }, cgb.PARAMS_CONSERVATIVE, NC],
];

function once(ms, rhoMs, p) {
  const t0 = performance.now();
  const { state, commitBytes } = cgb.proveCommit(ms, rhoMs, p);
  const c = cgb.challengeFromTranscript(commitBytes);
  const sMs = fAdd(rhoMs, fMul(c, ms));
  const proof = cgb.proveFinish(state, c, sMs);
  const t1 = performance.now();
  const ok = cgb.verifyCrossGroup(proof, c, sMs, p);
  const t2 = performance.now();
  if (!ok) throw new Error('verify failed');
  return [t1 - t0, t2 - t1];
}
const stat = (a) => {
  const s = [...a].sort((x, y) => x - y);
  const mean = a.reduce((x, y) => x + y, 0) / a.length;
  const sd = Math.sqrt(a.reduce((x, y) => x + (y - mean) ** 2, 0) / (a.length - 1));
  return { n: a.length, mean, sd, p50: s[Math.floor(s.length / 2)] };
};

const out = { generatedAt: new Date().toISOString(), node: process.version, cpu: require('os').cpus()[0].model, points: [] };
console.log(`Leg C A/B, interleaved, node ${process.version}`);
for (const [name, OLD, NEW, n] of POINTS) {
  cgb.assertParams(OLD);
  cgb.assertParams(NEW);
  const ms = rand(48) % (1n << 128n);
  const rhoMs = fc(rand(48));
  for (let w = 0; w < 3; w++) { once(ms, rhoMs, OLD); once(ms, rhoMs, NEW); }
  const T = { old: { p: [], v: [] }, new: { p: [], v: [] } };
  for (let i = 0; i < n; i++) {
    const order = i % 2 ? ['old', 'new'] : ['new', 'old'];
    for (const k of order) {
      const [p, v] = once(ms, rhoMs, k === 'old' ? OLD : NEW);
      T[k].p.push(p); T[k].v.push(v);
    }
  }
  const row = {
    point: name, old: OLD, new: NEW,
    size: { old: cgb.proofSize(OLD), new: cgb.proofSize(NEW) },
    zBits: { old: cgb.zBits(OLD), new: cgb.zBits(NEW) },
    prove: { old: stat(T.old.p), new: stat(T.new.p) },
    verify: { old: stat(T.old.v), new: stat(T.new.v) },
  };
  out.points.push(row);
  const f = (s) => `${s.mean.toFixed(2)} ± ${s.sd.toFixed(2)} (p50 ${s.p50.toFixed(2)})`;
  console.log(`\n${name}: λs ${OLD.ls} → ${NEW.ls}, n=${n}, size ${row.size.old} → ${row.size.new} B`);
  console.log(`  prove  old ${f(row.prove.old)}   new ${f(row.prove.new)}`);
  console.log(`  verify old ${f(row.verify.old)}   new ${f(row.verify.new)}`);
}
const dir = path.join(ROOT, 'scratch', 'bench-phase1-2026-12-09');
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, 'legc-ab.json'), JSON.stringify(out, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2));
console.log(`\n→ ${path.join(dir, 'legc-ab.json')}`);
