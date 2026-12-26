/**
 * bench-verifier.mjs — HALP verifier-side benchmark (A1, since 2026-12-26).
 *
 * Builds ONE valid login with the real wallet (AuthOrchestrator.proveAuth: Leg A + D-link +
 * committed-input Groth16) and verifies it repeatedly, by component:
 *
 *   parse         parseAuthPackage of the wire JSON (point decoding, subgroup and range checks)
 *   verifyLogin   the whole check, wall clock; and its parts from verifyLogin's own timings:
 *     legs        context, transcript, Leg A (BBS+ hidden-ms proof) and the D-link equation
 *     groth16     the committed-input Groth16 check (groth16-committed.groth16VerifyCommitted)
 *
 * Leg C (bounded cross-group proof) and the C_bj consistency check are gone with A1. Each run
 * persists its per-run arrays.
 *
 * Run:  cd wallet-sdk && node bench-verifier.mjs
 * Out:  bench-verifier-results.json in BENCH_OUT_DIR (default: wallet-sdk/)
 */
import { writeFileSync } from 'fs';
import { resolve } from 'path';
import { cpus, totalmem } from 'os';
import { ao, gc, PoseidonHash, PATHS, PIN_D1, readJson, issue, loginInput, expectation, openWallet } from './test/lib/a1-fixtures.mjs';

const RUNS = Number(process.env.RUNS || 50);
const WARMUP = 2;

const stats = (a) => {
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.max(0, Math.ceil(p * s.length) - 1))];
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  const m = a.reduce((p, c) => p + c, 0) / a.length;
  const sd = Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1));
  return { n: a.length, median, p05: q(0.05), p95: q(0.95), mean: m, std: sd, raw: a };
};
const show = (l, st) =>
  console.log(`  ${l.padEnd(38)} n=${String(st.n).padStart(3)}  median=${st.median.toFixed(3).padStart(10)} ms  p05–p95 ${st.p05.toFixed(3)} – ${st.p95.toFixed(3)}`);

async function main() {
  console.log('='.repeat(100));
  console.log(' HALP (A1) — VERIFIER BENCHMARK');
  console.log(` node ${process.version} · ${cpus()[0].model.trim()} · ${cpus().length} cores · ${(totalmem() / 2 ** 30).toFixed(1)} GiB`);
  console.log('='.repeat(100) + '\n');

  await PoseidonHash.init();
  const domainHash = await PoseidonHash.domainHashAsync('relying-party.example.com');
  const wallet = await openWallet();
  // What the website loads: the verifier service's key file under VK_SHA256_D1.
  const key = gc.loadVerifierKey(readJson(PATHS.vsVkD1), PIN_D1);

  console.log('  building one valid login (Leg A + D-link + committed Groth16)...');
  const X = issue();
  const input = loginInput(X, domainHash);
  const body = JSON.stringify(ao.toWire(await ao.proveAuth(input, wallet)));
  const exp = expectation(input);
  console.log('  ✓ valid login built\n');

  const T = { parse: [], verifyLogin: [], legs: [], groth16: [] };
  for (let i = 0; i < RUNS + WARMUP; i++) {
    let t0 = performance.now();
    const pkg = ao.parseAuthPackage(JSON.parse(body));
    const tParse = performance.now() - t0;
    const vt = {};
    t0 = performance.now();
    const vr = await ao.verifyLogin(X.issuerPk, pkg, exp, key, vt);
    const tVerify = performance.now() - t0;
    if (!vr.ok) throw new Error(`verifyLogin failed: ${vr.reason}`);
    if (i < WARMUP) continue;
    T.parse.push(tParse); T.verifyLogin.push(tVerify); T.legs.push(vt.legs); T.groth16.push(vt.groth16);
  }
  const results = Object.fromEntries(Object.entries(T).map(([k, v]) => [k, stats(v)]));

  console.log(' VERIFIER COMPONENTS');
  show('parseAuthPackage', results.parse);
  show('verifyLogin (wall clock)', results.verifyLogin);
  show('  context + Leg A + D-link', results.legs);
  show('  committed Groth16', results.groth16);
  const total = results.parse.median + results.verifyLogin.median;
  console.log(`\n  ${'parse + verifyLogin (medians)'.padEnd(38)}       ${total.toFixed(1).padStart(10)} ms`);
  console.log(`  Leg A + D-link: ${(100 * results.legs.median / results.verifyLogin.median).toFixed(1)}% of verifyLogin.`);

  const out = resolve(process.env.BENCH_OUT_DIR || '.', 'bench-verifier-results.json');
  writeFileSync(out, JSON.stringify({
    generatedAt: new Date().toISOString(),
    platform: { node: process.version, cpu: cpus()[0].model.trim(), cores: cpus().length, snarkThreads: globalThis.curve_bls12381?.tm?.concurrency ?? null },
    config: { design: 'A1', runs: RUNS, warmup: WARMUP, vkSha256D1: PIN_D1 },
    results, totalMedian_ms: total,
  }, null, 2));
  console.log(`\n  → ${out} written`);
  console.log('='.repeat(100));
}

main().then(() => process.exit(0)).catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
