/**
 * bench-verifier.mjs — HALP Option 1 verifier-side benchmark.
 *
 * Replaces scripts/benchmark_verifier.mjs, which could not run (it aborted during witness
 * generation) and, even patched, measured neither Leg A nor Leg C. Notable corrections:
 *
 *   - measures the REAL Option-1 verifier: verifyAuth (Legs A + C) + groth16.verify
 *   - the commitment check compares C_bj from Leg C against the SNARK's public signals,
 *     rather than comparing commitmentX against commitmentY (which was a no-op)
 *   - computes the real all-zero indexed-Merkle root instead of passing registryRoot = 0
 *   - no hardcoded paper claim to "evaluate" against
 *   - persists per-run arrays, not just aggregates
 *
 * Components have very different costs (Leg C verify is ~10^3x Groth16 verify), so each
 * gets its own repetition count.
 *
 * Run:  cd wallet-sdk && node bench-verifier.mjs
 * Out:  wallet-sdk/bench-verifier-results.json
 */
import { createRequire } from 'module';
import { readFileSync, writeFileSync } from 'fs';
import { resolve } from 'path';
import { cpus, totalmem } from 'os';
import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';

const require = createRequire(import.meta.url);
const ao = require('./dist/auth-orchestrator.js');
const bi = require('./dist/blind-issuance.js');
const cgb = require('./dist/crossgroup-bounded.js');
const bbs = require('./dist/bbs-noble.js');
const { PoseidonHash } = require('./dist/poseidon-hash.js');

const ROOT = resolve('..');
const WASM = resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm');
const ZKEY = resolve(ROOT, 'circuits/build/halp-auth_final.zkey');
const VK = resolve(ROOT, 'verifier-service/circuits/verification_key.json');

const RUNS_CHEAP = Number(process.env.RUNS_CHEAP || 50);  // Groth16 verify, Leg A verify
const RUNS_LEGC = Number(process.env.RUNS_LEGC || 20);    // Legs A+C verify (~0.14 s each)
const WARMUP = 2;
const CG_PARAMS = cgb.PARAMS_DEFAULT;
const LEGC = { kind: 'bounded', params: CG_PARAMS };
const MS_BITS = CG_PARAMS.t;
const MERKLE_LEVELS = 20;
const F_BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const NULLIFIER_MASK = (1n << 252n) - 1n;
const hexToDec = (h) => BigInt('0x' + h).toString();

const stats = (a) => {
  const s = [...a].sort((x, y) => x - y);
  const m = a.reduce((p, c) => p + c, 0) / a.length;
  const sd = Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1));
  return { n: a.length, mean: m, std: sd, p50: s[Math.floor(s.length * .5)], p95: s[Math.min(s.length - 1, Math.floor(s.length * .95))], raw: a };
};
const show = (l, st) =>
  console.log(`  ${l.padEnd(38)} n=${String(st.n).padStart(3)}  mean=${st.mean.toFixed(3).padStart(11)} ms  std=${st.std.toFixed(3).padStart(9)}  p95=${st.p95.toFixed(3).padStart(11)}`);

async function main() {
  console.log('='.repeat(100));
  console.log(' HALP OPTION 1 — VERIFIER BENCHMARK');
  console.log(` node ${process.version} · ${cpus()[0].model.trim()} · ${cpus().length} cores · ${(totalmem() / 2 ** 30).toFixed(1)} GiB`);
  console.log('='.repeat(100) + '\n');

  const poseidon = await buildPoseidon();
  const F = poseidon.F;

  let rootF = poseidon([F.e(0n), F.e(0n), F.e(0n)]);
  for (let i = 0; i < MERKLE_LEVELS; i++) rootF = poseidon([rootF, F.e(0n)]);

  const domainHash = await PoseidonHash.domainHashAsync('relying-party.example.com');

  // ── produce ONE valid authentication, then verify it repeatedly ─────────────
  console.log('  building one valid Option-1 authentication (Legs A + B + C)...');
  const ms = bbs.randScalar() % (1n << BigInt(MS_BITS));
  const cred = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:halp-eval', type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-08-12T00:00:00Z',
    credentialSubject: { id: 'nym:eval', name: 'Alice', age: 30, country: 'BD' },
  };
  const { skHex, pkHex } = bi.issuerKeyGen();
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);

  const sessionNonce = bbs.randScalar() % F_BN;
  const pseudonym = F.toObject(poseidon([F.e(ms), F.e(sessionNonce), F.e(domainHash)]));
  const nullifier = F.toObject(poseidon([F.e(ms), F.e(domainHash)])) & NULLIFIER_MASK;

  const pk = bbs.ser.g2FromHex(pkHex);
  // The verifier's challenge record (G-5): a challenge below p_BN254 and the registry root.
  let chal; do { chal = bbs.randScalar() & ((1n << 254n) - 1n); } while (chal >= F_BN);
  const ctx = { challengeId: 'ch_bench', challenge: chal.toString(16).padStart(64, '0'),
    registryRoot: F.toObject(rootF).toString(16).padStart(64, '0'), purpose: 'login' };
  const pkg = ao.proveAuth({
    context: ctx, issuerPk: pk,
    sig: bi.deserializeSig(sigStored), ms, scalars: bi.fullScalars(ms, cred),
    revealedIdx: [1], pseudonym, nullifier, domainHash, sessionNonce, legC: LEGC,
  });
  const legB = ao.snarkLegBInputs(pkg, LEGC);

  const zkey = { type: 'mem', data: new Uint8Array(readFileSync(ZKEY)) };
  const wasm = { type: 'mem', data: new Uint8Array(readFileSync(WASM)) };
  const vKey = JSON.parse(readFileSync(VK, 'utf8'));

  const wtns = { type: 'mem' };
  await snarkjs.wtns.calculate({
    pseudonym: hexToDec(legB.pseudonym), nullifier: hexToDec(legB.nullifier),
    commitmentX: hexToDec(legB.commitmentX), commitmentY: hexToDec(legB.commitmentY),
    registryRoot: hexToDec(legB.registryRoot),
    challenge: hexToDec(legB.challenge), domainHash: hexToDec(legB.domainHash),
    sessionNonce: hexToDec(legB.sessionNonce), masterSecret: ms.toString(),
    blindingFactor: hexToDec(legB.blindingFactor),
    lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
    merkleSiblings: Array(MERKLE_LEVELS).fill('0'), merklePathIndices: Array(MERKLE_LEVELS).fill(0),
  }, wasm, wtns);
  const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
  console.log('  ✓ valid authentication built\n');

  const results = {};

  // ── T1: Groth16 verify ──────────────────────────────────────────────────────
  {
    const t = [];
    for (let i = 0; i < RUNS_CHEAP + WARMUP; i++) {
      const t0 = performance.now();
      const ok = await snarkjs.groth16.verify(vKey, publicSignals, proof);
      const d = performance.now() - t0;
      if (!ok) throw new Error('groth16.verify failed');
      if (i >= WARMUP) t.push(d);
    }
    results.groth16Verify = stats(t);
  }

  // ── T2: full Option-1 sigma-protocol verifier: verifyAuth (Legs A + C) ──────
  // Legs A and C are not timed separately: verifyAuth derives one shared Fiat-Shamir
  // challenge over both transcripts, so splitting them would measure a protocol that
  // does not exist. Leg C's standalone cost is available from bench-pic.js.
  {
    const t = [];
    for (let i = 0; i < RUNS_LEGC + 1; i++) {
      const t0 = performance.now();
      const vr = ao.verifyAuth(pk, pkg, ctx, { commitmentX: pkg.commitmentX, commitmentY: pkg.commitmentY }, LEGC);
      const d = performance.now() - t0;
      if (!vr.ok) throw new Error(`verifyAuth failed: ${vr.reason}`);
      if (i >= 1) t.push(d);
    }
    results.verifyAuthLegsAC = stats(t);
  }

  // ── T4: commitment consistency — the REAL check (C_bj vs SNARK public signals) ──
  {
    const t = [];
    for (let i = 0; i < RUNS_CHEAP + WARMUP; i++) {
      const t0 = performance.now();
      const cx = pkg.legC.Cbj.x.toString(16).padStart(64, '0');
      const cy = pkg.legC.Cbj.y.toString(16).padStart(64, '0');
      const ok = publicSignals[2] === BigInt('0x' + cx).toString() &&
                 publicSignals[3] === BigInt('0x' + cy).toString();
      const d = performance.now() - t0;
      if (!ok) throw new Error('C_bj does not match the SNARK public signals');
      if (i >= WARMUP) t.push(d);
    }
    results.commitmentConsistency = stats(t);
  }

  // ── T3: verifyLogin — what a verifier now runs instead of verifyAuth (G-11): domain
  //        check + publicSignals == package / C_bj / SNARK challenge + verifyAuth. ──────
  {
    const t = [];
    for (let i = 0; i < RUNS_LEGC + 1; i++) {
      const t0 = performance.now();
      const vr = ao.verifyLogin(pk, pkg, publicSignals, { ...ctx, domainHash }, LEGC);
      const d = performance.now() - t0;
      if (!vr.ok) throw new Error(`verifyLogin failed: ${vr.reason}`);
      if (i >= 1) t.push(d);
    }
    results.verifyLogin = stats(t);
  }

  console.log(' VERIFIER COMPONENTS');
  show('Groth16 verify (Leg B)', results.groth16Verify);
  show('verifyAuth (Legs A + C)', results.verifyAuthLegsAC);
  show('C_bj vs SNARK public signals', results.commitmentConsistency);
  show('verifyLogin (A + C + G-11 checks)', results.verifyLogin);

  const total = results.groth16Verify.mean + results.verifyAuthLegsAC.mean + results.commitmentConsistency.mean;
  console.log(`\n  ${'TOTAL cryptographic verification'.padEnd(38)}       mean=${total.toFixed(1).padStart(11)} ms`);
  console.log(`  Legs A + C: ${(100 * results.verifyAuthLegsAC.mean / total).toFixed(2)}% of verifier time.`);

  writeFileSync(resolve(process.env.BENCH_OUT_DIR || '.', 'bench-verifier-results.json'), JSON.stringify({
    generatedAt: new Date().toISOString(),
    platform: { node: process.version, cpu: cpus()[0].model.trim(), cores: cpus().length },
    config: { runsCheap: RUNS_CHEAP, runsLegC: RUNS_LEGC, legC: LEGC },
    results, totalMean_ms: total,
  }, null, 2));
  console.log('\n  → wallet-sdk/bench-verifier-results.json written');
  console.log('='.repeat(100));
}

main().then(() => process.exit(0)).catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
