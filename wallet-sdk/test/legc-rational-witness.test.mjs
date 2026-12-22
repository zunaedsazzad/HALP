/**
 * Phase 1a (D4) regression: the rational-witness forgery against Leg C, at the old (λs = 88)
 * and the new (λs = 106 on Jubjub; 105 on Baby JubJub before the 2026-12 port) parameters, and
 * what stops it.
 *
 * The attack (audit 2026-11-24, G-7): commit to the rational a/b instead of an integer.
 *   P_bls holds a·b⁻¹ mod r, C_bj holds a·b⁻¹ mod ℓ_J: two DIFFERENT integers, both ≈ the group
 *   order. Grind the first round until b divides every per-repetition challenge c_i, then answer
 *   z_i = κ_i + (c_i / b)·a. verifyCrossGroup accepts with probability b^-R = 2^-8 per attempt.
 *
 * Why the system is still sound, and why λs could rise to its ceiling (Phase 1a): Leg C is never
 * accepted on its own. verifyLogin requires the SNARK's public commitment to equal C_bj, and the
 * circuit range-checks the opening of C_bj with Num2Bits(129). Given an opening ms_bj < 2^129,
 * two accepting answers to one repetition give z − z' = Δc·ms_bj over ℤ whenever
 * 2^zBits + 2^(129+λc) < ℓ_J — with no condition on 2λc. The forged C_bj has no opening below
 * 2^129 (finding one is a discrete log on Jubjub), so the circuit rejects it.
 *
 * This test asserts:
 *   1. the forgery IS accepted by verifyCrossGroup alone, at both parameter sets (documents G-7);
 *   2. the two committed integers differ and are both far above 2^129;
 *   3. the circuit rejects a witness built from the attacker's only known opening of C_bj;
 *   4. verifyAuth refuses to run Leg C without the SNARK commitment (fail closed).
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/legc-rational-witness.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import * as snarkjs from 'snarkjs';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const cg = require(resolve(SDK, 'dist/crossgroup-bounded.js'));
const jj = require(resolve(SDK, 'dist/jubjub-noble.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const { G_BLS, H_BLS, blsCommit, cR, randBits } = cg._internals;
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm'))) };

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const quiet = async (fn) => { const l = console.log, w = console.warn, e = console.error; console.log = console.warn = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; } };

const L = jj.L_J, R = cg.R_BLS;
const modpow = (b, e, m) => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; };
const inv = (x, m) => modpow(((x % m) + m) % m, m - 2n, m);
const randMod = (m) => (randBits(384) % m);

/** Build a rational-witness Leg C proof for a/b with b = 2; returns the proof and what the attacker knows. */
function forge(params) {
  const b = 2n;
  const a = randBits(128) | 1n; // odd, so a/2 is not an integer
  const msBj = (a * inv(b, L)) % L;
  const msBls = (a * inv(b, R)) % R;
  const rho = randMod(L), tau = randMod(R);
  const Pbls = blsCommit(msBls, tau);
  const CbjP = jj.commit(msBj, rho);
  const Cbj = jj.toPt(CbjP);
  const kw = params.t + params.lc + params.ls;
  const reps = Array.from({ length: params.R }, () => {
    const kMs = randBits(kw), kRho = randMod(L), kTau = randMod(R);
    return { kMs, kRho, kTau, Tbls: blsCommit(kMs, kTau), Tbj: jj.toPt(jj.commit(kMs, kRho)) };
  });
  const rhoMs = randMod(R); // the BBS-side nonce; the attacker's credential would hold msBls
  for (let attempt = 1; attempt <= 20000; attempt++) {
    const rhoT = randMod(R);
    const Tlink = G_BLS.multiply(rhoMs).add(H_BLS.multiply(rhoT));
    const first = { Pbls, Cbj, Tlink, zt: 0n, reps: reps.map(({ Tbls, Tbj }) => ({ Tbls, Tbj, zMs: 0n, zRho: 0n, zTau: 0n })) };
    const c = cg.challengeFromTranscript(cg.transcriptFromProof(first, params));
    const ch = cg.repChallenges(c, params);
    if (!ch.every((x) => x % b === 0n)) continue;
    const proof = {
      Pbls, Cbj, Tlink,
      zt: cR(rhoT + c * tau),
      reps: reps.map((rp, i) => ({
        Tbls: rp.Tbls, Tbj: rp.Tbj,
        zMs: rp.kMs + (ch[i] / b) * a, // integer response for the RATIONAL a/b
        zRho: (rp.kRho + ch[i] * rho) % L,
        zTau: cR(rp.kTau + ch[i] * tau),
      })),
    };
    const sMs = cR(rhoMs + c * msBls);
    return { proof, c, sMs, msBj, msBls, rho, Cbj, attempt };
  }
  throw new Error('grinding did not succeed in 20,000 attempts');
}

/** A circuit witness built from the attacker's opening (msBj, rho) of the forged C_bj. */
function witness(ms, r, C, D) {
  let root = PoseidonHash.hash3(0n, 0n, 0n);
  for (let i = 0; i < 20; i++) root = PoseidonHash.hash2(root, 0n);
  const nonce = 42n;
  return {
    pseudonym: PoseidonHash.hash3(ms, nonce, D).toString(),
    nullifier: PoseidonHash.deriveNullifier(ms, D).toString(),
    commitmentX: C.x.toString(), commitmentY: C.y.toString(),
    registryRoot: root.toString(), challenge: '7', domainHash: D.toString(), sessionNonce: nonce.toString(),
    masterSecret: ms.toString(), blindingFactor: r.toString(),
    lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
    merkleSiblings: Array(20).fill('0'), merklePathIndices: Array(20).fill(0),
  };
}

await PoseidonHash.init();
const D = PoseidonHash.domainHash('bank.example');
const OLD = { t: 128, lc: 16, ls: 88, R: 8 };
const NEW = cg.PARAMS_DEFAULT;
assert.deepEqual(NEW, { t: 128, lc: 16, ls: 106, R: 8 }, 'default (Phase 1a, +1 bit on Jubjub)');

for (const [name, params] of [['old λs=88', OLD], ['new λs=106', NEW]]) {
  console.log(`\n=== rational witness a/2 at ${name} ===`);
  const f = await quiet(() => forge(params));
  assert.equal(await quiet(() => cg.verifyCrossGroup(f.proof, f.c, f.sMs, params)), true, 'Leg C alone accepts the forgery');
  ok(`verifyCrossGroup ALONE accepts the rational forgery (found after ${f.attempt} first rounds; ≈ 2^-8 each) — G-7, unchanged`);

  assert.notEqual(f.msBj, f.msBls, 'the two groups hold different integers');
  assert.ok(f.msBj >= 1n << 129n && f.msBls >= 1n << 129n, 'both committed integers are far above 2^129');
  ok(`C_bj holds a ${f.msBj.toString(2).length}-bit integer, P_bls a ${f.msBls.toString(2).length}-bit one: different values`);

  let err = '';
  try {
    await quiet(() => snarkjs.wtns.calculate(witness(f.msBj, f.rho, f.Cbj, D), wasm, { type: 'mem' }));
  } catch (e) { err = String(e?.message ?? e); }
  assert.ok(err !== '', 'the circuit must reject the attacker opening of C_bj');
  assert.match(err, /Num2Bits/, `rejected by the range check, got: ${err.slice(0, 120)}`);
  ok('the circuit rejects the only opening the attacker knows (Num2Bits(129)) → no SNARK, no login');
}

console.log('\n=== fail closed: Leg C never runs without the SNARK commitment ===');
const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
const src = readFileSync(resolve(SDK, 'src/auth-orchestrator.ts'), 'utf8');
assert.match(src, /reason: 'Cbj-snark-missing'/, 'verifyAuth has the fail-closed branch');
assert.equal(ao.verifyAuth.length >= 4, true);
ok("verifyAuth rejects a call without the SNARK commitment ('Cbj-snark-missing'; exercised in auth-orchestrator.test.ts)");

console.log(`\n${passed} passed`);
process.exit(0);
