// Step 4 measurements for the Leg C decision. All options in ONE process, round-robin per run.
// Run from wallet-sdk/:
//   one core:    taskset -c 2 node --import ./bench-single-thread.mjs ../scratch/leg-c-decision/bench.mjs one-core
//   all threads: node ../scratch/leg-c-decision/bench.mjs all-threads
// Parsing of the wire format is outside the timed verifier for every option.
import { writeFileSync, statSync, readFileSync } from 'fs';
import { resolve } from 'path';
import { cpus, totalmem, loadavg } from 'os';
import { HERE, ROOT, snarkjs, ao, bbs, vkpin, PoseidonHash, Q, issue, initPoseidon, newContext, mem, readJson, readPin, REAL, A1, stats } from './lib/common.mjs';
import { openA1Prover, proveA1, parseA1, verifyA1Parsed, binarySizeA1 } from './lib/a1.mjs';
import { proveAuthB, verifyLoginB, serializeLegCB } from './lib/b.mjs';
import { verifyCombined0 } from './lib/combined0.mjs';

const MODE = process.argv[2] || 'one-core';
// O2=1: the SAME circuits compiled with circom --O2 (full linear simplification), scratch dev keys.
const O2 = process.env.O2 === '1';
const OB = resolve(HERE, 'build/o2');
const K0 = O2 ? { zkey: resolve(OB, 'real_o2_final.zkey'), wasm: resolve(OB, 'halp-auth_js/halp-auth.wasm'), vk: resolve(OB, 'real_o2_verification_key.json'), pin: resolve(OB, 'real_o2_verification_key.sha256'), r1cs: resolve(OB, 'halp-auth.r1cs') }
              : { ...REAL, r1cs: resolve(ROOT, 'circuits/build/halp-auth.r1cs') };
const KA = O2 ? { zkey: resolve(OB, 'a1_o2_final.zkey'), wasm: resolve(OB, 'halp-auth-a1_js/halp-auth-a1.wasm'), vk: resolve(OB, 'a1_o2_verification_key.json'), pin: resolve(OB, 'a1_o2_verification_key.sha256'), r1cs: resolve(OB, 'halp-auth-a1.r1cs') }
              : { ...A1, r1cs: resolve(HERE, 'build/halp-auth-a1.r1cs') };
const RUNS = Number(process.env.RUNS || 15);
const { domainHash } = await initPoseidon();
const curve = await snarkjs.curves.getCurveFromName('bls12381');
const zkey0 = mem(K0.zkey), wasm0 = mem(K0.wasm), vk0 = readJson(K0.vk);
const prover0 = await vkpin.openPinnedProver(zkey0, readPin(K0.pin));
const envA1 = await openA1Prover(KA);
const vkA1 = envA1.key.vk;
const h = (x) => BigInt('0x' + x).toString();

function inputFor(c0) {
  const sessionNonce = bbs.randScalar() % Q;
  return { ctx: newContext(), pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash, sessionNonce,
    pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(c0.ms, domainHash) };
}

async function opt0(c0) {
  const i = inputFor(c0); const t = {}; let t0 = performance.now();
  const pkg = ao.proveAuth({ context: i.ctx, issuerPk: i.pk, sig: i.sig, ms: i.ms, scalars: i.scalars, revealedIdx: [1], pseudonym: i.pseudonym, nullifier: i.nullifier, domainHash, sessionNonce: i.sessionNonce });
  t.wLegs = performance.now() - t0;
  const lb = ao.snarkLegBInputs(pkg);
  t0 = performance.now(); const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: h(lb.pseudonym), nullifier: h(lb.nullifier), commitmentX: h(lb.commitmentX), commitmentY: h(lb.commitmentY), challenge: h(lb.challenge), domainHash: h(lb.domainHash), sessionNonce: h(lb.sessionNonce), masterSecret: i.ms.toString(), blindingFactor: h(lb.blindingFactor) }, wasm0, w);
  t.wWitness = performance.now() - t0;
  const { proof, publicSignals, proveMs, selfVerifyMs } = await prover0.prove(w);
  t.wGroth16 = proveMs; t.wSelf = selfVerifyMs;
  const e = { ...i.ctx, domainHash };
  t0 = performance.now(); const r = ao.verifyLogin(i.pk, pkg, publicSignals, e); t.vLegs = performance.now() - t0;
  t0 = performance.now(); const g = await snarkjs.groth16.verify(vk0, publicSignals, proof); t.vGroth16 = performance.now() - t0;
  if (!r.ok || !g) throw new Error('option 0 verify failed');
  // 0 + combined check, on the SAME login
  const rc = await verifyCombined0(i.pk, pkg, publicSignals, proof, e, vk0, curve);
  if (!rc.ok) throw new Error('combined verify failed ' + rc.reason);
  const legA = 5 * 48 + 4 * 32 + Object.keys(pkg.legA.mHat).length * 32;
  const size = legA + 192 + 7 * 32 + ao.toWire(pkg).legC.length / 2;
  return { t, tc: { vLegs: rc.t.legs, vGroth16: rc.t.pairing }, size };
}

async function optA1(c0) {
  const i = inputFor(c0);
  const { wire, t: tp } = await proveA1(envA1, i);
  const parsed = parseA1(wire);
  const r = await verifyA1Parsed(i.pk, parsed, { ...i.ctx, domainHash }, envA1.key, curve);
  if (!r.ok) throw new Error('A1 verify failed ' + r.reason);
  return { t: { wLegs: tp.legs, wWitness: tp.witness, wGroth16: tp.groth16, wSelf: tp.selfCheck, vLegs: r.t.legs, vGroth16: r.t.groth16 }, size: binarySizeA1(wire).total };
}

async function optB(c0) {
  const i = inputFor(c0); const t = {}; let t0 = performance.now();
  const { pkg, circuit, attempts } = proveAuthB(i);
  t.wLegs = performance.now() - t0;
  t0 = performance.now(); const w = { type: 'mem' }; await snarkjs.wtns.calculate(circuit, wasm0, w); t.wWitness = performance.now() - t0;
  const { proof, publicSignals, proveMs, selfVerifyMs } = await prover0.prove(w);
  t.wGroth16 = proveMs; t.wSelf = selfVerifyMs;
  t0 = performance.now(); const r = verifyLoginB(i.pk, pkg, publicSignals, { ...i.ctx, domainHash }); t.vLegs = performance.now() - t0;
  t0 = performance.now(); const g = await snarkjs.groth16.verify(vk0, publicSignals, proof); t.vGroth16 = performance.now() - t0;
  if (!r.ok || !g) throw new Error('B verify failed');
  const legA = 5 * 48 + 4 * 32 + Object.keys(pkg.legA.mHat).length * 32;
  return { t, size: legA + 192 + 7 * 32 + serializeLegCB(pkg.legC).length, attempts };
}

const acc = { '0': [], '0c': [], A1: [], B: [] }; const sizes = {}; let restarts = 0;
const cred = issue(); // one credential (issuance is not on the login path)
for (let run = 0; run <= RUNS; run++) {
  const o0 = await opt0(cred); const oA = await optA1(cred); const oB = await optB(cred);
  if (run === 0) continue; // warm-up: lazy tables in noble and snarkjs
  acc['0'].push(o0.t); acc['0c'].push({ ...o0.t, ...o0.tc }); acc.A1.push(oA.t); acc.B.push(oB.t);
  sizes['0'] = o0.size; sizes['0c'] = o0.size; sizes.A1 = oA.size; sizes.B = oB.size; restarts += oB.attempts - 1;
  process.stdout.write(`run ${run}/${RUNS}: 0 ${(o0.t.wLegs + o0.t.wWitness + o0.t.wGroth16 + o0.t.wSelf).toFixed(0)} ms, A1 ${(oA.t.wLegs + oA.t.wWitness + oA.t.wGroth16 + oA.t.wSelf).toFixed(0)} ms, B ${(oB.t.wLegs + oB.t.wWitness + oB.t.wGroth16 + oB.t.wSelf).toFixed(0)} ms\n`);
}
const summary = {};
for (const [k, rows] of Object.entries(acc)) {
  const col = (f) => stats(rows.map(f));
  summary[k] = {
    wLegs: col((r) => r.wLegs), wWitness: col((r) => r.wWitness), wGroth16: col((r) => r.wGroth16), wSelf: col((r) => r.wSelf),
    wTotal: col((r) => r.wLegs + r.wWitness + r.wGroth16 + r.wSelf),
    vLegs: col((r) => r.vLegs), vGroth16: col((r) => r.vGroth16), vTotal: col((r) => r.vLegs + r.vGroth16),
    loginBytesBinary: sizes[k],
  };
}
const r1 = async (f) => (await snarkjs.r1cs.info(f)).nConstraints;
const gov = (() => { try { return readFileSync('/sys/devices/system/cpu/cpu2/cpufreq/scaling_governor', 'utf8').trim(); } catch { return '?'; } })();
const out = {
  generatedAt: new Date().toISOString(), mode: MODE, runs: RUNS,
  platform: { node: process.version, snarkjs: '0.7.6', cpu: cpus()[0].model.trim(), cores: cpus().length, memGiB: +(totalmem() / 2 ** 30).toFixed(1), governor: gov, loadavgAtEnd: loadavg(), snarkThreads: globalThis.curve_bls12381?.tm?.concurrency ?? null },
  circom: O2 ? '--O2' : 'default (--O1)',
  constraints: { '0': await r1(K0.r1cs), A1: await r1(KA.r1cs) },
  provingKeyBytes: { '0': statSync(K0.zkey).size, A1: statSync(KA.zkey).size },
  bRestarts: restarts,
  summary,
};
writeFileSync(resolve(HERE, `results/bench-${MODE}${O2 ? '-o2' : ''}.json`), JSON.stringify(out, null, 1));
const m = (s) => s.median.toFixed(1);
console.log(`\n${MODE}${O2 ? ' (circom --O2)' : ''}: medians of ${RUNS} (ms)`);
for (const [k, s] of Object.entries(summary)) console.log(`${k.padEnd(3)} wallet legs ${m(s.wLegs)} wit ${m(s.wWitness)} g16 ${m(s.wGroth16)} self ${m(s.wSelf)} total ${m(s.wTotal)} | verifier legs ${m(s.vLegs)} g16 ${m(s.vGroth16)} total ${m(s.vTotal)} | ${s.loginBytesBinary} B`);
console.log('snark threads', out.platform.snarkThreads, 'governor', gov, 'load', loadavg().map((x) => x.toFixed(2)).join(' '), 'B restarts', restarts);
process.exit(0);
