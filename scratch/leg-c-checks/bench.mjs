// Measurements: today's HALP (Option 0: Legs A + C + Groth16 with C_bj) vs the prototype (Leg C
// removed, ms as a committed public input). Both in ONE process, alternating per run, same credential.
// Run from wallet-sdk/ on one core:
//   taskset -c 2 node --import ./bench-single-thread.mjs ../scratch/leg-c-checks/bench.mjs
// Website time = what the verifier service does per login after the challenge lookup: parse the
// request package, verify the legs, verify Groth16 (parse reported separately and in the total).
import { writeFileSync, statSync, readFileSync } from 'fs';
import { resolve } from 'path';
import { cpus, totalmem, loadavg } from 'os';
import { HERE, ROOT, snarkjs, ao, bbs, vkpin, PoseidonHash, Q, issue, initPoseidon, newContext, mem, readJson, readPin, REAL, A1, stats } from './lib/common.mjs';
import { openA1Prover, proveA1, parseA1, verifyA1Parsed, binarySizeA1, encodeLoginBinary, loginRequestBody } from './lib/a1.mjs';

const RUNS = Number(process.env.RUNS || 15);
const { domainHash } = await initPoseidon();
const curve = await snarkjs.curves.getCurveFromName('bls12381');
const zkey0 = mem(REAL.zkey), wasm0 = mem(REAL.wasm), vk0 = readJson(REAL.vk);
const prover0 = await vkpin.openPinnedProver(zkey0, readPin(REAL.pin));
const envA1 = await openA1Prover();
const h = (x) => BigInt('0x' + x).toString();
const jsonBytes = (o) => Buffer.byteLength(JSON.stringify(o), 'utf8');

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
  // today's request body (verifier-service auth-checks.ts:139): { challengeId, package, proof, publicSignals }
  const body = { challengeId: i.ctx.challengeId, package: ao.toWire(pkg), proof, publicSignals };
  const sent = JSON.parse(JSON.stringify(body));
  const e = { ...i.ctx, domainHash };
  t0 = performance.now(); const parsed = ao.parseAuthPackage(sent.package); t.vParse = performance.now() - t0;
  t0 = performance.now(); const r = ao.verifyLogin(i.pk, parsed, sent.publicSignals, e); t.vLegs = performance.now() - t0;
  t0 = performance.now(); const g = await snarkjs.groth16.verify(vk0, sent.publicSignals, sent.proof); t.vGroth16 = performance.now() - t0;
  if (!r.ok || !g) throw new Error('option 0 verify failed ' + r.reason);
  const legA = 5 * 48 + 4 * 32 + Object.keys(pkg.legA.mHat).length * 32;
  const binary = legA + 192 + 7 * 32 + ao.toWire(pkg).legC.length / 2; // same convention as docs/leg-c-decision.md
  return { t, binary, json: jsonBytes(body) };
}

async function optA1(c0) {
  const i = inputFor(c0);
  const { wire, t: tp } = await proveA1(envA1, i);
  const sent = JSON.parse(JSON.stringify(loginRequestBody(wire)));
  let t0 = performance.now(); const parsed = parseA1(sent.package); const vParse = performance.now() - t0;
  const r = await verifyA1Parsed(i.pk, parsed, { ...i.ctx, domainHash }, envA1.key, curve);
  if (!r.ok) throw new Error('A1 verify failed ' + r.reason);
  return { t: { wLegs: tp.legs, wWitness: tp.witness, wGroth16: tp.groth16, wSelf: tp.selfCheck, vParse, vLegs: r.t.legs, vGroth16: r.t.groth16 },
    binary: binarySizeA1(wire).total, encoded: encodeLoginBinary(wire).length, json: jsonBytes(loginRequestBody(wire)) };
}

const acc = { current: [], prototype: [] }; const sizes = {};
const cred = issue();
for (let run = 0; run <= RUNS; run++) {
  const o0 = await opt0(cred); const oA = await optA1(cred);
  if (run === 0) continue; // warm-up: lazy tables in noble and snarkjs
  acc.current.push(o0.t); acc.prototype.push(oA.t);
  sizes.current = { binary: o0.binary, requestJson: o0.json };
  sizes.prototype = { binary: oA.binary, encodedBinary: oA.encoded, requestJson: oA.json };
  const tot = (t) => (t.wLegs + t.wWitness + t.wGroth16 + t.wSelf).toFixed(0);
  process.stdout.write(`run ${run}/${RUNS}: wallet current ${tot(o0.t)} ms, prototype ${tot(oA.t)} ms\n`);
}
const summary = {};
for (const [k, rows] of Object.entries(acc)) {
  const col = (f) => stats(rows.map(f));
  summary[k] = {
    wLegs: col((r) => r.wLegs), wWitness: col((r) => r.wWitness), wGroth16: col((r) => r.wGroth16), wSelf: col((r) => r.wSelf),
    wTotal: col((r) => r.wLegs + r.wWitness + r.wGroth16 + r.wSelf),
    vParse: col((r) => r.vParse), vLegs: col((r) => r.vLegs), vGroth16: col((r) => r.vGroth16),
    vTotal: col((r) => r.vParse + r.vLegs + r.vGroth16),
    bytes: sizes[k],
  };
}
const r1 = async (f) => (await snarkjs.r1cs.info(f)).nConstraints;
const gov = (() => { try { return readFileSync('/sys/devices/system/cpu/cpu2/cpufreq/scaling_governor', 'utf8').trim(); } catch { return '?'; } })();
const out = {
  generatedAt: new Date().toISOString(), runs: RUNS,
  platform: { node: process.version, snarkjs: '0.7.6', cpu: cpus()[0].model.trim(), cores: cpus().length, memGiB: +(totalmem() / 2 ** 30).toFixed(1), governor: gov, loadavgAtEnd: loadavg(), snarkThreads: globalThis.curve_bls12381?.tm?.concurrency ?? null, affinity: process.env.TASKSET ?? null },
  circom: 'default (--O1), as circuits/build-circuit.sh',
  constraints: { current: await r1(resolve(ROOT, 'circuits/build/halp-auth.r1cs')), prototype: await r1(A1.r1cs) },
  provingKeyBytes: { current: statSync(REAL.zkey).size, prototype: statSync(A1.zkey).size },
  summary,
};
writeFileSync(resolve(HERE, 'results/bench-one-core.json'), JSON.stringify(out, null, 1));
const m = (s) => s.median.toFixed(1);
console.log(`\nmedians of ${RUNS} runs (ms); constraints ${out.constraints.current} / ${out.constraints.prototype}`);
for (const [k, s] of Object.entries(summary)) console.log(`${k.padEnd(9)} wallet legs ${m(s.wLegs)} wit ${m(s.wWitness)} g16 ${m(s.wGroth16)} self ${m(s.wSelf)} total ${m(s.wTotal)} | website parse ${m(s.vParse)} legs ${m(s.vLegs)} g16 ${m(s.vGroth16)} total ${m(s.vTotal)} | ${JSON.stringify(s.bytes)}`);
console.log('snark threads', out.platform.snarkThreads, 'governor', gov, 'load', loadavg().map((x) => x.toFixed(2)).join(' '));
process.exit(0);
