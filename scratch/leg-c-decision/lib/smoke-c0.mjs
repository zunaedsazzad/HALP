import { ao, snarkjs, issue, initPoseidon, newContext, PoseidonHash, bbs, Q, REAL, mem, readJson, readPin, vkpin } from './common.mjs';
import { verifyCombined0 } from './combined0.mjs';
const { domainHash } = await initPoseidon();
const zkey = mem(REAL.zkey), wasm = mem(REAL.wasm), vk = readJson(REAL.vk);
const prover = await vkpin.openPinnedProver(zkey, readPin(REAL.pin));
const curve = await snarkjs.curves.getCurveFromName('bls12381');
const c0 = issue(); const sessionNonce = bbs.randScalar() % Q; const ctx = newContext();
const pkg = ao.proveAuth({ context: ctx, issuerPk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash, sessionNonce,
  pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(c0.ms, domainHash) });
const lb = ao.snarkLegBInputs(pkg); const h = (x) => BigInt('0x' + x).toString();
const w = { type: 'mem' };
await snarkjs.wtns.calculate({ pseudonym: h(lb.pseudonym), nullifier: h(lb.nullifier), commitmentX: h(lb.commitmentX), commitmentY: h(lb.commitmentY), challenge: h(lb.challenge), domainHash: h(lb.domainHash), sessionNonce: h(lb.sessionNonce), masterSecret: c0.ms.toString(), blindingFactor: h(lb.blindingFactor) }, wasm, w);
const { proof, publicSignals } = await prover.prove(w);
const exp = { ...ctx, domainHash };
for (let i = 0; i < 3; i++) { const r = await verifyCombined0(c0.pk, pkg, publicSignals, proof, exp, vk, curve); console.log('honest', r.ok, r.reason ?? '', JSON.stringify(r.t)); }
// tamper controls: one equation each
const t1 = { ...pkg, legC: { ...pkg.legC, reps: pkg.legC.reps.map((r, i) => i === 3 ? { ...r, zRho: (r.zRho + 1n) } : r) } };
console.log('tamper Jubjub half', (await verifyCombined0(c0.pk, t1, publicSignals, proof, exp, vk, curve)).reason);
const t2 = { ...pkg, legC: { ...pkg.legC, reps: pkg.legC.reps.map((r, i) => i === 5 ? { ...r, zTau: (r.zTau + 1n) % Q } : r) } };
console.log('tamper BLS half', (await verifyCombined0(c0.pk, t2, publicSignals, proof, exp, vk, curve)).reason);
const t3 = { ...pkg, legA: { ...pkg.legA, sHat: (pkg.legA.sHat + 1n) % Q } };
console.log('tamper Leg A R2', (await verifyCombined0(c0.pk, t3, publicSignals, proof, exp, vk, curve)).reason);
const t4 = { ...pkg, legA: { ...pkg.legA, Abar: pkg.legA.Abar.add(bbs.curve.g1) } };
console.log('tamper Abar (pairing + R1)', (await verifyCombined0(c0.pk, t4, publicSignals, proof, exp, vk, curve)).reason);
const p5 = { ...proof, pi_c: (() => { const G = bbs.curve.G1; const C = G.fromAffine({ x: BigInt(proof.pi_c[0]), y: BigInt(proof.pi_c[1]) }).add(bbs.curve.g1).toAffine(); return [C.x.toString(), C.y.toString(), '1']; })() };
console.log('tamper Groth16 C', (await verifyCombined0(c0.pk, pkg, publicSignals, p5, exp, vk, curve)).reason);
process.exit(0);
