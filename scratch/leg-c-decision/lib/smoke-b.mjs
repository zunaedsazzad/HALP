import { snarkjs, issue, initPoseidon, newContext, PoseidonHash, bbs, Q, REAL, mem, readJson, readPin, vkpin } from './common.mjs';
import { proveAuthB, verifyLoginB, legCSizeB, serializeLegCB } from './b.mjs';
const { domainHash } = await initPoseidon();
const zkey = mem(REAL.zkey), wasm = mem(REAL.wasm), vk = readJson(REAL.vk);
const prover = await vkpin.openPinnedProver(zkey, readPin(REAL.pin));
for (let i = 0; i < 2; i++) {
  const c0 = issue(); const sessionNonce = bbs.randScalar() % Q; const ctx = newContext();
  let t0 = performance.now();
  const { pkg, circuit, attempts } = proveAuthB({ ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash, sessionNonce,
    pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(c0.ms, domainHash) });
  const tl = performance.now() - t0;
  const w = { type: 'mem' }; await snarkjs.wtns.calculate(circuit, wasm, w);
  const { proof, publicSignals } = await prover.prove(w);
  t0 = performance.now(); const r = verifyLoginB(c0.pk, pkg, publicSignals, { ...ctx, domainHash }); const tv = performance.now() - t0;
  const g = await snarkjs.groth16.verify(vk, publicSignals, proof);
  console.log('B login', r.ok, r.reason ?? '', 'groth16', g, 'attempts', attempts, 'legC bytes', serializeLegCB(pkg.legC).length, legCSizeB(), 'legs prove', tl.toFixed(1), 'legs verify', tv.toFixed(1));
}
process.exit(0);
