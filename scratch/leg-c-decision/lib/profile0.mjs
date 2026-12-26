// Where does today's verifier time go? (Option 0, real code.) Prints medians only; no secrets.
import { ao, bbs, cgb, snarkjs, issue, initPoseidon, newContext, PoseidonHash, Q, stats, REAL, mem, readJson, readPin, vkpin, quiet } from './common.mjs';
const { domainHash } = await initPoseidon();
const zkey = mem(REAL.zkey), wasm = mem(REAL.wasm), vk = readJson(REAL.vk);
const prover = await vkpin.openPinnedProver(zkey, readPin(REAL.pin));
const N = Number(process.env.N || 9);
const acc = { verifyLogin: [], legA: [], legC: [], groth16: [], nobPair2: [] };
for (let i = 0; i <= N; i++) {
  const c0 = issue();
  const sessionNonce = bbs.randScalar() % Q;
  const ctx = newContext();
  const pkg = ao.proveAuth({ context: ctx, issuerPk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1],
    pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(c0.ms, domainHash), domainHash, sessionNonce });
  const lb = ao.snarkLegBInputs(pkg);
  const h = (x) => BigInt('0x' + x).toString();
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: h(lb.pseudonym), nullifier: h(lb.nullifier), commitmentX: h(lb.commitmentX), commitmentY: h(lb.commitmentY),
    challenge: h(lb.challenge), domainHash: h(lb.domainHash), sessionNonce: h(lb.sessionNonce), masterSecret: c0.ms.toString(), blindingFactor: h(lb.blindingFactor) }, wasm, w);
  const { proof, publicSignals } = await prover.prove(w);
  let t = performance.now();
  const r = ao.verifyLogin(c0.pk, pkg, publicSignals, { ...ctx, domainHash });
  const tv = performance.now() - t; if (!r.ok) throw new Error(r.reason);
  const c = ao.fiatShamirChallenge(c0.pk, pkg, ctx);
  const rev = { 1: bbs.ser.scalarFromHex(pkg.revealedScalars[1]) };
  t = performance.now(); const vh = bbs.verifyHidden(c0.pk, pkg.legA, rev, c); const ta = performance.now() - t;
  t = performance.now(); const okc = cgb.verifyCrossGroup(pkg.legC, c, vh.sMs); const tc = performance.now() - t;
  t = performance.now(); const okg = await snarkjs.groth16.verify(vk, publicSignals, proof); const tg = performance.now() - t;
  t = performance.now(); bbs.curve.bls.pairing(pkg.legA.Aprime, c0.pk, true); bbs.curve.bls.pairing(pkg.legA.Abar, bbs.curve.g2, true); const tp = performance.now() - t;
  if (!vh.ok || !okc || !okg) throw new Error('verify');
  if (i > 0) { acc.verifyLogin.push(tv); acc.legA.push(ta); acc.legC.push(tc); acc.groth16.push(tg); acc.nobPair2.push(tp); }
}
for (const [k, v] of Object.entries(acc)) console.log(k.padEnd(12), stats(v).median.toFixed(1), 'ms');
process.exit(0);
