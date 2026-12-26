// Positive and negative controls for "Option 0 + combined check" (lib/combined0.mjs).
// Each case is run through BOTH the real ao.verifyLogin + snarkjs groth16.verify (reference)
// and the combined verifier; a case passes only if the two agree with the expected outcome.
// Never prints ms, r or any nonce.
import { ao, snarkjs, issue, initPoseidon, newContext, PoseidonHash, bbs, Q, REAL, G1, mem, readJson, readPin, vkpin, quiet } from './lib/common.mjs';
import { verifyCombined0 } from './lib/combined0.mjs';
import { writeFileSync } from 'node:fs';
const { domainHash } = await initPoseidon();
const zkey = mem(REAL.zkey), wasm = mem(REAL.wasm), vk = readJson(REAL.vk);
const prover = await vkpin.openPinnedProver(zkey, readPin(REAL.pin));
const curve = await snarkjs.curves.getCurveFromName('bls12381');
const h = (x) => BigInt('0x' + x).toString();

async function login(cred, opt = {}) {
  const ctx = newContext(); const sessionNonce = bbs.randScalar() % Q;
  const pkg = ao.proveAuth({ context: ctx, issuerPk: cred.pk, sig: opt.sig ?? cred.sig, ms: cred.ms, scalars: cred.scalars, revealedIdx: [1], domainHash, sessionNonce,
    pseudonym: PoseidonHash.hash3(cred.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(cred.ms, domainHash) });
  const lb = ao.snarkLegBInputs(pkg); const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: h(lb.pseudonym), nullifier: h(lb.nullifier), commitmentX: h(lb.commitmentX), commitmentY: h(lb.commitmentY), challenge: h(lb.challenge), domainHash: h(lb.domainHash), sessionNonce: h(lb.sessionNonce), masterSecret: cred.ms.toString(), blindingFactor: h(lb.blindingFactor) }, wasm, w);
  const { proof, publicSignals } = await prover.prove(w);
  return { pkg, proof, publicSignals, exp: { ...ctx, domainHash } };
}
async function reference(pk, L) {
  let r; try { r = ao.verifyLogin(pk, L.pkg, L.publicSignals, L.exp); } catch { return false; }
  if (!r?.ok) return false;
  return quiet(() => snarkjs.groth16.verify(vk, L.publicSignals, L.proof));
}
const results = []; let fails = 0;
async function rec(name, pk, L, expectOk) {
  const ref = await reference(pk, L);
  const comb = await verifyCombined0(pk, L.pkg, L.publicSignals, L.proof, L.exp, vk, curve);
  const pass = ref === expectOk && comb.ok === expectOk;
  if (!pass) fails++;
  results.push({ name, expectOk, reference: ref, combined: comb.ok, reason: comb.reason ?? null, pass });
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}  (reference ${ref}, combined ${comb.ok}${comb.reason ? ' ' + comb.reason : ''})`);
}
const X = issue(), Y = issue();
const LX = await login(X);
await rec('control: honest login, holder X', X.pk, LX, true);
await rec('control: honest login, holder Y', Y.pk, await login(Y), true);
// Leg A over a forged signature: R1/R2 hold, only the pairing can catch it.
const fake = await login(X, { sig: { ...X.sig, A: X.sig.A.add(G1.BASE) } });
await rec('Leg A over a forged signature (pairing only)', X.pk, fake, false);
// wrong issuer key: pairing again
await rec('wrong issuer key (pairing)', Y.pk, LX, false);
// Groth16 proof from another login of the same holder (same Nf, P differs): publics mismatch
const LX2 = await login(X);
await rec('Groth16 proof + publics from another login', X.pk, { ...LX, proof: LX2.proof, publicSignals: LX2.publicSignals }, false);
// Groth16 proof from another login with this login's publics: only the Groth16 pairing can catch it
await rec('Groth16 proof from another login, publics kept', X.pk, { ...LX, proof: LX2.proof }, false);
// Groth16 B tampered (G2): pairing only
const p = { ...LX.proof, pi_b: LX2.proof.pi_b };
await rec('Groth16 pi_b swapped', X.pk, { ...LX, proof: p }, false);
// Leg C repetition tampered: Jubjub MSM / BLS MSM
await rec('Leg C Jubjub response +1', X.pk, { ...LX, pkg: { ...LX.pkg, legC: { ...LX.pkg.legC, reps: LX.pkg.legC.reps.map((r, i) => i === 2 ? { ...r, zRho: r.zRho + 1n } : r) } } }, false);
await rec('Leg A sHat +1', X.pk, { ...LX, pkg: { ...LX.pkg, legA: { ...LX.pkg.legA, sHat: (LX.pkg.legA.sHat + 1n) % Q } } }, false);
// After all tamper cases, the untouched login still passes (no shared state corrupted).
await rec('control: original login re-verified', X.pk, LX, true);
writeFileSync(new URL('./results/tests-c0.json', import.meta.url), JSON.stringify({ when: new Date().toISOString(), results }, null, 1));
console.log(`\n${results.length - fails}/${results.length} pass`);
process.exit(fails ? 1 : 0);
