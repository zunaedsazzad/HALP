import { snarkjs, issue, initPoseidon, newContext, PoseidonHash, bbs, Q } from './common.mjs';
import { openA1Prover, proveA1, verifyA1, binarySizeA1 } from './a1.mjs';
const { domainHash } = await initPoseidon();
const env = await openA1Prover();
const curve = await snarkjs.curves.getCurveFromName('bls12381');
for (let i = 0; i < 2; i++) {
  const c0 = issue();
  const sessionNonce = bbs.randScalar() % Q;
  const ctx = newContext();
  const input = { ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash, sessionNonce,
    pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(c0.ms, domainHash) };
  const { wire, t } = await proveA1(env, input);
  const r = await verifyA1(c0.pk, wire, { ...ctx, domainHash }, env.key, curve);
  console.log('A1 login', r.ok, r.reason ?? '', 'sizes', JSON.stringify(binarySizeA1(wire)), 'prove', JSON.stringify(Object.fromEntries(Object.entries(t).map(([k, v]) => [k, +v.toFixed(1)]))), 'verify', JSON.stringify(r.t));
}
process.exit(0);
