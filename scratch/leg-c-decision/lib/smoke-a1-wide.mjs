import { snarkjs, issue, initPoseidon, newContext, PoseidonHash, bbs, Q } from './common.mjs';
import { openA1Prover, proveA1, verifyA1 } from './a1.mjs';
const { domainHash } = await initPoseidon();
const env = await openA1Prover(); const curve = await snarkjs.curves.getCurveFromName('bls12381');
let c0; try { c0 = issue(255); } catch (e) { console.log('issuance refused a 255-bit ms:', e.message.slice(0, 80)); process.exit(0); }
console.log('ms bit length > 128:', c0.ms.toString(2).length > 128);
const sessionNonce = bbs.randScalar() % Q, ctx = newContext();
const { wire } = await proveA1(env, { ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash, sessionNonce, pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(c0.ms, domainHash) });
console.log('A1 login with full-width ms verifies:', (await verifyA1(c0.pk, wire, { ...ctx, domainHash }, env.key, curve)).ok);
process.exit(0);
