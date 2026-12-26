// Check 1: is it the same number field, and do both sides use the same value of ms?
// Prints constants (public) and booleans; never ms. Run from wallet-sdk/:
//   node ../scratch/leg-c-checks/check1-field.mjs
import { writeFileSync } from 'fs';
import { resolve } from 'path';
import { createRequire } from 'module';
import {
  HERE, ROOT, SDK, snarkjs, bbs, bi, jj, PoseidonHash, FieldOperations, Q, L_J, G2, bls, REAL, A1, readJson, issue, initPoseidon, newContext, s32, g2FromSnark,
} from './lib/common.mjs';
import { openA1Prover, proveA1, verifyA1 } from './lib/a1.mjs';

const require = createRequire(resolve(SDK, 'package.json'));
const { POSEIDON_FIELD_MODULUS } = require(resolve(SDK, 'dist/poseidon-constants-bls12381.js'));
const results = [];
const rec = (name, pass, detail = '') => { results.push({ name, pass, detail }); console.log(`  ${pass ? '✓' : '✗'} ${name}${detail ? '  — ' + detail : ''}`); };
const hx = (x) => '0x' + x.toString(16);

console.log('\n=== field constants ===');
const r1Real = await snarkjs.r1cs.info(resolve(ROOT, 'circuits/build/halp-auth.r1cs'));
const r1A1 = await snarkjs.r1cs.info(A1.r1cs);
const zA1 = await snarkjs.zKey.exportJson(A1.zkey);
const consts = {
  'circuit prime, real halp-auth.r1cs header': r1Real.prime,
  'circuit prime, A1 prototype r1cs header': r1A1.prime,
  'Groth16 scalar field r, A1 zkey header': BigInt(zA1.r),
  'FieldOperations.FIELD_MODULUS (crypto-utils.ts:31)': FieldOperations.FIELD_MODULUS,
  'BBS+ message field bbs-noble ORDER (bbs-noble.ts:41)': bbs.ORDER,
  'noble bls12_381 Fr.ORDER': bls.fields.Fr.ORDER,
  'POSEIDON_FIELD_MODULUS (poseidon-constants-bls12381.ts:17)': POSEIDON_FIELD_MODULUS,
};
for (const [k, v] of Object.entries(consts)) console.log(`  ${k}: ${hx(v)}`);
rec('all seven field constants are the same prime q', Object.values(consts).every((v) => v === Q), `q = ${hx(Q)} (${Q.toString(2).length} bits)`);
rec('Jubjub subgroup order ℓ_J differs from q (only Leg C uses it)', L_J !== Q, `ℓ_J = ${hx(L_J)}`);
rec('circom compiled for bls12381 (r1cs prime = BLS12-381 Fr)', r1Real.prime === bls.fields.Fr.ORDER && r1A1.prime === bls.fields.Fr.ORDER);

console.log('\n=== γ2 = G2 generator (needed for C\' = C − v·G1) ===');
const vkReal = readJson(REAL.vk), vkA1 = readJson(A1.vk);
rec('real verification_key.json: vk_gamma_2 = G2 generator', g2FromSnark(vkReal.vk_gamma_2).equals(G2.BASE));
rec('A1 prototype key: vk_gamma_2 = G2 generator', g2FromSnark(vkA1.vk_gamma_2).equals(G2.BASE));
rec('control: vk_delta_2 is NOT the G2 generator (the comparison can fail)', !g2FromSnark(vkReal.vk_delta_2).equals(G2.BASE));

console.log('\n=== BBS+ signs ms itself, not a hash or encoding of ms ===');
const { domainHash } = await initPoseidon();
const X = issue(); // dev issuer key, 128-bit ms as the real wallet draws it
const scalars = bi.fullScalars(X.ms, X.cred);
rec('fullScalars(ms, cred)[0] is ms itself (blind-issuance.ts:56-57)', scalars[0] === X.ms);
rec('the stored signature verifies over [ms, attrs…]', bbs.verify(X.pk, X.sig, scalars) === true);
const hashed = bbs.messageToScalar(s32(X.ms)); // how attributes 1..L are mapped (bbs-noble.ts:114)
rec('control: it does NOT verify over [messageToScalar(ms bytes), attrs…]', bbs.verify(X.pk, X.sig, [hashed, ...scalars.slice(1)]) === false);
rec('attributes 1..L ARE hashed: fullScalars[1] = messageToScalar(canonical bytes)', scalars[1] === bi.credentialAttributesToScalars(X.cred)[0]);

console.log('\n=== the circuit uses the same value ===');
const env = await openA1Prover();
const curve = await snarkjs.curves.getCurveFromName('bls12381');
function inputFor(c0, msCircuit = c0.ms) {
  const sessionNonce = bbs.randScalar() % Q, ctx = newContext();
  return { ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash, sessionNonce,
    pseudonym: PoseidonHash.hash3(msCircuit, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(msCircuit, domainHash) };
}
{
  const i = inputFor(X);
  const { wire } = await proveA1(env, i);
  const r = await verifyA1(X.pk, wire, { ...i.ctx, domainHash }, env.key, curve);
  rec('honest login: Leg A over BBS+ message 0 = ms, circuit masterSecret = ms, D over ms → accepted', r.ok, r.reason ?? 'ok');
  // The wallet's Nf (PoseidonHash, the function the circuit computes) is the circuit's Nf for the same ms.
  rec('wallet Nf = Poseidon(ms, dh) is what the circuit proved (the login above carries it)', wire.nullifier === PoseidonHash.deriveNullifier(X.ms, domainHash).toString(16).padStart(64, '0'));
}
{
  // If the circuit took an ENCODING of ms (here the attribute hash) instead of ms itself, with the
  // matching P and Nf, the login must fail: the encodings must agree on both sides.
  const i = inputFor(X, hashed);
  const { wire } = await proveA1(env, i, { msInCircuit: hashed });
  const r = await verifyA1(X.pk, wire, { ...i.ctx, domainHash }, env.key, curve);
  rec('control: circuit fed messageToScalar(ms bytes) instead of ms → rejected', !r.ok, r.reason);
}

console.log('\n=== what still assumes a small ms ===');
rec('wallet draws ms below 2^MS_BITS, MS_BITS = 128 (crypto-utils.ts:56)', FieldOperations.MS_BITS === 128 && X.ms < (1n << 128n));
{
  // A1 has no range check: a full-width ms (255-bit, < q) logs in. Today's circuit would refuse it.
  const W = issue(255);
  const i = inputFor(W);
  const { wire } = await proveA1(env, i);
  const r = await verifyA1(W.pk, wire, { ...i.ctx, domainHash }, env.key, curve);
  rec('A1 accepts a full-width ms (no Num2Bits); MS_BITS could stay 128 for stored secrets', r.ok && W.ms >= (1n << 129n), r.reason ?? 'ok');
}

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
writeFileSync(resolve(HERE, 'results/check1-field.json'), JSON.stringify({ at: new Date().toISOString(), constants: Object.fromEntries(Object.entries(consts).map(([k, v]) => [k, hx(v)])), L_J: hx(L_J), results }, null, 1));
process.exit(failed.length ? 1 : 0);
