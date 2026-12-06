/**
 * Stage 1 tests for bbs-noble.ts (hand-rolled BBS+).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/bbs-noble.test.js
 */
import { strict as assert } from 'node:assert';
import * as bbs from '../src/bbs-noble';

const ORDER = bbs.ORDER;
const enc = (s: string) => new TextEncoder().encode(s);
let passed = 0;
const ok = (name: string) => { console.log(`  ✓ ${name}`); passed++; };

function ms250(): bigint { return bbs.randScalar() % (1n << 250n); }
const attrs = () => [
  bbs.messageToScalar(enc('name:Alice')),
  bbs.messageToScalar(enc('age:30')),
  bbs.messageToScalar(enc('country:BD')),
];

function main(): void {
  console.log('\n=== Group 1: sign / verify / tamper ===');
  {
    const { sk, pk } = bbs.keyGen();
    const scalars = [ms250(), ...attrs()];
    const sig = bbs.sign(sk, scalars);
    assert.equal(bbs.verify(pk, sig, scalars), true, 'honest sig must verify');
    ok('sign→verify round-trip');

    const tampered = [...scalars];
    tampered[1] = bbs.curve.fAdd(tampered[1], 1n);
    assert.equal(bbs.verify(pk, sig, tampered), false, 'tampered message must fail');
    ok('tampered message rejected');

    const badPk = bbs.keyGen().pk;
    assert.equal(bbs.verify(badPk, sig, scalars), false, 'wrong key must fail');
    ok('wrong public key rejected');
  }

  console.log('\n=== Group 2: blind issuance round-trip ===');
  {
    const { sk, pk } = bbs.keyGen();
    const ms = ms250();
    const issuerScalars = attrs();

    const bc = bbs.blindCommit(ms);
    assert.equal(bbs.verifyBlindCommit(bc.C, bc.pok), true, 'commitment PoK must verify');
    ok('blindCommit → verifyBlindCommit');

    const partial = bbs.blindSign(sk, bc.C, bc.pok, issuerScalars);
    const allScalars = [ms, ...issuerScalars];
    const sig = bbs.unblind(pk, partial, bc.sPrime, allScalars);
    ok('blindSign → unblind (internal verify passed)');

    assert.equal(bbs.verify(pk, sig, allScalars), true, 'unblinded σ is a valid BBS+ sig');
    ok('unblinded σ verifies as a normal signature over [ms, ...attrs]');

    const bc2 = bbs.blindCommit(ms);
    assert.notEqual(bbs.ser.g1ToHex(bc.C), bbs.ser.g1ToHex(bc2.C), 'commitment hides ms');
    ok('commitment is hiding (same ms → different C)');
  }

  console.log('\n=== Group 3: blind commitment soundness ===');
  {
    const ms = ms250();
    const bc = bbs.blindCommit(ms);
    const H = bbs.getGenerators(1);
    const Cbad = bbs.curve.mulG1(H[0], bc.sPrime).add(bbs.curve.mulG1(H[1], bbs.curve.fAdd(ms, 1n)));
    assert.equal(bbs.verifyBlindCommit(Cbad, bc.pok), false, 'PoK must not verify against a different C');
    ok('verifyBlindCommit rejects mismatched commitment');

    const pokBad = { ...bc.pok, z1: bbs.curve.fAdd(bc.pok.z1, 1n) };
    assert.equal(bbs.verifyBlindCommit(bc.C, pokBad), false, 'tampered response must fail');
    ok('verifyBlindCommit rejects tampered response');
  }

  console.log('\n=== Group 4: proveHidden / verifyHidden (hide ms) ===');
  {
    const { sk, pk } = bbs.keyGen();
    const scalars = [ms250(), ...attrs()];
    const sig = bbs.sign(sk, scalars);

    const revealedIdx = [2];
    const c = bbs.randScalar();
    const { proof, sMs, rhoMs } = bbs.proveHidden(sig, scalars, revealedIdx, c);

    const res = bbs.verifyHidden(pk, proof, { 2: scalars[2] }, c);
    assert.equal(res.ok, true, 'honest hidden proof must verify');
    ok('proveHidden(hide ms) → verifyHidden true');
    assert.equal(res.sMs, sMs, 'verifier returns the same exposed sMs');
    ok('exposed sMs matches between prover and verifier');

    assert.equal(bbs.verifyHidden(pk, proof, { 2: bbs.curve.fAdd(scalars[2], 1n) }, c).ok, false,
      'wrong revealed scalar must fail');
    ok('verifyHidden rejects wrong revealed scalar');
    assert.equal(typeof rhoMs, 'bigint', 'rhoMs exposed');
    ok('rhoMs (ms nonce) exposed for Leg C');
  }

  console.log('\n=== Group 5: Fiat–Shamir challenge binding ===');
  {
    const { sk, pk } = bbs.keyGen();
    const scalars = [ms250(), ...attrs()];
    const sig = bbs.sign(sk, scalars);
    const c1 = bbs.randScalar();
    const c2 = bbs.curve.fAdd(c1, 1n);
    const { proof } = bbs.proveHidden(sig, scalars, [], c1);
    assert.equal(bbs.verifyHidden(pk, proof, {}, c1).ok, true, 'matching challenge verifies');
    assert.equal(bbs.verifyHidden(pk, proof, {}, c2).ok, false, 'mismatched challenge fails');
    ok('verifyHidden bound to the external challenge c');
  }

  console.log('\n=== Group 6: Stage-2 contract (sMs = ρ_ms + c·ms) ===');
  {
    const { sk } = bbs.keyGen();
    const ms = ms250();
    const scalars = [ms, ...attrs()];
    const sig = bbs.sign(sk, scalars);
    const c = bbs.randScalar();
    const { commitments, state } = bbs.proveHiddenCommit(sig, scalars, []);
    assert.equal(commitments.length, 5, "first-round commitments = {A',Abar,d,C1,C2}");
    const { sMs, rhoMs } = bbs.proveHiddenFinish(state, c);
    const expected = bbs.curve.fAdd(rhoMs, bbs.curve.fMul(c, ms));
    assert.equal(sMs % ORDER, expected % ORDER, 'sMs ≡ ρ_ms + c·ms (mod r_BLS)');
    ok('sMs exposes exactly ρ_ms + c·ms — the value Leg C link ① consumes');
  }

  console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}

main();
