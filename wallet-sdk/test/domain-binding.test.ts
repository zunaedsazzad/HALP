/**
 * G-11 unit tests: canonical domainHash and AuthOrchestrator.verifyLogin's domain and public-value
 * checks. Since A1 (2026-12-26) these run the real committed-input Groth16 (the verifier rebuilds
 * the public inputs; there are no client publicSignals); test/domainhash-forgery.test.mjs runs
 * the full forgery through the verifier service.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/domain-binding.test.js
 */
import { strict as assert } from 'node:assert';
import { poseidon } from '@noble/curves/abstract/poseidon.js';
import { Field } from '@noble/curves/abstract/modular.js';
import { POSEIDON_CONSTANTS, POSEIDON_FIELD_MODULUS } from '../src/poseidon-constants-bls12381';
import * as ao from '../src/auth-orchestrator';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';
import { Q, hex, newCtx, issue, loginInput, openWallet, verifierKey, roundTrip, adversary } from './lib/a1-env';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

async function main() {
  await PoseidonHash.init();
  // Reference Poseidon over q built here from the generated constants (circomlib convention:
  // state = [0, ...inputs], output state[0]), not through PoseidonHash. Until the BLS12-381
  // port the reference was circomlibjs's BN254 Poseidon.
  const Fq = Field(POSEIDON_FIELD_MODULUS);
  const refHash = (xs: bigint[]): bigint => {
    const k = POSEIDON_CONSTANTS[xs.length + 1];
    const perm = poseidon({
      Fp: Fq, t: xs.length + 1, roundsFull: 8, roundsPartial: k.roundsPartial, sboxPower: 5,
      mds: k.mds.map((r) => [...r]), roundConstants: k.roundConstants.map((r) => [...r]),
    });
    return perm([0n, ...xs])[0];
  };

  console.log('\n=== Group 1: canonical domainHash ===');
  {
    // Reference: 31-byte chunks, left-aligned in 32 bytes, ONE Poseidon over all chunks.
    const ref = (d: string): bigint => {
      const b = Buffer.from(d, 'utf8');
      const parts: bigint[] = [];
      for (let i = 0; i < b.length; i += 31) {
        const p = Buffer.alloc(32);
        b.copy(p, 0, i, Math.min(i + 31, b.length));
        parts.push(BigInt('0x' + p.toString('hex')) % FieldOperations.FIELD_MODULUS);
      }
      return refHash(parts);
    };
    const short = 'relying-party.example.com'; // 25 bytes, one chunk
    const long = 'a-much-longer-relying-party-domain.example.org'; // 2 chunks
    assert.equal(PoseidonHash.domainHash(short), ref(short));
    assert.equal(PoseidonHash.domainHash(long), ref(long));
    ok('matches the circuit-side chunking for 1- and 2-chunk domains');

    assert.notEqual(PoseidonHash.domainHash(short), PoseidonHash.hashString(short));
    ok('differs from hashString for a ≤31-byte domain (hashString leaves one chunk unhashed)');

    assert.notEqual(PoseidonHash.domainHash(short), PoseidonHash.domainHash('other-' + short));
    // Since G-12 domainHash canonicalizes: a trailing dot is the same domain, and DNS limits
    // (labels ≤ 63, names ≤ 253) apply. Edge cases are in test/domain.test.ts.
    assert.equal(PoseidonHash.domainHash(short), PoseidonHash.domainHash(short + '.'));
    assert.throws(() => PoseidonHash.domainHash(''));
    assert.throws(() => PoseidonHash.domainHash('x'.repeat(64) + '.example'));
    // The raw chunker still enforces Poseidon's 16-input cap for already-canonical strings.
    assert.throws(() => PoseidonHash.domainChunks('x'.repeat(PoseidonHash.DOMAIN_MAX_BYTES + 1)));
    ok('distinct domains differ; variants canonicalize alike; empty and invalid domains are refused');
  }

  console.log('\n=== Group 2: verifyLogin domain and public-value checks ===');
  // Since A1 (2026-12-26) there are no client publicSignals: the verifier rebuilds the five revealed
  // Groth16 inputs from the package (and recomputes ch), so the package's domainHash is the ONE
  // value used by the transcript and the circuit. The old reasons map as follows:
  //   domain-transcript / domain-snark → domain (package domainHash ≠ the verifier's), or legA /
  //   groth16 (a value that differs between transcript and circuit can no longer be expressed on
  //   the wire: it is tested with the test adversary, which builds the circuit for another value);
  //   pseudonym / nullifier / sessionNonce / Cbj-snark / snark-challenge → groth16 (circuit for
  //   another value) or legA (wire value changed after signing); publicSignals-shape → parse errors.
  const wallet = await openWallet();
  const key = verifierKey();
  const X = issue();
  const D = PoseidonHash.domainHash('relying-party.example.com');
  const OTHER = PoseidonHash.domainHash('other-party.example.org');
  const ctx = newCtx();
  const E = (d = D): ao.LoginExpectation => ({ ...ctx, domainHash: d });
  const reason = async (p: ao.AuthPackage, d = D) => (await ao.verifyLogin(X.issuerPk, p, E(d), key)).reason ?? 'ok';
  const session = async (d: bigint) => roundTrip(await ao.proveAuth(loginInput(X, d, { ctx, revealedIdx: [] }), wallet));
  /** A login whose Groth16 proof is for other public values than the transcript's (test adversary). */
  const forged = async (circuit: (i: ao.AuthProveInput) => Record<string, bigint>, d = D) => {
    const i = loginInput(X, d, { ctx, revealedIdx: [] });
    return (await adversary.prove(i, wallet, { circuit: circuit(i) })).pkg;
  };

  assert.deepEqual([...ao.PUBLIC_SIGNAL_ORDER], ['pseudonym', 'nullifier', 'challenge', 'domainHash', 'sessionNonce', 'masterSecret']);
  ok("PUBLIC_SIGNAL_ORDER is the circuit's six public inputs, domainHash fourth, masterSecret (committed) last");

  const a = await session(D);
  const b = await session(D);
  const fake = await session(OTHER);
  assert.equal(await reason(a), 'ok');
  ok('honest package verifies (publics rebuilt by the verifier)');

  assert.equal(await reason(a, OTHER), 'domain');
  ok('verifier of another domain rejects (domain)');

  assert.equal(await reason({ ...a, domainHash: hex(D + 1n) }), 'domain');
  assert.equal(await reason({ ...fake, domainHash: hex(D) }), 'legA');
  ok('package domainHash ≠ verifier domain rejects (domain); relabelling another domain\'s login to this domain breaks the transcript (legA)');

  const dFake = (D + 1n) % Q;
  assert.equal(await reason(await forged((i) => ({ domainHash: dFake, nullifier: PoseidonHash.deriveNullifier(X.ms, dFake), pseudonym: PoseidonHash.hash3(X.ms, i.sessionNonce, dFake) }))), 'groth16');
  ok('circuit proven for another domainHash (with its own Nf), transcript for this one → groth16');

  // (Nf is static per domain, so take another domain's nullifier: b's would be identical.)
  for (const [k, v] of [['pseudonym', b.pseudonym], ['nullifier', fake.nullifier], ['sessionNonce', b.sessionNonce]] as const) {
    assert.notEqual(v, a[k]);
    assert.equal(await reason({ ...a, [k]: v }), 'legA', `${k} from another login`);
  }
  // The transcript (and the wire) say a changed value; the circuit proves the true one, which is
  // all an attacker can prove. Only the Groth16 check can catch these.
  for (const k of ['pseudonym', 'nullifier', 'sessionNonce'] as const) {
    const i0 = loginInput(X, D, { ctx, revealedIdx: [] });
    const changed = { ...i0, [k]: (i0[k] + 1n) % Q };
    const circuit = k === 'sessionNonce' ? { sessionNonce: i0.sessionNonce, pseudonym: i0.pseudonym } : { [k]: i0[k] };
    if (k === 'sessionNonce') changed.pseudonym = PoseidonHash.hash3(X.ms, changed.sessionNonce, D);
    const p = (await adversary.prove(changed, wallet, { circuit })).pkg;
    assert.equal(await reason(p), 'groth16', `transcript says another ${k}`);
  }
  ok('P / Nf / sessionNonce: the circuit must prove the transcript\'s values (groth16); wire values from another session break the transcript (legA)');

  assert.equal(await reason(await forged(() => ({ challenge: FieldOperations.randomScalar() }))), 'groth16');
  assert.equal(await reason({ ...a, A: b.A, B: b.B, Cp: b.Cp }), 'groth16');
  assert.equal(await reason({ ...a, D: b.D, TD: b.TD, zv: b.zv }), 'legA');
  ok("the SNARK challenge and D must be this package's; another session's Groth16 proof or D-link is refused");

  const w = JSON.parse(JSON.stringify(ao.toWire(a)));
  for (const bad of [{ ...w, pseudonym: '0x12' }, { ...w, domainHash: w.domainHash.slice(2) }, { ...w, publicSignals: [] }]) {
    assert.throws(() => ao.parseAuthPackage(bad), ao.WireFormatError);
  }
  ok('malformed public values, or a publicSignals field, are refused by the parser');

  console.log(`\n${passed} passed`);
}

main().then(() => process.exit(0)).catch((e) => { console.error(e?.message ?? e); process.exit(1); });
