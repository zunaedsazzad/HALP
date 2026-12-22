/**
 * G-11 unit tests: canonical domainHash and AuthOrchestrator.verifyLogin's public-signal
 * checks. No Groth16 here (publicSignals are built from the package, as an honest prover's
 * would be); test/domainhash-forgery.test.mjs runs the real circuit.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/domain-binding.test.js
 */
import { strict as assert } from 'node:assert';
import { poseidon } from '@noble/curves/abstract/poseidon.js';
import { Field } from '@noble/curves/abstract/modular.js';
import { POSEIDON_CONSTANTS, POSEIDON_FIELD_MODULUS } from '../src/poseidon-constants-bls12381';
import * as ao from '../src/auth-orchestrator';
import * as bi from '../src/blind-issuance';
import * as bbs from '../src/bbs-noble';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';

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

  console.log('\n=== Group 2: verifyLogin public-signal checks ===');
  const ms = FieldOperations.randomMasterSecret();
  const { skHex, pkHex } = bi.issuerKeyGen();
  const cred = {
    '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:g11',
    type: ['VerifiableCredential'], issuer: { id: 'did:example:issuer' },
    validFrom: '2026-06-11T00:00:00Z', credentialSubject: { id: 'nym:x', name: 'Alice', age: 30 },
  };
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sig = bi.deserializeSig(bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred));
  const pk = bbs.ser.g2FromHex(pkHex);
  const D = PoseidonHash.domainHash('relying-party.example.com');
  const CTX: ao.LoginContext = {
    challengeId: 'ch_test', purpose: 'login',
    challenge: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
    registryRoot: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
  };

  const OTHER = PoseidonHash.domainHash('other-party.example.org');

  function session(transcriptDomain: bigint) {
    const sessionNonce = bbs.randScalar() % FieldOperations.FIELD_MODULUS;
    const pkg = ao.proveAuth({
      context: CTX, issuerPk: pk,
      sig, ms, scalars: bi.fullScalars(ms, cred), revealedIdx: [],
      pseudonym: PoseidonHash.hash3(ms, sessionNonce, transcriptDomain),
      nullifier: PoseidonHash.deriveNullifier(ms, transcriptDomain),
      domainHash: transcriptDomain, sessionNonce,
    });
    const lb = ao.snarkLegBInputs(pkg);
    const dec = (h: string) => BigInt('0x' + h).toString();
    const signals: Record<ao.PublicSignalName, string> = {
      pseudonym: dec(lb.pseudonym), nullifier: dec(lb.nullifier),
      commitmentX: dec(lb.commitmentX), commitmentY: dec(lb.commitmentY),
      registryRoot: dec(lb.registryRoot), challenge: dec(lb.challenge),
      domainHash: dec(lb.domainHash), sessionNonce: dec(lb.sessionNonce),
    };
    return { pkg, publicSignals: ao.PUBLIC_SIGNAL_ORDER.map((n) => signals[n]) };
  }
  const idx = (n: ao.PublicSignalName) => ao.PUBLIC_SIGNAL_ORDER.indexOf(n);
  const withSignal = (ps: string[], n: ao.PublicSignalName, v: string) => ps.map((x, i) => (i === idx(n) ? v : x));
  const reason = (pkg: ao.AuthPackage, ps: string[], d = D) => ao.verifyLogin(pk, pkg, ps, { ...CTX, domainHash: d }).reason;

  assert.deepEqual([...ao.PUBLIC_SIGNAL_ORDER],
    ['pseudonym', 'nullifier', 'commitmentX', 'commitmentY', 'registryRoot', 'challenge', 'domainHash', 'sessionNonce']);
  ok('PUBLIC_SIGNAL_ORDER has domainHash at index 6 (old bbsFingerprint slot)');

  const a = session(D);
  const b = session(D);
  assert.equal(ao.verifyLogin(pk, a.pkg, a.publicSignals, { ...CTX, domainHash: D }).ok, true);
  ok('honest package + matching publicSignals verify');

  assert.equal(reason(a.pkg, a.publicSignals, OTHER), 'domain-transcript');
  ok('verifier of another domain rejects (domain-transcript)');

  assert.equal(reason(a.pkg, withSignal(a.publicSignals, 'domainHash', (D + 1n).toString())), 'domain-snark');
  ok('public domainHash ≠ verifier domain rejects (domain-snark), even with the right transcript');

  const fake = session(OTHER);
  assert.equal(reason(fake.pkg, withSignal(fake.publicSignals, 'domainHash', D.toString())), 'domain-transcript');
  ok('transcript domainHash ≠ verifier domain rejects, even with the right public signal');

  assert.equal(reason(a.pkg, withSignal(a.publicSignals, 'pseudonym', b.publicSignals[idx('pseudonym')])), 'pseudonym');
  // (Nf is static per domain, so take another domain's nullifier: b's would be identical.)
  assert.equal(reason(a.pkg, withSignal(a.publicSignals, 'nullifier', fake.publicSignals[idx('nullifier')])), 'nullifier');
  assert.equal(reason(a.pkg, withSignal(a.publicSignals, 'sessionNonce', b.publicSignals[idx('sessionNonce')])), 'sessionNonce');
  ok('SNARK pseudonym / nullifier / sessionNonce must equal the transcript values');

  assert.equal(reason(a.pkg, withSignal(a.publicSignals, 'commitmentX', b.publicSignals[idx('commitmentX')])), 'Cbj-snark');
  assert.equal(reason(a.pkg, withSignal(a.publicSignals, 'challenge', b.publicSignals[idx('challenge')])), 'snark-challenge');
  assert.equal(reason(a.pkg, b.publicSignals), 'pseudonym');
  ok("SNARK C_bj and challenge must match this package's Leg C; another session's publicSignals are refused");

  assert.equal(reason(a.pkg, a.publicSignals.slice(0, 7)), 'publicSignals-shape');
  assert.equal(reason(a.pkg, withSignal(a.publicSignals, 'pseudonym', '0x12')), 'publicSignals-shape');
  ok('wrong length or non-decimal publicSignals are refused');

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
