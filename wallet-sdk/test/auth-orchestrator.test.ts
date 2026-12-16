/**
 * Stage 4 tests for auth-orchestrator.ts (Legs A+C under one challenge).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/auth-orchestrator.test.js
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as bi from '../src/blind-issuance';
import * as bits from '../src/crossgroup-eq-bits';
import * as bj from '../src/babyjub-noble';
import * as bbs from '../src/bbs-noble';
import { FieldOperations } from '../src/crypto-utils';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
/** The package's own declared C_bj, standing in for the SNARK's public commitment in tests
 *  that exercise Legs A + C alone (verifyLogin passes the real SNARK values). */
const own = (p: ao.AuthPackage) => ({ commitmentX: p.commitmentX, commitmentY: p.commitmentY });

/** Leg C backends exercised by the shared groups below. */
const BOUNDED: ao.LegCConfig = { kind: 'bounded' };
/**
 * The bits baseline at its shipped width costs ~28 s for one prove+verify, so the
 * orchestrator tests run it narrow. crossgroup-eq-bits.test.ts covers nbits = 250.
 */
const BITS: ao.LegCConfig = { kind: 'bits', nbits: 32 };

function sampleVC(name = 'Alice', age = 30) {
  return {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:aaaa', type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z',
    credentialSubject: { id: 'nym:x', name, age, country: 'BD' },
  };
}

/** Largest ms the given backend accepts. */
const msWidth = (legC: ao.LegCConfig): number =>
  legC.kind === 'bounded' ? (legC.params ?? ao.PARAMS_DEFAULT_CG).t : legC.nbits ?? bits.NBITS;

// Issue a real credential for a given ms, then build an AuthProveInput.
/** One verifier challenge record shared by these unit tests (G-5 binding is tested in login-context.test.ts). */
const CTX: ao.LoginContext = {
  challengeId: 'ch_test_orchestrator',
  challenge: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
  registryRoot: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
  purpose: 'login',
};

function buildInput(legC: ao.LegCConfig, ms = bbs.randScalar() % (1n << BigInt(msWidth(legC)))) {
  const { skHex, pkHex } = bi.issuerKeyGen();
  const cred = sampleVC();
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);

  const pk = bbs.ser.g2FromHex(pkHex);
  const input: ao.AuthProveInput = {
    context: CTX,
    issuerPk: pk,
    sig: bi.deserializeSig(sigStored),
    ms,
    scalars: bi.fullScalars(ms, cred),
    revealedIdx: [],
    pseudonym: bbs.randScalar(),   // = Poseidon(ms, nonce, domain) in the real flow (Leg B)
    nullifier: bbs.randScalar(),
    domainHash: bbs.randScalar(),
    sessionNonce: bbs.randScalar(),
    legC,
  };
  return { input, pk, pkHex };
}

/** Every group below runs against both Leg C backends — the orchestrator contract
 *  (one shared challenge, C_bj binding, mix-and-match resistance) must not depend
 *  on which one is selected. */
function groups(label: string, legC: ao.LegCConfig): void {
  console.log(`\n────── Leg C backend: ${label} ──────`);

  console.log('\n=== Group 1: full auth bind/verify ===');
  {
    const { input, pk } = buildInput(legC);
    const t0 = Date.now();
    const pkg = ao.proveAuth(input);
    const res = ao.verifyAuth(pk, pkg, CTX, own(pkg), legC);
    assert.equal(res.ok, true, 'auth verifies');
    ok(`Legs A+C bind & verify under one challenge (${Date.now() - t0} ms)`);
  }

  console.log('\n=== Group 2: selective disclosure of an attribute ===');
  {
    const { input, pk } = buildInput(legC);
    input.revealedIdx = [1]; // reveal first attribute
    const pkg = ao.proveAuth(input);
    assert.equal(ao.verifyAuth(pk, pkg, CTX, own(pkg), legC).ok, true, 'reveal idx 1 verifies');
    ok('attribute disclosure threads through the orchestrator');

    // tamper the revealed value → fail
    const bad = { ...pkg, revealedScalars: { 1: bbs.ser.scalarToHex(bbs.curve.fAdd(input.scalars[1], 1n)) } };
    assert.equal(ao.verifyAuth(pk, bad, CTX, own(bad), legC).ok, false, 'tampered revealed scalar fails');
    ok('tampered disclosed attribute rejected');
  }

  console.log('\n=== Group 3: mix-and-match across sessions REJECTED ===');
  {
    const victim = buildInput(legC);
    const attacker = buildInput(legC);
    const pkgV = ao.proveAuth(victim.input);
    const pkgA = ao.proveAuth(attacker.input);

    // Attacker splices their own Leg C (own ms / C_bj / pseudonym) onto victim's Leg A.
    const spliced: ao.AuthPackage = {
      ...pkgV,
      legC: pkgA.legC,
      commitmentX: pkgA.commitmentX, commitmentY: pkgA.commitmentY,
      pseudonym: pkgA.pseudonym, nullifier: pkgA.nullifier,
    };
    assert.equal(ao.verifyAuth(victim.pk, spliced, CTX, own(spliced), legC).ok, false,
      'spliced Leg C breaks the shared challenge');
    ok('victim credential + attacker Leg C rejected (mix-and-match prevented)');

    // Symmetric: splice victim's Leg A onto attacker's package.
    const spliced2: ao.AuthPackage = { ...pkgA, legA: pkgV.legA };
    assert.equal(ao.verifyAuth(attacker.pk, spliced2, CTX, own(spliced2), legC).ok, false, 'spliced Leg A rejected');
    ok('attacker package + victim Leg A rejected');
  }

  console.log('\n=== Group 4: public-value tamper REJECTED ===');
  {
    const { input, pk } = buildInput(legC);
    const pkg = ao.proveAuth(input);
    const bad = { ...pkg, pseudonym: bbs.ser.scalarToHex(bbs.curve.fAdd(bbs.ser.scalarFromHex(pkg.pseudonym), 1n)) };
    assert.equal(ao.verifyAuth(pk, bad, CTX, own(bad), legC).ok, false,
      'altered pseudonym changes the challenge → fail');
    ok('tampering a challenge-bound public value is rejected');
  }

  console.log('\n=== Group 5: C_bj ↔ SNARK consistency ===');
  {
    const { input, pk } = buildInput(legC);
    const pkg = ao.proveAuth(input);
    assert.equal(ao.verifyAuth(pk, pkg, CTX, own(pkg), legC).ok, true, 'baseline ok');

    // declared commitment ≠ legC.Cbj
    const badPkg = { ...pkg, commitmentX: 'de'.repeat(32) };
    assert.equal(ao.verifyAuth(pk, badPkg, CTX, own(badPkg), legC).reason, 'Cbj-package',
      'declared C_bj mismatch caught');
    ok('package C_bj inconsistency rejected');

    // SNARK public input ≠ legC.Cbj
    const r = ao.verifyAuth(pk, pkg, CTX, { commitmentX: 'ab'.repeat(32), commitmentY: pkg.commitmentY }, legC);
    assert.equal(r.reason, 'Cbj-snark', 'SNARK commitment mismatch caught');
    ok('SNARK public-input C_bj mismatch rejected (Leg B binding)');

    // Phase 1a: Leg C is not sound on its own (2^-8, G-7); it needs Leg B's opening of the same
    // C_bj. verifyAuth used to accept a call without the SNARK commitment — now it fails closed.
    const missing = ao.verifyAuth(pk, pkg, CTX, undefined as any, legC);
    assert.equal(missing.ok, false, 'no SNARK commitment → rejected');
    assert.equal(missing.reason, 'Cbj-snark-missing');
    ok('verifyAuth without the SNARK commitment fails closed (Leg C never runs standalone)');
  }

  console.log('\n=== Group 6: Leg B bridge inputs are consistent ===');
  {
    const { input } = buildInput(legC);
    const pkg = ao.proveAuth(input);
    const legB = ao.snarkLegBInputs(pkg);
    // C_bj = ms·G_bj + r·H_bj recomputes to the SNARK commitment.
    const recomputed = bj.toPt(bj.commit(input.ms, bbs.ser.scalarFromHex(legB.blindingFactor)));
    assert.equal(recomputed.x.toString(16).padStart(64, '0'), legB.commitmentX, 'C_bj.x matches');
    assert.equal(recomputed.y.toString(16).padStart(64, '0'), legB.commitmentY, 'C_bj.y matches');
    ok('snarkLegBInputs (commitmentX/Y, blindingFactor) open to the same ms');
  }
}

async function main(): Promise<void> {
  await bits.init(); // the bits baseline needs its circomlibjs handle

  groups('bounded (PARAMS_DEFAULT)', BOUNDED);
  groups('bits (nbits=32, baseline)', BITS);

  console.log('\n────── Backend selection is verifier policy ──────\n');
  {
    // A proof made with one backend must not verify under the other, and must fail
    // cleanly rather than throwing — the verifier never inspects the proof to decide.
    const b = buildInput(BOUNDED);
    const pkgB = ao.proveAuth(b.input);
    assert.equal(ao.verifyAuth(b.pk, pkgB, CTX, own(pkgB), BITS).ok, false, 'bounded proof under bits policy');
    assert.equal(ao.verifyAuth(b.pk, pkgB, CTX, own(pkgB), BOUNDED).ok, true, 'and verifies under its own');

    const t = buildInput(BITS);
    const pkgT = ao.proveAuth(t.input);
    assert.equal(ao.verifyAuth(t.pk, pkgT, CTX, own(pkgT), BOUNDED).ok, false, 'bits proof under bounded policy');
    assert.equal(ao.verifyAuth(t.pk, pkgT, CTX, own(pkgT), BITS).ok, true, 'and verifies under its own');
    ok('a proof only verifies under the backend policy it was produced for');

    // The bits backend used to take nbits off the wire; policy must override that.
    assert.equal(ao.verifyAuth(t.pk, pkgT, CTX, own(pkgT), { kind: 'bits', nbits: 250 }).ok, false,
      'nbits is pinned by policy, not read from the proof');
    ok('a narrow bits proof cannot pass a verifier that requires the full width');

    // Same for the bounded backend's parameters.
    assert.equal(
      ao.verifyAuth(b.pk, pkgB, CTX, own(pkgB), { kind: 'bounded', params: ao.PARAMS_CONSERVATIVE_CG }).ok,
      false, 'bounded parameters are pinned by policy');
    ok('bounded parameters cannot be downgraded by the prover');
  }

  console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}

main().catch((e) => { console.error(e); process.exit(1); });
