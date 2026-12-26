/**
 * Tests for auth-orchestrator.ts. Since A1 (2026-12-26): Leg A + the D-link + committed-input
 * Groth16 under one challenge c (Leg C and its two backends, bounded and bits, are gone; the
 * cross-backend policy checks became key-policy checks: the verifier's pinned key decides).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/auth-orchestrator.test.js
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as gc from '../src/groth16-committed';
import * as bbs from '../src/bbs-noble';
import { PoseidonHash } from '../src/poseidon-hash';
import { Q, hex, issue, loginInput, expectation, openWallet, verifierKey, roundTrip, adversary } from './lib/a1-env';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

async function main(): Promise<void> {
  await PoseidonHash.init();
  const wallet = await openWallet();
  const key = verifierKey();
  const dh = PoseidonHash.domainHash('bank.example');
  const verify = (X: ReturnType<typeof issue>, p: ao.AuthPackage, i: ao.AuthProveInput, k: gc.CommittedKey = key) =>
    ao.verifyLogin(X.issuerPk, p, expectation(i), k);
  const G1 = bbs.curve.G1 as unknown as { BASE: gc.G1Point };

  console.log('\n=== Group 1: full auth bind/verify ===');
  {
    const X = issue();
    const i = loginInput(X, dh, { revealedIdx: [] });
    const t0 = Date.now();
    const pkg = await ao.proveAuth(i, wallet);
    const res = await verify(X, roundTrip(pkg), i);
    assert.equal(res.ok, true, `auth verifies: ${res.reason}`);
    assert.equal(res.nullifier, pkg.nullifier);
    ok(`Leg A + D-link + Groth16 bind & verify under one challenge (${Date.now() - t0} ms)`);
  }

  console.log('\n=== Group 2: selective disclosure of an attribute ===');
  {
    const X = issue();
    const i = loginInput(X, dh, { revealedIdx: [1] });
    const pkg = await ao.proveAuth(i, wallet);
    assert.equal((await verify(X, pkg, i)).ok, true, 'reveal idx 1 verifies');
    ok('attribute disclosure threads through the orchestrator');
    const bad = { ...pkg, revealedScalars: { 1: bbs.ser.scalarToHex(bbs.curve.fAdd(i.scalars[1], 1n)) } };
    assert.equal((await verify(X, bad, i)).ok, false, 'tampered revealed scalar fails');
    ok('tampered disclosed attribute rejected');
    await assert.rejects(ao.proveAuth({ ...i, revealedIdx: [0] }, wallet), /must stay hidden/);
    ok('proveAuth refuses to reveal ms (index 0)');
  }

  console.log('\n=== Group 3: mix-and-match across sessions REJECTED ===');
  {
    const V = issue(), A = issue();
    const iv = loginInput(V, dh), ia = loginInput(A, dh, { ctx: iv.context });
    const pkgV = await ao.proveAuth(iv, wallet);
    const pkgA = await ao.proveAuth(ia, wallet);
    // Attacker splices its own D-link + Groth16 (own ms, D, P, Nf) onto the victim's Leg A.
    const spliced: ao.AuthPackage = { ...pkgV, D: pkgA.D, TD: pkgA.TD, zv: pkgA.zv, A: pkgA.A, B: pkgA.B, Cp: pkgA.Cp, pseudonym: pkgA.pseudonym, nullifier: pkgA.nullifier, sessionNonce: pkgA.sessionNonce };
    assert.equal((await verify(V, spliced, iv)).ok, false, 'spliced link + Groth16 breaks the shared challenge');
    ok('victim credential + attacker D-link and Groth16 rejected (mix-and-match prevented)');
    const spliced2: ao.AuthPackage = { ...pkgA, legA: pkgV.legA };
    assert.equal((await verify(A, spliced2, ia)).ok, false, 'spliced Leg A rejected');
    assert.equal((await verify(V, spliced2, ia)).ok, false, 'spliced Leg A rejected under the victim key too');
    ok('attacker package + victim Leg A rejected');
  }

  console.log('\n=== Group 4: public-value tamper REJECTED ===');
  {
    const X = issue();
    const i = loginInput(X, dh);
    const pkg = await ao.proveAuth(i, wallet);
    for (const k of ['pseudonym', 'nullifier', 'sessionNonce'] as const) {
      const bad = { ...pkg, [k]: bbs.ser.scalarToHex(bbs.curve.fAdd(bbs.ser.scalarFromHex(pkg[k]), 1n)) };
      assert.equal((await verify(X, bad, i)).reason, 'legA', `altered ${k} changes the challenge → fail`);
    }
    ok('tampering a challenge-bound public value (P, Nf, sessionNonce) is rejected');
  }

  console.log('\n=== Group 5: D-link consistency ===');
  {
    const X = issue();
    const i = loginInput(X, dh);
    const pkg = await ao.proveAuth(i, wallet);
    assert.equal((await verify(X, pkg, i)).ok, true, 'baseline ok');
    // z_v is not in the transcript, so only the D-link equation sees it.
    assert.equal((await verify(X, { ...pkg, zv: (pkg.zv + 1n) % Q }, i)).reason, 'link-D');
    ok('a changed z_v is caught by the D-link equation alone (link-D)');
    // D and T_D are in the transcript: changing them changes c (Leg A fails first).
    const other = await ao.proveAuth(loginInput(X, dh), wallet);
    assert.equal((await verify(X, { ...pkg, D: other.D }, i)).reason, 'legA');
    assert.equal((await verify(X, { ...pkg, TD: other.TD }, i)).reason, 'legA');
    ok('a changed D or T_D changes c → Leg A fails');
    // A transcript-consistent D for another ms (test adversary): the link itself rejects.
    const Z = issue();
    const iz = loginInput(X, dh, { msCircuit: Z.ms });
    const r = await verify(X, (await adversary.prove(iz, wallet, { msInLink: Z.ms, msInCircuit: Z.ms })).pkg, iz);
    assert.equal(r.reason, 'link-D');
    ok('D committing to another ms than the credential (consistent transcript, matching circuit) → link-D');
    // The verifier's key is required; it fails closed.
    for (const k of [undefined, { ...key, delta1: undefined }, { ...key, ICms: undefined }, { ...key, pinD1: 42 }]) {
      assert.equal((await ao.verifyLogin(X.issuerPk, pkg, expectation(i), k as any)).reason, 'key');
    }
    ok('verifyLogin without a (complete) key fails closed (key)');
    // The public equation, recomputed by the test: ŝ_ms·IC_ms + z_v·δ1 = T_D + c·D.
    const c = ao.fiatShamirChallenge(X.issuerPk, pkg, i.context, key);
    const lhs = gc.mulG1(key.ICms, pkg.legA.mHat[0]).add(gc.mulG1(key.delta1, pkg.zv));
    assert.ok(lhs.equals((pkg.TD as unknown as gc.G1Point).add(gc.mulG1(pkg.D as unknown as gc.G1Point, c))));
    ok('the D-link equation holds for an honest package, recomputed from public values');
  }

  console.log('\n=== Group 6: D and C\' open to the same ms ===');
  {
    const X = issue();
    const i = loginInput(X, dh);
    const v = bbs.randScalar();
    const out = await adversary.prove(i, wallet, { v, alsoWithC: true }); // hook-free except a known v
    assert.equal((await verify(X, out.pkg, i)).ok, true, 'a login with a known v verifies');
    assert.ok((out.pkg.D as unknown as gc.G1Point).equals(gc.mulG1(key.ICms, X.ms).add(gc.mulG1(key.delta1, v))), 'D = ms·IC_ms + v·δ1');
    assert.ok((out.pkgWithC!.Cp as unknown as gc.G1Point).subtract(out.pkg.Cp as unknown as gc.G1Point).equals(gc.mulG1(G1.BASE, v)), 'C − C\' = v·G1');
    assert.equal((await verify(X, out.pkgWithC!, i)).reason, 'groth16', 'C instead of C\' fails');
    ok('D = ms·IC_ms + v·δ1 and C − C\' = v·G1 for the same v; sending C instead of C\' fails (groth16)');
    const pubs = ao.revealedPublics(X.issuerPk, out.pkg, i.context, key);
    assert.deepEqual(pubs.map(hex), [out.pkg.pseudonym, out.pkg.nullifier, hex(ao.snarkChallenge(X.issuerPk, out.pkg, i.context, key)), out.pkg.domainHash, out.pkg.sessionNonce]);
    assert.equal(pubs.length, gc.N_REVEALED_PUBLICS);
    assert.deepEqual([...ao.PUBLIC_SIGNAL_ORDER], ['pseudonym', 'nullifier', 'challenge', 'domainHash', 'sessionNonce', 'masterSecret']);
    assert.equal(ao.IDX_MS, 5);
    ok('the verifier rebuilds exactly five publics [P, Nf, ch, dh, nonce]; masterSecret (index 5) is committed in D');
  }

  console.log('\n────── The key is verifier policy ──────\n');
  {
    const X = issue();
    const i = loginInput(X, dh);
    const pkg = await ao.proveAuth(i, wallet);
    assert.equal((await verify(X, pkg, i)).ok, true);
    // A key that differs only in its pin: the transcript starts with the pin, so c changes.
    assert.equal((await verify(X, pkg, i, { ...key, pinD1: 'f'.repeat(64) })).reason, 'legA');
    // A key with another δ1 (as if taken on trust): the link fails.
    const d1 = gc.mulG1(G1.BASE, bbs.randScalar());
    assert.equal((await verify(X, pkg, i, { ...key, delta1: d1 })).reason, 'link-D');
    ok('a proof verifies only under the pinned key it was made for (another pin → legA, another δ1 → link-D)');
  }

  console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
  process.exit(0);
}

main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
