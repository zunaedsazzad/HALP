/**
 * A1 regression (2026-12-26): Groth16 with ms as a COMMITTED public input, linked to Leg A by one
 * shared Schnorr response (groth16-committed.ts, auth-orchestrator.ts). Ported from
 * scratch/leg-c-checks/check3-delta1.mjs and check4-rejects.mjs, and scratch/leg-c-decision/tests-a1.mjs,
 * onto the real SDK and the real dev keys.
 *
 *   1. honest logins (controls), incl. a full-size ms and a secret stored under the old 128-bit rule
 *   2. δ1: two readers agree; the vk-with-δ1 pin VK_SHA256_D1; every wrong δ1 is refused by the pin
 *      AND by the point/pairing checks alone; γ2 ≠ generator and IC_ms = 0 refused; a zkey with
 *      another δ1 is refused by the wallet; positive control: a verifier that takes δ1' = IC_ms on
 *      trust accepts a ban-evasion forgery, the pinned key refuses it
 *   3. a different ms in D than in the credential, or in the circuit than in D (incl. the old
 *      Jubjub alias ms + ℓ_J); positive controls that the attack would buy a new nullifier
 *   4. changed Nf, P, domainHash, sessionNonce (on the wire, and proven by the circuit)
 *   5. D, (T_D, z_v), C', the Groth16 proof or Leg A spliced from another login / user / domain
 *   6. replay under a new challenge; C sent instead of C'; Leg A over a forged signature
 *   7. tampered proving key (L entry of ms + const): positive control (without the self-check one
 *      holder carries the same tag at two domains) and the pinned prover refuses it
 *
 * Every attack must be REJECTED. Run (needs `npm run build` and circuits/build/*):
 *   node test/committed-groth16.test.mjs
 */
import { writeFileSync, mkdtempSync, rmSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';
import {
  ao, gc, bbs, vkpin, snarkjs, PoseidonHash, FieldOperations, Q, PATHS, PIN_D1, mem, readJson, readPin, openWallet, verifierKey,
  issue, newContext, loginInput, expectation, verifyWire, adversary, zkeySection, wireOf, toHex, hexToBig, modq, quiet, require,
} from './lib/a1-fixtures.mjs';

const { bls12_381: bls } = require('@noble/curves/bls12-381.js');
const G1 = bls.G1.Point, G2 = bls.G2.Point;
const { Fp, Fp12 } = bls.fields;
const L_J = 0xe7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n; // the old Jubjub order (alias case)

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const rej = (r) => r && r.ok === false;

await PoseidonHash.init();
const wallet = await openWallet();
const key = verifierKey();
const dh = await PoseidonHash.domainHashAsync('bank.example');
const shopDh = await PoseidonHash.domainHashAsync('shop.example');
const V = (pk, wire, e, k = key) => verifyWire(pk, wire, e, k);
const splice = (w, from, ks) => { const o = { ...w }; for (const k of ks) o[k] = from[k]; return o; };
const adv = (input, h) => adversary.prove(input, wallet, h);

// ── 1. honest logins ─────────────────────────────────────────────────────────
console.log('\n=== honest logins (controls) ===');
const X = issue(), Y = issue(), Z = issue();
const ia = loginInput(X, dh), ib = loginInput(Y, dh), ia2 = loginInput(X, dh), ia3 = loginInput(X, shopDh);
const a = { wire: JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(ia, wallet)))) };
const b = { wire: JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(ib, wallet)))) };
const a2 = { wire: JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(ia2, wallet)))) };
const a3 = { wire: JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(ia3, wallet)))) };
{
  const rs = [await V(X.issuerPk, a.wire, expectation(ia)), await V(Y.issuerPk, b.wire, expectation(ib)), await V(X.issuerPk, a2.wire, expectation(ia2)), await V(X.issuerPk, a3.wire, expectation(ia3))];
  assert.ok(rs.every((r) => r.ok), rs.map((r) => r.reason ?? 'ok').join(', '));
  assert.equal(rs[0].nullifier, toHex(PoseidonHash.deriveNullifier(X.ms, dh)), 'the verifier returns the nullifier of the verified package');
  ok('X, Y, X again, X at another domain: all accepted; verifyLogin returns the package nullifier');
  const sr = loginInput(X, dh, { ctx: newContext('self-revoke') });
  assert.equal((await V(X.issuerPk, JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(sr, wallet)))), expectation(sr))).ok, true);
  ok('a self-revoke-purpose proof is accepted under a self-revoke challenge');
  let big = 0n; while (big < 1n << 254n) big = FieldOperations.randomMasterSecret();
  const W = issue(big), iw = loginInput(W, dh);
  assert.equal((await V(W.issuerPk, JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(iw, wallet)))), expectation(iw))).ok, true);
  ok('a holder with a full-size ms (≥ 2^254, < q) is accepted — no range check, no Num2Bits');
  const O = issue(BigInt('0x' + Buffer.from(require('crypto').randomBytes(16)).toString('hex'))), io = loginInput(O, dh);
  assert.ok(O.ms < 1n << 128n);
  assert.equal((await V(O.issuerPk, JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(io, wallet)))), expectation(io))).ok, true);
  ok('a holder whose secret was minted under the old 128-bit rule (ms < 2^128) is accepted');
}
{
  // control for the test-only adversary: WITHOUT hooks its login verifies (it has not drifted from proveAuth)
  const i = loginInput(X, dh);
  const h = await adv(i);
  assert.equal((await V(X.issuerPk, h.wire, expectation(i))).ok, true, 'hook-free adversary login verifies');
  assert.deepEqual(Object.keys(h.wire).sort(), Object.keys(a.wire).sort());
  ok('control: the test adversary with no hooks produces a valid login with the same wire fields as proveAuth');
}

// ── 2. δ1 ────────────────────────────────────────────────────────────────────
console.log('\n=== δ1: exported, validated, pinned ===');
const vk = readJson(PATHS.vk);
const zkeyData = mem(PATHS.zkey).data;
const d1 = G1.fromAffine(vkpin.readZkeyDeltas(zkeyData).delta1);
{
  assert.equal('vk_delta_1' in vk, false, 'snarkjs verification_key.json has no δ1');
  const s = await gc.delta1ViaSnarkjs(mem(PATHS.zkey));
  const h = vkpin.readZkeyDeltas(zkeyData).delta1;
  assert.ok(s.x === h.x && s.y === h.y);
  ok('δ1 is not in verification_key.json; vk-pin.readZkeyDeltas and snarkjs zkey export json read the same δ1');
  const { x, y } = d1.toAffine();
  assert.ok(Fp.eql(Fp.sqr(y), Fp.add(Fp.mul(Fp.sqr(x), x), 4n)), 'δ1 on E(Fp): y² = x³ + 4');
  d1.assertValidity();
  assert.ok(!d1.is0());
  assert.ok(Fp12.eql(bls.pairing(d1, G2.BASE), bls.pairing(G1.BASE, gc.g2FromSnark(vk.vk_delta_2))));
  ok('δ1 is on the curve (by hand), in the order-q subgroup, not the identity, and e(δ1, g2) = e(g1, δ2)');
  const vkD1 = readJson(PATHS.vkD1);
  assert.equal(vkpin.vkHash(vk), readPin(PATHS.pin), 'VK_SHA256 = vkHash(vk) (no δ1 input)');
  assert.equal(vkpin.vkHash(vkD1), PIN_D1, 'VK_SHA256_D1 = vkHash(vk with δ1)');
  assert.deepEqual(vkD1, gc.vkWithDelta1(vk, d1.toAffine()));
  assert.notEqual(vkpin.vkHash(gc.vkWithDelta1(vk, d1.add(G1.BASE).toAffine())), PIN_D1);
  for (const f of ['wallet-sdk/circuits/verification_key_with_delta1.sha256', 'verifier-service/circuits/verification_key_with_delta1.sha256']) {
    assert.equal(readPin(join(PATHS.vkD1, '../../..', f)), PIN_D1, f);
  }
  assert.equal(readJson(join(PATHS.vkD1, '../setup-provenance.json')).pins.VK_SHA256_D1, PIN_D1, 'provenance records VK_SHA256_D1');
  ok('verification_key_with_delta1.json = vk + δ1, VK_SHA256_D1 covers δ1 (changing δ1 changes it); published in build, wallet-sdk, verifier-service and the provenance');
}
console.log('\n=== a wrong δ1, γ2 or IC_ms is refused at the website ===');
{
  const ICms = gc.g1FromSnark(vk.IC[6]);
  let nonSub;
  for (let x = 1n; !nonSub; x++) {
    const r = Fp.add(Fp.mul(Fp.sqr(x), x), 4n);
    let y; try { y = Fp.sqrt(r); } catch { continue; }
    if (Fp.eql(Fp.sqr(y), r)) { try { G1.fromAffine({ x, y }).assertValidity(); } catch { nonSub = { x, y }; } }
  }
  { const Pn = G1.fromAffine(nonSub); assert.ok(!Pn.multiplyUnsafe(Q - 1n).add(Pn).is0() && G1.BASE.multiplyUnsafe(Q - 1n).add(G1.BASE).is0(), 'test point outside the subgroup; control q·g1 = 0'); }
  const { x: dx, y: dy } = d1.toAffine();
  const other = G1.BASE.multiply(FieldOperations.randomScalar()); // another setup's δ1 is such a point
  const wrong = [
    ['δ1 + g1', d1.add(G1.BASE).toAffine()], ['2·δ1', d1.double().toAffine()], ['−δ1', d1.negate().toAffine()], ['g1', G1.BASE.toAffine()],
    ['IC_ms', ICms.toAffine()], ['another setup\'s δ1 (random subgroup point)', other.toAffine()],
    ['identity (0,0)', { x: 0n, y: 0n }], ['off the curve (x, y+1)', { x: dx, y: Fp.add(dy, 1n) }], ['on E(Fp) outside the order-q subgroup', nonSub],
  ];
  for (const [n, P] of wrong) {
    const file = { ...vk, vk_delta_1: [P.x.toString(), P.y.toString(), '1'] };
    assert.throws(() => gc.loadVerifierKey(file, PIN_D1), vkpin.VkPinError, `${n}: the pin refuses`);
    assert.throws(() => gc.loadVerifierKey(file, vkpin.vkHash(file)), gc.CommittedKeyError, `${n}: the checks alone refuse (pin of the bad file itself)`);
  }
  ok(`${wrong.length} wrong δ1 (δ1+g1, 2δ1, −δ1, g1, IC_ms, another setup's, identity, off-curve, outside the subgroup): refused by the VK_SHA256_D1 pin AND by the point/pairing checks alone`);
  gc.loadVerifierKey(readJson(PATHS.vkD1), PIN_D1);
  ok('control: the true δ1 passes both');
  const g2bad = { ...readJson(PATHS.vkD1), vk_gamma_2: gc.g2ToSnark(G2.BASE.double()) };
  assert.throws(() => gc.loadVerifierKey(g2bad, vkpin.vkHash(g2bad)), /γ2 is not the G2 generator/);
  const icZero = readJson(PATHS.vkD1); icZero.IC[6] = ['0', '1', '0'];
  assert.throws(() => gc.loadVerifierKey(icZero, vkpin.vkHash(icZero)), /IC_ms is the identity/);
  const fivePub = { ...readJson(PATHS.vkD1), nPublic: 5 }; fivePub.IC = fivePub.IC.slice(0, 6);
  assert.throws(() => gc.loadVerifierKey(fivePub, vkpin.vkHash(fivePub)), /6 public inputs/);
  ok('γ2 ≠ G2 generator, IC_ms = identity, a 5-input key → refused (even under their own pin)');
}
console.log('\n=== a zkey with another δ1 is refused by the wallet ===');
{
  const o = vkpin.readZkeyDeltas(zkeyData).offsets.delta1;
  const other = G1.BASE.multiply(FieldOperations.randomScalar()).toAffine();
  const MONT = (1n << 384n) % Fp.ORDER;
  const enc = (x) => { let v = (x * MONT) % Fp.ORDER; const out = new Uint8Array(48); for (let i = 0; i < 48; i++) { out[i] = Number(v & 0xffn); v >>= 8n; } return out; };
  const swapped = { type: 'mem', data: new Uint8Array(zkeyData) };
  swapped.data.set(enc(other.x), o); swapped.data.set(enc(other.y), o + 48);
  await vkpin.assertZkeyPinned(swapped, readPin(PATHS.pin));
  assert.throws(() => vkpin.assertZkeyWellFormed(swapped), vkpin.VkPinError);
  assert.throws(() => vkpin.assertVkPinned(gc.vkWithDelta1(vk, vkpin.readZkeyDeltas(swapped.data).delta1), PIN_D1), vkpin.VkPinError);
  await assert.rejects(gc.openCommittedProver(swapped, mem(PATHS.wasm), PIN_D1), vkpin.VkPinError);
  ok('zkey with another δ1: VK_SHA256 still passes (it does not cover δ1); assertZkeyWellFormed, VK_SHA256_D1 and openCommittedProver refuse');
  await assert.rejects(gc.openCommittedProver(mem(PATHS.zkey), mem(PATHS.wasm), 'f'.repeat(64)), vkpin.VkPinError);
  await assert.rejects(gc.openCommittedProver(mem(PATHS.zkey), mem(PATHS.wasm), readPin(PATHS.pin)), vkpin.VkPinError);
  ok('the real zkey under another pin, or under VK_SHA256 instead of VK_SHA256_D1 → refused');
}
console.log('\n=== why δ1 is pinned: a website that takes δ1 on trust accepts a ban-evasion forgery ===');
{
  const msp = FieldOperations.randomMasterSecret(); // fresh ms' → fresh Nf' in this domain
  const ctx = newContext(), nonce = FieldOperations.randomScalar();
  const nymP = PoseidonHash.hash3(msp, nonce, dh), nfP = PoseidonHash.deriveNullifier(msp, dh);
  const forged = await adversary.forgeDelta1EqICms(X, ctx, dh, nonce, msp, nymP, nfP, wallet);
  const onTrust = { ...key, delta1: key.ICms };
  const rBad = await V(X.issuerPk, forged.wire, { ...ctx, domainHash: dh }, onTrust);
  const rGood = await V(X.issuerPk, forged.wire, { ...ctx, domainHash: dh });
  assert.equal(rBad.ok, true, `positive control: ${rBad.reason}`);
  assert.equal(rGood.ok, false);
  assert.notEqual(forged.wire.nullifier, toHex(PoseidonHash.deriveNullifier(X.ms, dh)));
  ok(`positive control: with δ1' = IC_ms on trust, X's credential + a proof for a fresh ms' (new nullifier) IS accepted; the pinned key rejects it (${rGood.reason})`);
}

// ── 3. a different ms ────────────────────────────────────────────────────────
console.log('\n=== a different ms in D than in the credential, or in the circuit than in D ===');
{
  const msp = Z.ms; // a value the attacker knows (the ms of another credential it holds)
  const i1 = loginInput(X, dh, { msCircuit: msp });
  const r1 = await V(X.issuerPk, (await adv(i1, { msInCircuit: msp, msInLink: msp })).wire, expectation(i1));
  assert.equal(r1.reason, 'link-D');
  const i2 = loginInput(X, dh);
  const r2 = await V(X.issuerPk, (await adv(i2, { msInLink: msp })).wire, expectation(i2));
  assert.ok(rej(r2), r2.reason);
  assert.notEqual(i1.nullifier, ia.nullifier, 'control: ms\' really gives another nullifier');
  ok(`D and circuit on ms' (fresh Nf'), credential on ms_X → link-D; D on ms', circuit and credential on ms_X → ${r2.reason}; control: ms' gives a new Nf`);
  const i3 = loginInput(X, dh, { msCircuit: msp });
  const r3 = await V(X.issuerPk, (await adv(i3, { msInCircuit: msp })).wire, expectation(i3));
  assert.equal(r3.reason, 'groth16');
  ok('circuit on ms\' (matching P\', Nf\'), D and credential on ms_X → groth16');
  const al = modq(X.ms + L_J);
  const i4 = loginInput(X, dh, { msCircuit: al });
  const r4 = await V(X.issuerPk, (await adv(i4, { msInCircuit: al })).wire, expectation(i4));
  assert.equal(r4.reason, 'groth16');
  const i5 = loginInput(X, dh, { msCircuit: al });
  const r5 = await V(X.issuerPk, (await adv(i5, { msInCircuit: al, msInLink: al })).wire, expectation(i5));
  assert.equal(r5.reason, 'link-D');
  assert.equal(PoseidonHash.deriveNullifier(modq(X.ms + Q), dh), PoseidonHash.deriveNullifier(X.ms, dh), 'ms + q is the same field element');
  assert.notEqual(i4.nullifier, ia.nullifier, 'ms + ℓ_J gives a new nullifier (the payoff)');
  ok('the old Jubjub alias ms + ℓ_J: in the circuit only → groth16; in the circuit and D → link-D; ms + q is the same element everywhere (no alias)');
}

// ── 4. changed public values ─────────────────────────────────────────────────
console.log('\n=== a changed Nf, P, domainHash or sessionNonce ===');
for (const k of ['nullifier', 'pseudonym', 'domainHash', 'sessionNonce']) {
  const r = await V(X.issuerPk, { ...a.wire, [k]: toHex(modq(hexToBig(a.wire[k]) + 1n)) }, expectation(ia));
  assert.ok(rej(r), `${k}: ${r.reason}`);
}
ok('nullifier, pseudonym, domainHash or sessionNonce changed on the wire after the wallet signed → rejected');
{
  // Leg A and the D-link honest over a transcript with the CHANGED value; the Groth16 proof for the
  // true value (all an attacker can prove). Only the circuit can catch these.
  const dFake = modq(dh + 1n);
  const cases = [
    ['nullifier', (i) => ({ nullifier: modq(i.nullifier + 1n) }), (i) => ({ nullifier: i.nullifier })],
    ['pseudonym', (i) => ({ pseudonym: modq(i.pseudonym + 1n) }), (i) => ({ pseudonym: i.pseudonym })],
    ['domainHash', () => ({}), (i) => ({ domainHash: dFake, nullifier: PoseidonHash.deriveNullifier(X.ms, dFake), pseudonym: PoseidonHash.hash3(X.ms, i.sessionNonce, dFake) })],
  ];
  for (const [n, wireSide, circuitSide] of cases) {
    const i0 = loginInput(X, dh);
    const r = await V(X.issuerPk, (await adv({ ...i0, ...wireSide(i0) }, { circuit: circuitSide(i0) })).wire, expectation(i0));
    assert.equal(r.reason, 'groth16', n);
  }
  const i0 = loginInput(X, dh);
  const n2 = modq(i0.sessionNonce + 1n);
  const r = await V(X.issuerPk, (await adv({ ...i0, sessionNonce: n2, pseudonym: PoseidonHash.hash3(X.ms, n2, dh) }, { circuit: { sessionNonce: i0.sessionNonce, pseudonym: i0.pseudonym } })).wire, expectation(i0));
  assert.equal(r.reason, 'groth16');
  const ich = loginInput(X, dh);
  const rch = await V(X.issuerPk, (await adv(ich, { circuit: { challenge: 7n } })).wire, expectation(ich));
  assert.equal(rch.reason, 'groth16');
  ok('transcript says changed Nf / P / domainHash / sessionNonce (or the circuit proves another challenge), circuit proves the true one → groth16');
}

// ── 5. splices ───────────────────────────────────────────────────────────────
console.log('\n=== D, C\' or the Schnorr proof taken from another login or another user ===');
for (const [from, label] of [[b.wire, 'another user (Y)'], [a2.wire, 'the same user\'s other login'], [a3.wire, 'the same user\'s login at another domain']]) {
  const out = [];
  for (const ks of [['D'], ['TD', 'zv'], ['D', 'TD', 'zv'], ['Cp'], ['A', 'B', 'Cp'], ['D', 'TD', 'zv', 'A', 'B', 'Cp'], ['legA', 'D', 'TD', 'zv'], ['legA']]) {
    out.push([ks.join('+'), await V(X.issuerPk, splice(a.wire, from, ks), expectation(ia))]);
  }
  assert.ok(out.every(([, r]) => rej(r)), out.map(([k, r]) => `${k}:${r.reason}`).join(' '));
  ok(`from ${label}: D | T_D,z_v | D+T_D+z_v | C' | A,B,C' | link+Groth16 | Leg A+link | Leg A → all rejected (${[...new Set(out.map(([, r]) => r.reason))].join(', ')})`);
}

// ── 6. replay, C instead of C', forged signature ─────────────────────────────
console.log('\n=== replay, C instead of C\', forged signature ===');
{
  const n = newContext();
  const r1 = await V(X.issuerPk, a.wire, { ...expectation(ia), challenge: n.challenge });
  const r2 = await V(X.issuerPk, { ...a.wire, challengeId: n.challengeId }, { ...n, domainHash: dh });
  const r3 = await V(X.issuerPk, a.wire, { ...n, domainHash: dh });
  assert.ok(rej(r1) && rej(r2) && rej(r3), `${r1.reason}, ${r2.reason}, ${r3.reason}`);
  assert.equal((await V(X.issuerPk, a.wire, expectation(ia))).ok, true, 'control');
  ok(`captured login under a new challenge value / relabelled to a new record / as captured → ${r1.reason}, ${r2.reason}, ${r3.reason}`);
  const i0 = loginInput(X, dh);
  const out = await adv(i0, { alsoWithC: true });
  const rGood = await V(X.issuerPk, out.wire, expectation(i0));
  const rC = await V(X.issuerPk, out.wireWithC, expectation(i0));
  const diff = Object.keys(out.wire).filter((k) => JSON.stringify(out.wire[k]) !== JSON.stringify(out.wireWithC[k]));
  assert.ok(rGood.ok && rC.reason === 'groth16' && diff.join() === 'Cp', `${rGood.reason}, ${rC.reason}, ${diff}`);
  const i1 = loginInput(X, dh);
  assert.equal((await V(X.issuerPk, (await adv(i1, { sendC: true })).wire, expectation(i1))).reason, 'groth16');
  ok('C instead of C\': the same proof with C\' is accepted, with C rejected (groth16); the two differ only in Cp');
  const fake = { ...X, sig: { ...X.sig, A: X.sig.A.add(G1.BASE) } };
  const f = loginInput(fake, dh);
  assert.equal((await V(X.issuerPk, (await adv(f)).wire, expectation(f))).reason, 'legA');
  ok('Leg A over a forged signature (A + g1) → legA');
}

// ── 7. tampered proving key ──────────────────────────────────────────────────
console.log('\n=== tampered proving key: the G-15 self-check ===');
{
  const WIRE = wireOf('main.nullifierHasher.pEx.ark[0].out[1]'); // = ms + constant, a function of ms alone
  const ENTRY = WIRE - (vk.nPublic + 1);                          // L (section 8) holds one point per private wire
  const sec = zkeySection(zkeyData, 8);
  const tagKey = { type: 'mem', data: new Uint8Array(zkeyData) };
  tagKey.data.copyWithin(sec.off + ENTRY * 96, sec.off + (ENTRY + 1) * 96, sec.off + (ENTRY + 2) * 96);
  await vkpin.assertZkeyPinned(tagKey, readPin(PATHS.pin));
  vkpin.assertZkeyWellFormed(tagKey);
  const curve = await snarkjs.curves.getCurveFromName('bls12381');
  const raw = { prove: async (w) => ({ ...(await snarkjs.groth16.prove(tagKey, w)), proveMs: 0, selfVerifyMs: 0 }) };
  const f1 = (p) => curve.G1.fromObject(p.map(BigInt)), f2 = (p) => curve.G2.fromObject(p.map((c) => c.map(BigInt)));
  const n1 = (P) => f1(gc.g1ToSnark(P)), n2 = (P) => f2(gc.g2ToSnark(P));
  /** e(C',δ2)·e(α,β)·e(vk_x + D, γ) / e(A,B): 1 for a valid proof, a static tag of ms for this key. */
  async function tagOf(X0, dh0) {
    const i = loginInput(X0, dh0);
    const { pkg } = await adv(i, { prover: raw });
    const pubs = ao.revealedPublics(X0.issuerPk, pkg, i.context, key);
    let vkx = f1(vk.IC[0]);
    pubs.forEach((x, k) => { vkx = curve.G1.add(vkx, curve.G1.timesScalar(f1(vk.IC[k + 1]), x)); });
    vkx = curve.G1.add(vkx, n1(pkg.D));
    const num = curve.Gt.mul(curve.Gt.mul(curve.pairing(n1(pkg.Cp), f2(vk.vk_delta_2)), curve.pairing(f1(vk.vk_alpha_1), f2(vk.vk_beta_2))), curve.pairing(vkx, f2(vk.vk_gamma_2)));
    return curve.Gt.div(num, curve.pairing(n1(pkg.A), n2(pkg.B)));
  }
  const tX1 = await tagOf(X, dh), tX2 = await tagOf(X, shopDh), tY = await tagOf(Y, dh);
  assert.ok(curve.Gt.eq(tX1, tX2) && !curve.Gt.eq(tX1, tY) && !curve.Gt.eq(tX1, curve.Gt.one));
  ok(`positive control: L entry of wire ${WIRE} (ms + const) swapped; pin and δ checks pass; WITHOUT the self-check one holder carries the same tag at two domains, another holder a different one`);
  const tagged = { ...wallet, prover: await vkpin.openPinnedProver(tagKey, readPin(PATHS.pin)) };
  await assert.rejects(ao.proveAuth(loginInput(X, dh), tagged), vkpin.VkPinError);
  ok('proveAuth with the pinned prover on the tampered key refuses (VkPinError), nothing returned');
}

console.log(`\n${passed} passed`);
process.exit(0);
