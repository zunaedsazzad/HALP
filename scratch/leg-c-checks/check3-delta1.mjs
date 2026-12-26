// Check 3: can the website use δ1? Export it (two independent readers), validate it, pin it, and
// show that a wrong δ1 is refused, with a positive control showing why it matters.
// Run from wallet-sdk/:  node ../scratch/leg-c-checks/check3-delta1.mjs
import { writeFileSync, readFileSync } from 'fs';
import { resolve } from 'path';
import {
  HERE, snarkjs, bbs, vkpin, PoseidonHash, Q, G1, G2, bls, REAL, A1, mem, readJson, readPin, issue, initPoseidon, newContext, randQ, modq,
  hex64, challengeModQ, snarkBind, g1FromSnark, g2FromSnark,
} from './lib/common.mjs';
import { openA1Prover, proveA1, verifyA1, a1VerifierKey, a1KeyChecks, A1KeyError, mul, _transcriptA1 } from './lib/a1.mjs';
import { delta1ViaVkPin, delta1ViaSnarkjs, vkWithDelta1, pinWithDelta1 } from './lib/delta1.mjs';

const results = [];
const rec = (name, pass, detail = '') => { results.push({ name, pass, detail }); console.log(`  ${pass ? '✓' : '✗'} ${name}${detail ? '  — ' + detail : ''}`); };
const { Fp, Fp12 } = bls.fields;
const OTHER_ZKEY = resolve(HERE, '../leg-c-decision/build/a1_final.zkey'); // another dev setup of the same circuit

console.log('\n=== δ1 is not in verification_key.json; export it ===');
const keys = { real: { zkey: REAL.zkey, vk: readJson(REAL.vk), pin: readPin(REAL.pin) }, A1: { zkey: A1.zkey, vk: readJson(A1.vk), pin: readPin(A1.pin) } };
for (const [n, k] of Object.entries(keys)) {
  rec(`${n}: verification_key.json has no vk_delta_1`, !('vk_delta_1' in k.vk), Object.keys(k.vk).join(','));
  const data = new Uint8Array(readFileSync(k.zkey));
  const a = delta1ViaVkPin(data), b = await delta1ViaSnarkjs(mem(k.zkey));
  rec(`${n}: δ1 from vk-pin.readZkeyDeltas == δ1 from snarkjs zKey.exportJson (CLI "zkey export json")`, a.x === b.x && a.y === b.y);
  k.d1 = G1.fromAffine(a);
}

console.log('\n=== δ1 is a valid, non-zero point of the right group, and matches δ2 ===');
for (const [n, k] of Object.entries(keys)) {
  const D1 = k.d1, D2 = g2FromSnark(k.vk.vk_delta_2);
  const { x, y } = D1.toAffine();
  const onCurve = Fp.eql(Fp.sqr(y), Fp.add(Fp.mul(Fp.sqr(x), x), 4n)); // E: y² = x³ + 4 over Fp
  let subgroup = false; try { D1.assertValidity(); subgroup = true; } catch {}
  rec(`${n}: δ1 on E(Fp) (checked by hand), in the order-q subgroup (noble assertValidity), not the identity`, onCurve && subgroup && !D1.is0());
  rec(`${n}: e(δ1, g2) == e(g1, δ2)`, Fp12.eql(bls.pairing(D1, G2.BASE), bls.pairing(G1.BASE, D2)));
}
{
  const other = G1.fromAffine(delta1ViaVkPin(new Uint8Array(readFileSync(OTHER_ZKEY))));
  rec('control: the A1 key\'s δ2 does NOT pair with the δ1 of another setup of the same circuit', !Fp12.eql(bls.pairing(other, G2.BASE), bls.pairing(G1.BASE, g2FromSnark(keys.A1.vk.vk_delta_2))));
  keys.other = other;
}

console.log('\n=== VK_SHA256 does not cover δ1; the proposed pin does ===');
{
  const vk = keys.A1.vk, d1 = keys.A1.d1.toAffine();
  const vkD1 = vkWithDelta1(vk, d1), vkD1bad = vkWithDelta1(vk, keys.A1.d1.add(G1.BASE).toAffine());
  rec('VK_SHA256 = vkHash(vk) is the published pin and has no δ1 input', vkpin.vkHash(vk) === keys.A1.pin);
  rec('VK_SHA256_D1 = vkHash(vk + vk_delta_1) is the pin written by setup.mjs', pinWithDelta1(vkD1) === readPin(A1.pinD1));
  rec('changing δ1 changes VK_SHA256_D1 (and cannot change VK_SHA256)', pinWithDelta1(vkD1bad) !== pinWithDelta1(vkD1));
  // Today's pin on the PROVER side: a zkey whose δ1 bytes come from another setup still passes
  // assertZkeyPinned (VK_SHA256) — only assertZkeyWellFormed's pairing check stops it.
  const z = new Uint8Array(readFileSync(A1.zkey)), zo = new Uint8Array(readFileSync(OTHER_ZKEY));
  const o = vkpin.readZkeyDeltas(z).offsets.delta1, oo = vkpin.readZkeyDeltas(zo).offsets.delta1;
  const swapped = { type: 'mem', data: new Uint8Array(z) }; swapped.data.set(zo.subarray(oo, oo + 96), o);
  let pinPasses = false, wfRefused = false, d1PinRefused = false;
  try { await vkpin.assertZkeyPinned(swapped, keys.A1.pin); pinPasses = true; } catch {}
  try { vkpin.assertZkeyWellFormed(swapped); } catch (e) { wfRefused = e instanceof vkpin.VkPinError; }
  // the wallet's openA1Prover on that zkey (written to a temp file outside the repo)
  const tmp = resolve(process.env.LCC_TMP ?? '/tmp', 'lcc-swapped-delta1.zkey'); writeFileSync(tmp, swapped.data);
  let walletRefused = false; try { await openA1Prover({ ...A1, zkey: tmp }); } catch (e) { walletRefused = e instanceof vkpin.VkPinError; }
  try { vkpin.assertVkPinned(vkWithDelta1(await snarkjs.zKey.exportVerificationKey(swapped), delta1ViaVkPin(swapped.data)), readPin(A1.pinD1)); } catch (e) { d1PinRefused = e instanceof vkpin.VkPinError; }
  rec('zkey with another setup\'s δ1: today\'s VK_SHA256 pin PASSES (it does not cover δ1)', pinPasses);
  rec('…the existing pairing check (assertZkeyWellFormed) refuses it', wfRefused);
  rec('…the proposed VK_SHA256_D1 pin refuses it too', d1PinRefused);
  rec('…and the prototype wallet (openA1Prover) refuses to prove with it', walletRefused);
}

console.log('\n=== a wrong δ1 is refused at the website ===');
{
  const vk = keys.A1.vk, pinD1 = readPin(A1.pinD1), D1 = keys.A1.d1;
  const ICms = g1FromSnark(vk.IC[6]);
  // a point on E(Fp) outside the order-q subgroup (cofactor ≠ 1 on BLS12-381 G1)
  let nonSub; for (let x = 1n; !nonSub; x++) { const r = Fp.add(Fp.mul(Fp.sqr(x), x), 4n); let y; try { y = Fp.sqrt(r); } catch { continue; } if (Fp.eql(Fp.sqr(y), r)) { try { G1.fromAffine({ x, y }).assertValidity(); } catch { nonSub = { x, y }; } } }
  const { x: dx, y: dy } = D1.toAffine();
  { const Pn = G1.fromAffine(nonSub); rec('the test point is on E(Fp) and q·P ≠ 0 (outside the subgroup, checked without noble\'s validity check); control q·g1 = 0', Fp.eql(Fp.sqr(nonSub.y), Fp.add(Fp.mul(Fp.sqr(nonSub.x), nonSub.x), 4n)) && !Pn.multiplyUnsafe(Q - 1n).add(Pn).is0() && G1.BASE.multiplyUnsafe(Q - 1n).add(G1.BASE).is0()); }
  const wrong = [
    ['δ1 + g1', D1.add(G1.BASE).toAffine()], ['2·δ1', D1.double().toAffine()], ['−δ1', D1.negate().toAffine()], ['g1', G1.BASE.toAffine()],
    ['IC_ms (relation known to everyone)', ICms.toAffine()], ['δ1 of another setup', keys.other.toAffine()],
    ['identity (0,0)', { x: 0n, y: 0n }], ['off the curve (x, y+1)', { x: dx, y: Fp.add(dy, 1n) }], ['on E(Fp) but outside the order-q subgroup', nonSub],
  ];
  for (const [n, P] of wrong) {
    const file = { ...vk, vk_delta_1: [P.x.toString(), P.y.toString(), '1'] };
    let byPin = false, byChecks = false, why = '';
    try { a1VerifierKey(file, pinD1); } catch (e) { byPin = e instanceof vkpin.VkPinError; }
    try { a1KeyChecks(vk, P, pinD1); } catch (e) { byChecks = e instanceof A1KeyError; why = e.message.slice(0, 48); }
    rec(`δ1 := ${n}: refused by the VK_SHA256_D1 pin AND by the point/pairing checks alone`, byPin && byChecks, why);
  }
  let ok = false; try { a1VerifierKey(vkWithDelta1(vk, D1.toAffine()), pinD1); a1KeyChecks(vk, D1.toAffine(), pinD1); ok = true; } catch {}
  rec('control: the true δ1 is accepted by both', ok);
}

console.log('\n=== why: a website that takes δ1 on trust accepts a ban-evasion forgery ===');
{
  const { domainHash } = await initPoseidon();
  const env = await openA1Prover();
  const curve = await snarkjs.curves.getCurveFromName('bls12381');
  const X = issue();
  const msp = randQ() % (1n << 128n); // fresh ms' → fresh Nf' in this domain
  const ctx = newContext(), sessionNonce = bbs.randScalar() % Q;
  const nymP = PoseidonHash.hash3(msp, sessionNonce, domainHash), nfP = PoseidonHash.deriveNullifier(msp, domainHash);
  const forged = await forgeWithDelta1EqICms(env, X, ctx, sessionNonce, domainHash, msp, nymP, nfP);
  const keyOnTrust = { ...env.key, delta1: env.key.ICms }; // δ1 accepted without the pin or the pairing check
  const rBad = await verifyA1(X.pk, forged, { ...ctx, domainHash }, keyOnTrust, curve);
  const rGood = await verifyA1(X.pk, forged, { ...ctx, domainHash }, env.key, curve);
  rec('positive control: with δ1\' = IC_ms taken on trust, X\'s credential + a circuit proof for a fresh ms\' IS accepted', rBad.ok === true, rBad.reason ?? 'accepted');
  rec('the same login under the pinned, checked δ1 is rejected', rGood.ok === false, rGood.reason);
  rec('…and its nullifier differs from X\'s real one in this domain (what the forgery buys)', forged.nullifier !== hex64(PoseidonHash.deriveNullifier(X.ms, domainHash)));
}

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
writeFileSync(resolve(HERE, 'results/check3-delta1.json'), JSON.stringify({ at: new Date().toISOString(), results }, null, 1));
process.exit(failed.length ? 1 : 0);

/**
 * δ1' = IC_ms forgery (public data only). Leg A over X's credential (ms_X); circuit proof for ms'.
 * D = ms'·IC_ms opens as (ms_X, v = ms' − ms_X) in the basis (IC_ms, δ1' = IC_ms), so the shared-
 * response link "passes", and C' = C needs no correction (the true δ1 never enters).
 */
async function forgeWithDelta1EqICms(env, Xc, ctx, sessionNonce, dh, msp, nymP, nfP) {
  const ICms = env.key.ICms;
  const aC = bbs.proveHiddenCommit(Xc.sig, Xc.scalars, [1]);
  const v = modq(msp - Xc.ms), rhoV = randQ();
  const D = mul(ICms, msp);
  const TD = mul(ICms, aC.rhoMs).add(mul(ICms, rhoV));
  const revealed = { 1: Xc.scalars[1] };
  const tr = _transcriptA1({ keyPin: env.key.pinD1, ctx, issuerPk: Xc.pk, domainHash: dh, revealed, legAcommits: aC.commitments, D, TD, pseudonym: nymP, nullifier: nfP, sessionNonce });
  const c = challengeModQ(tr), ch = snarkBind(tr);
  const aF = bbs.proveHiddenFinish(aC.state, c);
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: nymP.toString(), nullifier: nfP.toString(), challenge: ch.toString(), domainHash: dh.toString(), sessionNonce: sessionNonce.toString(), masterSecret: msp.toString() }, env.wasm, w);
  const { proof } = await snarkjs.groth16.prove(env.zkey, w);
  const p = aF.proof; const mHat = {}; for (const [k, x] of Object.entries(p.mHat)) mHat[k] = hex64(x);
  return {
    v: 'a1', challengeId: ctx.challengeId, purpose: ctx.purpose,
    legA: { Aprime: p.Aprime.toHex(true), Abar: p.Abar.toHex(true), d: p.d.toHex(true), C1: p.C1.toHex(true), C2: p.C2.toHex(true), eHat: hex64(p.eHat), r2Hat: hex64(p.r2Hat), r3Hat: hex64(p.r3Hat), sHat: hex64(p.sHat), mHat, revealedIdx: [1], L: p.L },
    D: D.toHex(true), TD: TD.toHex(true), zv: hex64(modq(rhoV + c * v)),
    A: g1FromSnark(proof.pi_a).toHex(true), B: g2FromSnark(proof.pi_b).toHex(true), Cp: g1FromSnark(proof.pi_c).toHex(true),
    pseudonym: hex64(nymP), nullifier: hex64(nfP), domainHash: hex64(dh), sessionNonce: hex64(sessionNonce),
    revealedScalars: { 1: hex64(Xc.scalars[1]) },
  };
}
