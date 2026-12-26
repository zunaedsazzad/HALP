// Attack tests for Option A1 (Leg C removed, ms as a committed public input).
// Each case: the attack must be REJECTED, and a positive control shows the check can fail /
// the honest case passes. Prints only names, booleans and reasons — never ms, v or a nonce.
// Run from wallet-sdk/:  node ../scratch/leg-c-decision/tests-a1.mjs
import { writeFileSync } from 'fs';
import { resolve } from 'path';
import {
  HERE, snarkjs, bbs, vkpin, PoseidonHash, Q, G1, G2, bls, issue, initPoseidon, newContext, hex64, mem, readJson, readPin, A1, randQ, g1FromSnark,
} from './lib/common.mjs';
import { openA1Prover, proveA1, verifyA1, a1VerifierKey, groth16VerifyCommitted, A1KeyError, mul, binarySizeA1 } from './lib/a1.mjs';
import { searchSecret } from './lib/search.mjs';

const { domainHash } = await initPoseidon();
const env = await openA1Prover();
const curve = await snarkjs.curves.getCurveFromName('bls12381');
const vk = env.key.vk;
const results = [];
const rec = (name, pass, detail = '') => { results.push({ name, pass, detail }); console.log(`  ${pass ? '✓' : '✗'} ${name}${detail ? '  — ' + detail : ''}`); };

function inputFor(c0, dh = domainHash, ctx = newContext()) {
  const sessionNonce = bbs.randScalar() % Q;
  return { ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash: dh, sessionNonce,
    pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, dh), nullifier: PoseidonHash.deriveNullifier(c0.ms, dh) };
}
const exp = (ctx, dh = domainHash) => ({ ...ctx, domainHash: dh });
const V = (pk, wire, e, key = env.key) => verifyA1(pk, wire, e, key, curve);

console.log('\n=== A1: honest logins (controls) ===');
const X = issue(), Y = issue();
const ia = inputFor(X), ib = inputFor(Y);
const a = await proveA1(env, ia), b = await proveA1(env, ib);
const ra = await V(X.pk, a.wire, exp(ia.ctx)), rb = await V(Y.pk, b.wire, exp(ib.ctx));
rec('control: honest A1 logins verify', ra.ok && rb.ok, `${ra.reason ?? 'ok'}/${rb.reason ?? 'ok'}`);
const sz = binarySizeA1(a.wire);
rec('binary login size = 1,136 B (legA 656 + Groth16 192 + D,T_D,z_v 128 + 5 publics 160)', sz.total === 1136, `${sz.total} B`);

console.log('\n=== existing e2e cases that apply ===');
const splice = (w, k, from) => ({ ...w, [k]: from[k] });
{
  const r = await V(X.pk, splice(a.wire, 'legA', b.wire), exp(ia.ctx));
  rec('spliceLegA (Leg A from another holder\'s login)', !r.ok, r.reason);
}
{
  const r = await V(X.pk, { ...a.wire, pseudonym: b.wire.pseudonym }, exp(ia.ctx));
  rec('publicValueTamper (P from another login)', !r.ok, r.reason);
}
{
  const other = await PoseidonHash.domainHashAsync('other-party.example.org');
  const r = await V(X.pk, a.wire, exp(ia.ctx, other));
  rec('wrongDomainRejected (honest proof shown to another domain)', !r.ok, r.reason);
}
{
  // G-11 forgery: the circuit gets d_fake (fresh Nf), the wire claims the real domain → Groth16 fails.
  const dFake = (domainHash + 1n) % Q;
  const f = inputFor(X, dFake);
  const fw = await proveA1(env, { ...f, domainHash: dFake });
  const r1 = await V(X.pk, { ...fw.wire, domainHash: hex64(domainHash) }, exp(f.ctx));
  const r2 = await V(X.pk, fw.wire, exp(f.ctx));
  const ctl = await V(X.pk, fw.wire, exp(f.ctx, dFake)); // control: valid at the fake domain itself
  rec('forgedDomainSnarkRejected / forgedDomainTranscriptRejected', !r1.ok && !r2.ok && ctl.ok, `${r1.reason}, ${r2.reason}; control at d_fake: ${ctl.ok}`);
}
{
  const n = newContext();
  const r1 = await V(X.pk, a.wire, exp({ ...ia.ctx, challenge: n.challenge }));
  const r2 = await V(X.pk, { ...a.wire, challengeId: n.challengeId }, exp(n));
  rec('replayUnderNewChallengeRejected', !r1.ok && !r2.ok, `${r1.reason}, ${r2.reason}`);
}
{
  const r = await V(X.pk, { ...a.wire, nullifier: (BigInt('0x' + a.wire.nullifier) + Q).toString(16).padStart(64, '0') }, exp(ia.ctx));
  rec('nullifierPlusQRejected', !r.ok && r.reason === 'parse', r.reason);
}
{
  const r = await V(X.pk, a.wire, exp({ ...ia.ctx, purpose: 'self-revoke' }));
  rec('purposeMismatchRejected', !r.ok && r.reason === 'purpose', r.reason);
}
{
  const r = await V(Y.pk, a.wire, exp(ia.ctx));
  rec('wrongIssuerKeyRejected', !r.ok, r.reason);
}
{
  let zr = false, vr = false;
  try { await vkpin.openPinnedProver(env.zkey, 'f'.repeat(64)); } catch (e) { zr = e instanceof vkpin.VkPinError; }
  try { a1VerifierKey(vk, 'f'.repeat(64), env.key.delta1.toAffine()); } catch (e) { vr = e instanceof vkpin.VkPinError; }
  rec('unpinnedKeysRefused (A1 key under another VK_SHA256)', zr && vr);
}
{
  const { delta1: o1 } = vkpin.readZkeyDeltas(env.zkey.data).offsets;
  const bad = { type: 'mem', data: new Uint8Array(env.zkey.data) }; bad.data.fill(0, o1, o1 + 96);
  let pinPasses = false, refused = false;
  try { await vkpin.assertZkeyPinned(bad, env.pin); pinPasses = true; } catch {}
  try { await vkpin.openPinnedProver(bad, env.pin); } catch (e) { refused = e instanceof vkpin.VkPinError; }
  rec('malformedZkeyRefused (δ1 = identity, pin still passes)', pinPasses && refused);
}

console.log('\n=== new: a different ms in the link than in the circuit ===');
{
  const Z = issue();                                   // ms' the attacker also knows (or any fresh value)
  const msp = Z.ms;
  const base = inputFor(X);
  const nymP = PoseidonHash.hash3(msp, base.sessionNonce, domainHash), nfP = PoseidonHash.deriveNullifier(msp, domainHash);
  // (i) D and the Schnorr use X's credential ms (as Leg A must); the circuit gets ms' with P', Nf'.
  const w1 = await proveA1(env, { ...base, pseudonym: nymP, nullifier: nfP }, { msInCircuit: msp });
  const r1 = await V(X.pk, w1.wire, exp(base.ctx));
  // (ii) D commits ms' and the circuit uses ms'; the Schnorr's ms-response is Leg A's (X's ms).
  const base2 = inputFor(X);
  const w2 = await proveA1(env, { ...base2, pseudonym: PoseidonHash.hash3(msp, base2.sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(msp, domainHash) }, { msInCircuit: msp, msInLink: msp });
  const r2 = await V(X.pk, w2.wire, exp(base2.ctx));
  rec('ms in circuit ≠ ms in link (D holds the credential ms)', !r1.ok && r1.reason === 'groth16', r1.reason);
  rec('ms in D ≠ ms in Leg A (D and circuit hold ms\')', !r2.ok && r2.reason === 'link-D', r2.reason);
}

console.log('\n=== new: D, C\' or the Schnorr proof from another login ===');
for (const k of ['D', 'TD', 'zv', 'Cp', 'A', 'B']) {
  const r = await V(X.pk, splice(a.wire, k, b.wire), exp(ia.ctx));
  rec(`splice ${k} from another login`, !r.ok, r.reason);
}
{
  // same holder, two of their own logins: still rejected (the challenge differs)
  const a2 = await proveA1(env, inputFor(X));
  const res = [];
  for (const ks of [['D', 'TD', 'zv'], ['A', 'B', 'Cp'], ['D', 'TD', 'zv', 'A', 'B', 'Cp']]) {
    const w = { ...a.wire }; for (const k of ks) w[k] = a2.wire[k];
    res.push((await V(X.pk, w, exp(ia.ctx))).reason);
  }
  rec('splice the link and/or the Groth16 proof from the SAME holder\'s other login', res.every((x) => x && x !== 'ok'), res.join(', '));
}

console.log('\n=== new: changed Nf, P, domain, challenge ===');
for (const [k, val] of [['nullifier', hex64((BigInt('0x' + a.wire.nullifier) + 1n) % Q)], ['pseudonym', hex64((BigInt('0x' + a.wire.pseudonym) + 1n) % Q)], ['domainHash', hex64((domainHash + 1n) % Q)], ['sessionNonce', hex64((BigInt('0x' + a.wire.sessionNonce) + 1n) % Q)]]) {
  const r = await V(X.pk, { ...a.wire, [k]: val }, exp(ia.ctx));
  rec(`changed ${k}`, !r.ok, r.reason);
}
{
  // Legs A and the D-link computed honestly over a transcript with the CHANGED value; the Groth16
  // proof is for the true value (all an attacker can prove). Only the SNARK can catch these.
  const dFake = (domainHash + 1n) % Q;
  const cases = [['nullifier', (i) => ({ nullifier: (i.nullifier + 1n) % Q }), (i) => ({ nullifier: i.nullifier })],
                 ['pseudonym', (i) => ({ pseudonym: (i.pseudonym + 1n) % Q }), (i) => ({ pseudonym: i.pseudonym })],
                 ['domainHash (fresh Nf for d_fake, circuit at d_real)', (i) => ({ domainHash: domainHash }), (i) => ({ domainHash: dFake, nullifier: PoseidonHash.deriveNullifier(X.ms, dFake), pseudonym: PoseidonHash.hash3(X.ms, i.sessionNonce, dFake) })]];
  for (const [n, wireSide, circuitSide] of cases) {
    const i0 = inputFor(X);
    const w = await proveA1(env, { ...i0, ...wireSide(i0) }, { circuit: circuitSide(i0) });
    const r = await V(X.pk, w.wire, exp(i0.ctx));
    rec(`transcript says changed ${n}, SNARK proves the true one`, !r.ok && r.reason === 'groth16', r.reason);
  }
}
{
  const r = await V(X.pk, a.wire, exp({ ...ia.ctx, challenge: hex64((BigInt('0x' + ia.ctx.challenge) + 1n) % Q) }));
  rec('changed verifier challenge', !r.ok, r.reason);
}
{
  // a Leg A for a fake signature passes R1/R2 but not the pairing: the credential check is live
  const fake = { ...X, sig: { ...X.sig, A: X.sig.A.add(G1.BASE) } };
  const f = inputFor(fake);
  const fw = await proveA1(env, f);
  const r = await V(X.pk, fw.wire, exp(f.ctx));
  rec('Leg A over a forged signature', !r.ok && r.reason === 'legA', r.reason);
}

console.log('\n=== new: wrong δ1 at the verifier ===');
{
  const d1 = env.key.delta1;
  const bad = [['δ1 + g1', d1.add(G1.BASE)], ['IC_ms (attacker-known relation)', env.key.ICms], ['g1', G1.BASE]];
  for (const [n, P] of bad) {
    let refused = false; try { a1VerifierKey(vk, env.pin, P.toAffine()); } catch (e) { refused = e instanceof A1KeyError; }
    rec(`a1VerifierKey refuses δ1 := ${n}`, refused);
  }
  let zeroRefused = false; try { a1VerifierKey(vk, env.pin, { x: 0n, y: 0n }); } catch { zeroRefused = true; }
  rec('a1VerifierKey refuses δ1 = identity', zeroRefused);
  rec('control: a1VerifierKey accepts the true δ1 (e(δ1,g2) = e(g1,δ2))', (() => { try { a1VerifierKey(vk, env.pin, d1.toAffine()); return true; } catch { return false; } })());

  // Why the check matters: a verifier that took δ1' = IC_ms on trust accepts a MIX-AND-MATCH login:
  // X's credential, a circuit proof for a FRESH ms' (new Nf, ban evasion), no knowledge of any trapdoor.
  const keyBad = { ...env.key, delta1: env.key.ICms };
  const msp = randQ() % (1n << 128n);
  const base = inputFor(X);
  const nymP = PoseidonHash.hash3(msp, base.sessionNonce, domainHash), nfP = PoseidonHash.deriveNullifier(msp, domainHash);
  const forged = await forgeWithBadDelta1(X, base, msp, nymP, nfP);
  const rBad = await V(X.pk, forged, exp(base.ctx), keyBad);
  const rGood = await V(X.pk, forged, exp(base.ctx), env.key);
  rec('positive control: with δ1\' = IC_ms (unchecked) the mix-and-match forgery IS accepted', rBad.ok === true, rBad.reason ?? 'accepted');
  rec('the same forgery under the pinned δ1 is rejected', !rGood.ok, rGood.reason);
}

console.log('\n=== new: tampered proving key (zkey-query-tamper, A1 key) ===');
{
  // L section (8) holds one point per private wire from wire nPublic+1 = 7. Wire 11 is
  // main.n.pEx.ark[0].out[1] = ms + const: a function of ms alone (see build/halp-auth-a1.sym).
  const WIRE = 11, ENTRY = WIRE - (vk.nPublic + 1);
  const sec = zkeySection(env.zkey.data, 8);
  const tagKey = { type: 'mem', data: new Uint8Array(env.zkey.data) };
  tagKey.data.copyWithin(sec.off + ENTRY * 96, sec.off + (ENTRY + 1) * 96, sec.off + (ENTRY + 2) * 96);
  let pinPasses = false, wf = false;
  try { await vkpin.assertZkeyPinned(tagKey, env.pin); pinPasses = true; } catch {}
  try { vkpin.assertZkeyWellFormed(tagKey); wf = true; } catch {}
  // Positive control: a wallet WITHOUT the self-check would send C' carrying a static tag.
  const tags = [];
  for (const [who, dom] of [[X, 'bank.example'], [X, 'shop.example'], [Y, 'bank.example']]) {
    const dh = await PoseidonHash.domainHashAsync(dom);
    const inp = inputFor(who, dh);
    tags.push(await tagOf(inp, tagKey));
  }
  const same = curve.Gt.eq(tags[0], tags[1]), diff = !curve.Gt.eq(tags[0], tags[2]), notOne = !curve.Gt.eq(tags[0], curve.Gt.one);
  rec('positive control: tampered key, no self-check → same tag for one holder at two domains', pinPasses && wf && same && diff && notOne, `pin passes ${pinPasses}, well-formed ${wf}, same ${same}, other holder differs ${diff}`);
  let refused = false;
  try { await proveA1({ ...env, prover: await vkpin.openPinnedProver(tagKey, env.pin) }, inputFor(X)); } catch (e) { refused = e instanceof vkpin.VkPinError; }
  rec('openPinnedProver refuses the tampered A1 key (self-check), nothing returned', refused);
}

console.log('\n=== new: search for ms in the full message sent to the verifier ===');
{
  const two = await proveA1(env, inputFor(X, await PoseidonHash.domainHashAsync('shop.example')));
  const hits = searchSecret([a.wire, two.wire], X.ms, [['ms·IC_ms', mul(env.key.ICms, X.ms).toHex(true)]]);
  rec('ms not found in either message (JSON + binary, BE/LE, hex/dec/base64, ±ms, ms·IC_ms)', hits.length === 0, hits.join('; ') || 'no hit');
  // positive control: the snarkjs publicSignals array WOULD leak it
  const w = { type: 'mem' };
  const inp = inputFor(X);
  await snarkjs.wtns.calculate({ pseudonym: inp.pseudonym.toString(), nullifier: inp.nullifier.toString(), challenge: '1', domainHash: domainHash.toString(), sessionNonce: inp.sessionNonce.toString(), masterSecret: X.ms.toString() }, env.wasm, w);
  const { publicSignals } = await snarkjs.groth16.prove(env.zkey, w);
  const ctl = searchSecret([{ ...a.wire, publicSignals }], X.ms);
  rec('positive control: a message that carried snarkjs publicSignals is caught by the search', ctl.length > 0, ctl.slice(0, 2).join('; '));
  // fields equal across the holder's two logins at two domains (should be the revealed attribute only)
  const eq = Object.keys(a.wire).filter((k) => JSON.stringify(a.wire[k]) === JSON.stringify(two.wire[k]));
  rec('only fixed or revealed fields repeat across two domains', eq.every((k) => ['v', 'purpose', 'revealedScalars'].includes(k)), eq.join(', '));
}

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
writeFileSync(resolve(HERE, 'results/tests-a1.json'), JSON.stringify({ at: new Date().toISOString(), results }, null, 1));
process.exit(failed.length ? 1 : 0);

// ── helpers ──
function zkeySection(data, type) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let o = 12;
  for (let i = 0, n = dv.getUint32(8, true); i < n; i++) {
    const t = dv.getUint32(o, true), size = Number(dv.getBigUint64(o + 4, true));
    if (t === type) return { off: o + 12, size };
    o += 12 + size;
  }
  throw new Error('no section');
}

/** The verifier-side tag e(C',δ2)·e(α,β)·e(vk_x'+D,γ2)/e(A,B) of a proof made with `zkeyT` and NO self-check. */
async function tagOf(inp, zkeyT) {
  const raw = { prove: async (w) => { const r = await snarkjs.groth16.prove(zkeyT, w); return { ...r, proveMs: 0, selfVerifyMs: 0 }; } };
  const { wire } = await proveA1({ ...env, prover: raw }, inp);
  const g1 = (h) => { const p = G1.fromHex(h).toAffine(); return curve.G1.fromObject([p.x, p.y, 1n]); };
  const g2 = (h) => { const p = G2.fromHex(h).toAffine(); return curve.G2.fromObject([[p.x.c0, p.x.c1], [p.y.c0, p.y.c1], [1n, 0n]]); };
  const f1 = (a) => curve.G1.fromObject(a.map(BigInt)), f2 = (a) => curve.G2.fromObject(a.map((c) => c.map(BigInt)));
  // the verifier recomputes ch; for the tag we can take it from a fresh transcript-free path: reuse verifyA1's math
  const ch = await chOf(wire, inp);
  const pubs = [BigInt('0x' + wire.pseudonym), BigInt('0x' + wire.nullifier), ch, BigInt('0x' + wire.domainHash), BigInt('0x' + wire.sessionNonce)];
  let vkx = f1(vk.IC[0]);
  pubs.forEach((x, i) => { vkx = curve.G1.add(vkx, curve.G1.timesScalar(f1(vk.IC[i + 1]), x)); });
  vkx = curve.G1.add(vkx, g1(wire.D));
  const num = curve.Gt.mul(curve.Gt.mul(curve.pairing(g1(wire.Cp), f2(vk.vk_delta_2)), curve.pairing(f1(vk.vk_alpha_1), f2(vk.vk_beta_2))), curve.pairing(vkx, f2(vk.vk_gamma_2)));
  return curve.Gt.div(num, curve.pairing(g1(wire.A), g2(wire.B)));
}
async function chOf(wire, inp) {
  // verifyA1 recomputes ch internally; expose it by verifying under an instrumented curve is overkill —
  // recompute from the same public transcript function instead.
  const { _transcriptA1 } = await import('./lib/a1.mjs');
  const { snarkBind } = await import('./lib/common.mjs');
  const parseLeg = (await import('./lib/a1.mjs')).parseLegA(wire.legA);
  return snarkBind(_transcriptA1({ ctx: inp.ctx, issuerPk: inp.pk, domainHash: BigInt('0x' + wire.domainHash), revealed: { 1: BigInt('0x' + wire.revealedScalars[1]) },
    legAcommits: [parseLeg.Aprime, parseLeg.Abar, parseLeg.d, parseLeg.C1, parseLeg.C2], D: G1.fromHex(wire.D), TD: G1.fromHex(wire.TD),
    pseudonym: BigInt('0x' + wire.pseudonym), nullifier: BigInt('0x' + wire.nullifier), sessionNonce: BigInt('0x' + wire.sessionNonce) }));
}

/**
 * The δ1' = IC_ms forgery. Leg A for X's credential (ms_X); circuit proof for a fresh ms'. Opening of
 * D = ms'·IC_ms w.r.t. (IC_ms, δ1' = IC_ms) is (ms_X, v = ms' − ms_X), so the Schnorr link "passes"
 * with Leg A's real response, and C' = C needs no correction. Uses only public keys.
 */
async function forgeWithBadDelta1(Xc, base, msp, nymP, nfP) {
  const { _transcriptA1 } = await import('./lib/a1.mjs');
  const { challengeModQ, snarkBind, modq } = await import('./lib/common.mjs');
  const ICms = env.key.ICms;
  const aC = bbs.proveHiddenCommit(Xc.sig, Xc.scalars, [1]);
  const v = modq(msp - Xc.ms), rhoV = randQ();
  const D = mul(ICms, msp);                                   // = ms_X·IC_ms + v·δ1'
  const TD = mul(ICms, aC.rhoMs).add(mul(ICms, rhoV));
  const revealed = { 1: Xc.scalars[1] };
  const tr = _transcriptA1({ ctx: base.ctx, issuerPk: Xc.pk, domainHash, revealed, legAcommits: aC.commitments, D, TD, pseudonym: nymP, nullifier: nfP, sessionNonce: base.sessionNonce });
  const c = challengeModQ(tr), ch = snarkBind(tr);
  const aF = bbs.proveHiddenFinish(aC.state, c);
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: nymP.toString(), nullifier: nfP.toString(), challenge: ch.toString(), domainHash: domainHash.toString(), sessionNonce: base.sessionNonce.toString(), masterSecret: msp.toString() }, env.wasm, w);
  const { proof } = await snarkjs.groth16.prove(env.zkey, w);
  const p = aF.proof; const mHat = {}; for (const [k, x] of Object.entries(p.mHat)) mHat[k] = hex64(x);
  return {
    v: 'a1', challengeId: base.ctx.challengeId, purpose: base.ctx.purpose,
    legA: { Aprime: p.Aprime.toHex(true), Abar: p.Abar.toHex(true), d: p.d.toHex(true), C1: p.C1.toHex(true), C2: p.C2.toHex(true), eHat: hex64(p.eHat), r2Hat: hex64(p.r2Hat), r3Hat: hex64(p.r3Hat), sHat: hex64(p.sHat), mHat, revealedIdx: [1], L: p.L },
    D: D.toHex(true), TD: TD.toHex(true), zv: hex64(modq(rhoV + c * v)),
    A: g1FromSnark(proof.pi_a).toHex(true), B: (await import('./lib/common.mjs')).g2FromSnark(proof.pi_b).toHex(true), Cp: g1FromSnark(proof.pi_c).toHex(true),
    pseudonym: hex64(nymP), nullifier: hex64(nfP), domainHash: hex64(domainHash), sessionNonce: hex64(base.sessionNonce),
    revealedScalars: { 1: hex64(Xc.scalars[1]) },
  };
}
