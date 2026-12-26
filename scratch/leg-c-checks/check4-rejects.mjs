// Check 4: are bad logins rejected? Real Poseidon (wallet-sdk PoseidonHash + the vendored BLS12-381
// circomlib Poseidon in the circuit), real Leg A (bbs-noble proveHiddenCommit/Finish/verifyHidden),
// real pinned prover with self-check (vk-pin.openPinnedProver). Every attack must be REJECTED; each
// group has a positive control (an honest login that passes, or the attack's payoff shown to exist).
// Prints names, booleans and reasons only. Run from wallet-sdk/:
//   node ../scratch/leg-c-checks/check4-rejects.mjs
import { writeFileSync } from 'fs';
import { resolve } from 'path';
import { HERE, snarkjs, bbs, vkpin, PoseidonHash, Q, L_J, G1, issue, initPoseidon, newContext, hex64, modq, readPin, A1 } from './lib/common.mjs';
import { openA1Prover, proveA1, verifyA1, a1VerifierKey, mul } from './lib/a1.mjs';
import { vkWithDelta1 } from './lib/delta1.mjs';

const { domainHash } = await initPoseidon();
const env = await openA1Prover();
const curve = await snarkjs.curves.getCurveFromName('bls12381');
const results = [];
const rec = (group, name, pass, detail = '') => { results.push({ group, name, pass, detail }); console.log(`  ${pass ? '✓' : '✗'} ${name}${detail ? '  — ' + detail : ''}`); };
const rej = (r) => r && r.ok === false;

function inputFor(c0, dh = domainHash, ctx = newContext(), msCircuit = c0.ms) {
  const sessionNonce = bbs.randScalar() % Q;
  return { ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash: dh, sessionNonce,
    pseudonym: PoseidonHash.hash3(msCircuit, sessionNonce, dh), nullifier: PoseidonHash.deriveNullifier(msCircuit, dh) };
}
const exp = (ctx, dh = domainHash) => ({ ...ctx, domainHash: dh });
const V = (pk, wire, e, key = env.key) => verifyA1(pk, wire, e, key, curve);
const splice = (w, from, ks) => { const o = { ...w }; for (const k of ks) o[k] = from[k]; return o; };

// ── honest logins ───────────────────────────────────────────────────────────
console.log('\n=== honest logins pass (controls) ===');
const X = issue(), Y = issue(), Z = issue();
const ia = inputFor(X), ib = inputFor(Y);
const a = await proveA1(env, ia), b = await proveA1(env, ib);
const ia2 = inputFor(X); const a2 = await proveA1(env, ia2); // X's second login, same domain
const shopDh = await PoseidonHash.domainHashAsync('shop.example');
const ia3 = inputFor(X, shopDh); const a3 = await proveA1(env, ia3);
{
  const rs = [await V(X.pk, a.wire, exp(ia.ctx)), await V(Y.pk, b.wire, exp(ib.ctx)), await V(X.pk, a2.wire, exp(ia2.ctx)), await V(X.pk, a3.wire, exp(ia3.ctx, shopDh))];
  rec('honest', 'X, Y, X again, X at another domain: all accepted', rs.every((r) => r.ok), rs.map((r) => r.reason ?? 'ok').join(', '));
  const sr = inputFor(X, domainHash, newContext('self-revoke'));
  const s = await proveA1(env, sr);
  const rr = await V(X.pk, s.wire, exp(sr.ctx));
  rec('honest', 'a self-revoke-purpose proof is accepted under a self-revoke challenge', rr.ok, rr.reason ?? 'ok');
  const W = issue(255); const iw = inputFor(W); const w = await proveA1(env, iw);
  const rw = await V(W.pk, w.wire, exp(iw.ctx));
  rec('honest', 'a holder with a full-width (255-bit) ms is accepted', rw.ok, rw.reason ?? 'ok');
}

// ── the list from the task ─────────────────────────────────────────────────
console.log('\n=== a different ms in D than in the credential ===');
{
  const msp = Z.ms; // a value the attacker knows (here: the ms of another credential it holds)
  const i1 = inputFor(X, domainHash, newContext(), msp); // circuit and D both on ms' (fresh Nf'), Leg A on X's ms
  const r1 = await V(X.pk, (await proveA1(env, i1, { msInCircuit: msp, msInLink: msp })).wire, exp(i1.ctx));
  rec('task', 'D and the circuit on ms\' (fresh Nf\'), credential (Leg A) on ms_X', rej(r1) && r1.reason === 'link-D', r1.reason);
  const i2 = inputFor(X);                                  // D on ms', circuit and Leg A on ms_X
  const r2 = await V(X.pk, (await proveA1(env, i2, { msInLink: msp })).wire, exp(i2.ctx));
  rec('task', 'D on ms\', circuit and credential on ms_X', rej(r2), r2.reason);
  // positive control for "the payoff exists": ms' really gives another nullifier
  rec('task', 'control: ms\' yields a different nullifier in this domain (what the attack would buy)', i1.nullifier !== ia.nullifier);
}

console.log('\n=== a different ms in the circuit than in D ===');
{
  const msp = Z.ms;
  const i1 = inputFor(X, domainHash, newContext(), msp);   // circuit on ms' with matching P', Nf'; D and Leg A on ms_X
  const r1 = await V(X.pk, (await proveA1(env, i1, { msInCircuit: msp })).wire, exp(i1.ctx));
  rec('task', 'circuit on ms\' (matching P\', Nf\'), D and credential on ms_X', rej(r1) && r1.reason === 'groth16', r1.reason);
  // the old Jubjub alias, ported: ms + ℓ_J (mod q) is just another field element here
  const al = modq(X.ms + L_J);
  const i2 = inputFor(X, domainHash, newContext(), al);
  const r2 = await V(X.pk, (await proveA1(env, i2, { msInCircuit: al })).wire, exp(i2.ctx));
  rec('task', 'circuit on ms_X + ℓ_J (the old Jubjub alias, matching P, Nf)', rej(r2) && r2.reason === 'groth16', r2.reason);
  const i3 = inputFor(X, domainHash, newContext(), al);
  const r3 = await V(X.pk, (await proveA1(env, i3, { msInCircuit: al, msInLink: al })).wire, exp(i3.ctx));
  rec('task', '…and with D on ms_X + ℓ_J as well', rej(r3) && r3.reason === 'link-D', r3.reason);
  // ms + q is the SAME field element everywhere (Poseidon, BBS+, D are all mod q): no second nullifier exists
  rec('task', 'control: ms + q gives the same nullifier (no alias to deny); ms + ℓ_J gives a new one', PoseidonHash.deriveNullifier(modq(X.ms + Q), domainHash) === ia.nullifier && i2.nullifier !== ia.nullifier);
}

console.log('\n=== a changed Nf, P, domainHash or sessionNonce ===');
for (const [k, f] of [['nullifier', (x) => (x + 1n) % Q], ['pseudonym', (x) => (x + 1n) % Q], ['domainHash', (x) => (x + 1n) % Q], ['sessionNonce', (x) => (x + 1n) % Q]]) {
  const r = await V(X.pk, { ...a.wire, [k]: hex64(f(BigInt('0x' + a.wire[k]))) }, exp(ia.ctx));
  rec('task', `${k} changed on the wire after the wallet signed`, rej(r), r.reason);
}
{
  // Legs A and the D-link computed honestly over a transcript with the CHANGED value; the Groth16 proof
  // for the true value (all an attacker can prove). Only the circuit can catch these.
  const dFake = (domainHash + 1n) % Q;
  const cases = [
    ['nullifier', (i) => ({ nullifier: (i.nullifier + 1n) % Q }), (i) => ({ nullifier: i.nullifier })],
    ['pseudonym', (i) => ({ pseudonym: (i.pseudonym + 1n) % Q }), (i) => ({ pseudonym: i.pseudonym })],
    ['domainHash', (i) => ({}), (i) => ({ domainHash: dFake, nullifier: PoseidonHash.deriveNullifier(X.ms, dFake), pseudonym: PoseidonHash.hash3(X.ms, i.sessionNonce, dFake) })],
  ];
  for (const [n, wireSide, circuitSide] of cases) {
    const i0 = inputFor(X);
    const w = await proveA1(env, { ...i0, ...wireSide(i0) }, { circuit: circuitSide(i0) });
    const r = await V(X.pk, w.wire, exp(i0.ctx));
    rec('task', `transcript says changed ${n}, circuit proves another`, rej(r) && r.reason === 'groth16', r.reason);
  }
  // sessionNonce: transcript and wire say n2 (with P(n2)); the circuit proves n1 (with P(n1)).
  const i0 = inputFor(X);
  const n2 = (i0.sessionNonce + 1n) % Q;
  const w = await proveA1(env, { ...i0, sessionNonce: n2, pseudonym: PoseidonHash.hash3(X.ms, n2, domainHash) }, { circuit: { sessionNonce: i0.sessionNonce, pseudonym: i0.pseudonym } });
  const r = await V(X.pk, w.wire, exp(i0.ctx));
  rec('task', 'transcript says changed sessionNonce, circuit proves another', rej(r) && r.reason === 'groth16', r.reason);
}

console.log('\n=== D, C\' or the Schnorr proof taken from another login or another user ===');
for (const [from, label, ctxOk] of [[b.wire, 'another user (Y)', true], [a2.wire, 'the same user\'s other login', true], [a3.wire, 'the same user\'s login at another domain', true]]) {
  const out = [];
  for (const ks of [['D'], ['TD', 'zv'], ['D', 'TD', 'zv'], ['Cp'], ['A', 'B', 'Cp'], ['D', 'TD', 'zv', 'A', 'B', 'Cp'], ['legA', 'D', 'TD', 'zv']]) {
    const r = await V(X.pk, splice(a.wire, from, ks), exp(ia.ctx));
    out.push([ks.join('+'), r]);
  }
  rec('task', `from ${label}: D | Schnorr (T_D,z_v) | D+Schnorr | C' | A,B,C' | link+Groth16 | Leg A+link — all rejected`, out.every(([, r]) => rej(r)), out.map(([k, r]) => `${k}:${r.reason}`).join(' '));
}

console.log('\n=== a replayed login under a new challenge ===');
{
  const n = newContext();
  const r1 = await V(X.pk, a.wire, exp({ ...ia.ctx, challenge: n.challenge }));         // same id, new value
  const r2 = await V(X.pk, { ...a.wire, challengeId: n.challengeId }, exp(n));         // new record, package relabelled
  const r3 = await V(X.pk, a.wire, exp(n));                                             // new record, package as captured
  rec('task', 'captured login under a new challenge value / relabelled to a new record / as captured', rej(r1) && rej(r2) && rej(r3), `${r1.reason}, ${r2.reason}, ${r3.reason}`);
  const r0 = await V(X.pk, a.wire, exp(ia.ctx));
  rec('task', 'control: the same login under its own challenge still verifies (no state in this verifier; nonce single-use is the service\'s job)', r0.ok, r0.reason ?? 'ok');
}

console.log('\n=== C sent instead of C\' ===');
{
  const i0 = inputFor(X);
  const out = await proveA1(env, i0, { alsoWithC: true });
  const rGood = await V(X.pk, out.wire, exp(i0.ctx));
  const rC = await V(X.pk, out.wireWithC, exp(i0.ctx));
  const diff = Object.keys(out.wire).filter((k) => JSON.stringify(out.wire[k]) !== JSON.stringify(out.wireWithC[k]));
  rec('task', 'same proof: with C\' accepted, with C rejected; the two messages differ only in Cp', rGood.ok && rej(rC) && rC.reason === 'groth16' && diff.join() === 'Cp', `C': ${rGood.reason ?? 'ok'}, C: ${rC.reason}, differs in ${diff.join(',')}`);
  const i1 = inputFor(X);
  const r2 = await V(X.pk, (await proveA1(env, i1, { sendC: true })).wire, exp(i1.ctx));
  rec('task', 'wallet that sends C (sendC hook)', rej(r2) && r2.reason === 'groth16', r2.reason);
}

// ── the existing e2e rejection cases (wallet-sdk/e2e-halp.mjs:274-450) ───────
console.log('\n=== existing e2e cases that still apply ===');
const e2e = [];
const E = (name, applies, pass, detail) => { e2e.push({ name, applies, pass }); rec('e2e', `${name}${applies === 'yes' ? '' : ` [${applies}]`}`, pass, detail); };
{
  const r = await V(X.pk, splice(a.wire, b.wire, ['D', 'TD', 'zv']), exp(ia.ctx));
  E('spliceLegC → splice the D-link (D, T_D, z_v) from another login', 'ported', rej(r), r.reason);
}
{ const r = await V(X.pk, splice(a.wire, b.wire, ['legA']), exp(ia.ctx)); E('spliceLegA', 'yes', rej(r), r.reason); }
{ const r = await V(X.pk, splice(a.wire, b.wire, ['D']), exp(ia.ctx)); E('foreignCbjRejected → foreign D', 'ported', rej(r), r.reason); }
{ const r = await V(X.pk, { ...a.wire, pseudonym: b.wire.pseudonym }, exp(ia.ctx)); E('publicValueTamper', 'yes', rej(r), r.reason); }
{ const r = await V(X.pk, splice(a.wire, b.wire, ['A', 'B', 'Cp']), exp(ia.ctx)); E('foreignPublicSignalsRejected → Groth16 proof from another session (no publicSignals on the wire)', 'ported', rej(r), r.reason); }
{
  const other = await PoseidonHash.domainHashAsync('other-party.example.org');
  const r = await V(X.pk, a.wire, exp(ia.ctx, other));
  E('wrongDomainRejected', 'yes', rej(r) && r.reason === 'domain', r.reason);
}
{
  const dFake = (domainHash + 1n) % Q;
  const f = inputFor(X, dFake);
  const fw = await proveA1(env, f);                             // valid login AT d_fake (fresh Nf)
  const r1 = await V(X.pk, { ...fw.wire, domainHash: hex64(domainHash) }, exp(f.ctx)); // claims d_real
  const r2 = await V(X.pk, fw.wire, exp(f.ctx));                 // says d_fake to a d_real verifier
  const ctl = await V(X.pk, fw.wire, exp(f.ctx, dFake));
  E('forgedDomainSnarkRejected (circuit d_fake, wire d_real)', 'yes', rej(r1) && ctl.ok, `${r1.reason}; control at d_fake: ${ctl.ok}`);
  E('forgedDomainTranscriptRejected (both d_fake, verifier at d_real)', 'yes', rej(r2) && r2.reason === 'domain', r2.reason);
}
{
  const n = newContext();
  const r1 = await V(X.pk, a.wire, exp({ ...ia.ctx, challenge: n.challenge }));
  const r2 = await V(X.pk, a.wire, exp({ ...n }));
  E('replayUnderNewChallengeRejected', 'yes', rej(r1) && rej(r2), `${r1.reason}, ${r2.reason}`);
}
{
  const r = await V(X.pk, { ...a.wire, nullifier: (BigInt('0x' + a.wire.nullifier) + Q).toString(16).padStart(64, '0') }, exp(ia.ctx));
  E('nullifierPlusQRejected', 'yes', rej(r) && r.reason === 'parse', r.reason);
}
{ const r = await V(X.pk, a.wire, exp({ ...ia.ctx, purpose: 'self-revoke' })); E('purposeMismatchRejected', 'yes', rej(r) && r.reason === 'purpose', r.reason); }
{ const r = await V(Y.pk, a.wire, exp(ia.ctx)); E('wrongIssuerKeyRejected', 'yes', rej(r), r.reason); }
{
  let zr = false, vr = false;
  try { await vkpin.openPinnedProver(env.zkey, 'f'.repeat(64)); } catch (e) { zr = e instanceof vkpin.VkPinError; }
  try { a1VerifierKey(env.vkD1, 'f'.repeat(64)); } catch (e) { vr = e instanceof vkpin.VkPinError; }
  E('unpinnedKeysRefused (zkey and vk-with-δ1 under another pin)', 'yes', zr && vr);
}
{
  const { delta1: o1 } = vkpin.readZkeyDeltas(env.zkey.data).offsets;
  const bad = { type: 'mem', data: new Uint8Array(env.zkey.data) }; bad.data.fill(0, o1, o1 + 96);
  let oldPinPasses = false, wfRefused = false, d1PinRefused = false;
  try { await vkpin.assertZkeyPinned(bad, vkpin.vkHash(env.key.vk)); oldPinPasses = true; } catch {}
  try { vkpin.assertZkeyWellFormed(bad); } catch (e) { wfRefused = e instanceof vkpin.VkPinError; }
  try { vkpin.assertVkPinned(vkWithDelta1(env.key.vk, vkpin.readZkeyDeltas(bad.data).delta1), readPin(A1.pinD1)); } catch (e) { d1PinRefused = e instanceof vkpin.VkPinError; }
  E('malformedZkeyRefused (δ1 zeroed: VK_SHA256 still passes; well-formedness and VK_SHA256_D1 refuse)', 'yes', oldPinPasses && wfRefused && d1PinRefused);
}
{
  // G-15 tagging key: the L entry of private wire 11 (ms + constant in this circuit) swapped.
  const sec = zkeySection(env.zkey.data, 8), ENTRY = 11 - (env.key.vk.nPublic + 1);
  const tag = { type: 'mem', data: new Uint8Array(env.zkey.data) };
  tag.data.copyWithin(sec.off + ENTRY * 96, sec.off + (ENTRY + 1) * 96, sec.off + (ENTRY + 2) * 96);
  let pinPasses = false, wf = false, refused = false;
  try { await vkpin.assertZkeyPinned(tag, vkpin.vkHash(env.key.vk)); pinPasses = true; } catch {}
  try { vkpin.assertZkeyWellFormed(tag); wf = true; } catch {}
  try { await proveA1({ ...env, prover: await vkpin.openPinnedProver(tag, vkpin.vkHash(env.key.vk)) }, inputFor(X)); } catch (e) { refused = e instanceof vkpin.VkPinError; }
  E('taggingZkeyRefused (pin and well-formedness pass; the self-check refuses)', 'yes', pinPasses && wf && refused);
}
{
  E('aliasKeepsSameCbj', 'no: there is no C_bj', true, 'not applicable');
  const al = modq(X.ms + L_J);
  E('aliasYieldsNewNullifier (ms + ℓ_J)', 'yes, as a precondition', PoseidonHash.deriveNullifier(al, domainHash) !== ia.nullifier);
  // A1's circuit has no range check, so it ACCEPTS the aliased witness; the D-link must stop the login.
  let wOk = false;
  try { await snarkjs.wtns.calculate({ pseudonym: PoseidonHash.hash3(al, 5n, domainHash).toString(), nullifier: PoseidonHash.deriveNullifier(al, domainHash).toString(), challenge: '1', domainHash: domainHash.toString(), sessionNonce: '5', masterSecret: al.toString() }, env.wasm, { type: 'mem' }); wOk = true; } catch {}
  E('circuitRejectsAliasedMs → no: the A1 circuit accepts ms + ℓ_J (no range check); the login is rejected by the D-link (cases above)', 'changed', wOk, wOk ? 'witness accepted, as expected' : 'witness refused');
}

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
writeFileSync(resolve(HERE, 'results/check4-rejects.json'), JSON.stringify({ at: new Date().toISOString(), results, e2eMapping: e2e }, null, 1));
process.exit(failed.length ? 1 : 0);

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
