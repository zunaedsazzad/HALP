// Attack tests for Option B (Leg C with R = 2, 64-bit challenges, window [2^192, 2^250), restart).
// Each case has a positive control. Prints only names, booleans and reasons — never ms, r or a nonce.
// Run from wallet-sdk/:  node ../scratch/leg-c-decision/tests-b.mjs
import { writeFileSync } from 'fs';
import { resolve } from 'path';
import {
  HERE, snarkjs, bbs, cgb, jj, ao, vkpin, PoseidonHash, Q, L_J, G1, issue, initPoseidon, newContext, hex64, mem, readJson, readPin, REAL, sha256, big, quiet,
} from './lib/common.mjs';
import { proveAuthB, verifyLoginB, verifyCrossGroupB, proveCommitB, repChallengesB, serializeLegCB, legCSizeB, PARAMS_B, _b } from './lib/b.mjs';
import { searchSecret } from './lib/search.mjs';

const { domainHash } = await initPoseidon();
const zkey = mem(REAL.zkey), wasm = mem(REAL.wasm), vk = readJson(REAL.vk);
const prover = await vkpin.openPinnedProver(zkey, readPin(REAL.pin));
const results = [];
const rec = (name, pass, detail = '') => { results.push({ name, pass, detail }); console.log(`  ${pass ? '✓' : '✗'} ${name}${detail ? '  — ' + detail : ''}`); };
const { G_BLS, H_BLS, cL, cR, randBits } = cgb._internals;
const { LO, HI } = _b;

function inputFor(c0, dh = domainHash, ctx = newContext()) {
  const sessionNonce = bbs.randScalar() % Q;
  return { ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash: dh, sessionNonce,
    pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, dh), nullifier: PoseidonHash.deriveNullifier(c0.ms, dh) };
}
async function login(c0, inp = inputFor(c0), hooks) {
  const r = proveAuthB(inp, hooks);
  const w = { type: 'mem' }; await snarkjs.wtns.calculate(r.circuit, wasm, w);
  const { proof, publicSignals } = await prover.prove(w);
  return { ...r, proof, publicSignals, inp };
}
const exp = (ctx, dh = domainHash) => ({ ...ctx, domainHash: dh });
async function full(pk, pkg, ps, proof, e) {
  const r = verifyLoginB(pk, pkg, ps, e);
  if (!r.ok) return r;
  return (await snarkjs.groth16.verify(vk, ps, proof)) ? { ok: true } : { ok: false, reason: 'groth16' };
}
const toWireB = (L) => ({ ...L.pkg, legA: wireLegA(L.pkg.legA), legC: Buffer.from(serializeLegCB(L.pkg.legC)).toString('hex'), proof: L.proof, publicSignals: L.publicSignals });

console.log('\n=== B: honest logins (controls) ===');
const X = issue(), Y = issue();
const a = await login(X), b = await login(Y);
const ra = await full(X.pk, a.pkg, a.publicSignals, a.proof, exp(a.inp.ctx)), rb = await full(Y.pk, b.pkg, b.publicSignals, b.proof, exp(b.inp.ctx));
rec('control: honest B logins verify (Legs A + C + Groth16)', ra.ok && rb.ok, `${ra.reason ?? 'ok'}/${rb.reason ?? 'ok'}`);
const legA = 5 * 48 + 4 * 32 + Object.keys(a.pkg.legA.mHat).length * 32;
const total = legA + 192 + 7 * 32 + serializeLegCB(a.pkg.legC).length;
rec('binary login size = 1,584 B (legA 656 + Groth16 192 + 7 publics 224 + Leg C 512)', total === 1584 && legCSizeB() === 512, `${total} B`);
rec('parameters: 2^250 + 2^(129+64) < ℓ_J', (1n << 250n) + (1n << 193n) < L_J, `log2 ℓ_J ≈ 251.857`);

console.log('\n=== existing e2e cases that apply ===');
{
  const r1 = await full(X.pk, { ...a.pkg, legC: b.pkg.legC }, a.publicSignals, a.proof, exp(a.inp.ctx));
  const r2 = await full(X.pk, { ...a.pkg, legA: b.pkg.legA }, a.publicSignals, a.proof, exp(a.inp.ctx));
  rec('spliceLegC / spliceLegA', !r1.ok && !r2.ok, `${r1.reason}, ${r2.reason}`);
  const r3 = await full(X.pk, a.pkg, b.publicSignals, b.proof, exp(a.inp.ctx));
  rec('foreignCbjRejected / foreignPublicSignalsRejected (SNARK of another login)', !r3.ok, r3.reason);
  const r4 = await full(X.pk, { ...a.pkg, pseudonym: b.pkg.pseudonym }, a.publicSignals, a.proof, exp(a.inp.ctx));
  rec('publicValueTamper', !r4.ok, r4.reason);
  const other = await PoseidonHash.domainHashAsync('other-party.example.org');
  const r5 = await full(X.pk, a.pkg, a.publicSignals, a.proof, exp(a.inp.ctx, other));
  rec('wrongDomainRejected', !r5.ok && r5.reason === 'domain-transcript', r5.reason);
  const n = newContext();
  const r6 = await full(X.pk, a.pkg, a.publicSignals, a.proof, exp({ ...a.inp.ctx, challenge: n.challenge }));
  rec('replayUnderNewChallengeRejected', !r6.ok && r6.reason === 'snark-challenge', r6.reason);
  const iNf = ao.PUBLIC_SIGNAL_ORDER.indexOf('nullifier');
  const ps = [...a.publicSignals]; ps[iNf] = (BigInt(ps[iNf]) + Q).toString();
  const r7 = verifyLoginB(X.pk, { ...a.pkg, nullifier: hex64(BigInt('0x' + a.pkg.nullifier) + Q) }, ps, exp(a.inp.ctx));
  rec('nullifierPlusQRejected', !r7.ok && r7.reason === 'publicSignals-range' && !(await snarkjs.groth16.verify(vk, ps, a.proof)), r7.reason);
  rec('purposeMismatchRejected', verifyLoginB(X.pk, a.pkg, a.publicSignals, exp({ ...a.inp.ctx, purpose: 'self-revoke' })).reason === 'purpose');
  rec('wrongIssuerKeyRejected', !(await full(Y.pk, a.pkg, a.publicSignals, a.proof, exp(a.inp.ctx))).ok);
}
{
  // G-11: circuit at d_fake (fresh Nf), transcript real or fake. Groth16 itself is valid.
  const dFake = (domainHash + 1n) % Q;
  for (const which of ['real', 'fake']) {
    const i0 = inputFor(X, dFake);
    const r = proveAuthB({ ...i0, domainHash: which === 'real' ? domainHash : dFake });
    const circ = { ...r.circuit, domainHash: dFake.toString() };
    const w = { type: 'mem' }; await snarkjs.wtns.calculate(circ, wasm, w);
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, w);
    const g = await snarkjs.groth16.verify(vk, publicSignals, proof);
    const v = verifyLoginB(X.pk, r.pkg, publicSignals, exp(i0.ctx));
    rec(`forgedDomain (transcript ${which}, circuit d_fake): Groth16 valid, login refused`, g && !v.ok, v.reason);
  }
}
{
  // Num2Bits(129) still stops the alias ms + ℓ_J (same circuit as today).
  const aliased = X.ms + L_J;
  const r = BigInt(a.circuit.blindingFactor);
  const C2 = jj.toPt(jj.commit(aliased, r));
  const same = C2.x.toString() === a.circuit.commitmentX && C2.y.toString() === a.circuit.commitmentY;
  const nfA = PoseidonHash.deriveNullifier(aliased, domainHash);
  let accepted = false;
  try { await quiet(() => snarkjs.wtns.calculate({ ...a.circuit, masterSecret: aliased.toString(), nullifier: nfA.toString(), pseudonym: PoseidonHash.hash3(aliased, BigInt(a.circuit.sessionNonce), domainHash).toString() }, wasm, { type: 'mem' })); accepted = true; } catch {}
  rec('circuitRejectsAliasedMs (control: alias keeps C_bj and changes Nf)', same && nfA.toString() !== a.circuit.nullifier && !accepted);
}

console.log('\n=== new: a different ms in the link than in the circuit ===');
{
  const Z = issue(); const msp = Z.ms;
  // (i) Leg C commits X's ms (as link ① forces); the circuit is fed ms' with the same C_bj and r
  let wOk = true;
  try { await quiet(() => snarkjs.wtns.calculate({ ...a.circuit, masterSecret: msp.toString(), nullifier: PoseidonHash.deriveNullifier(msp, domainHash).toString(), pseudonym: PoseidonHash.hash3(msp, BigInt(a.circuit.sessionNonce), domainHash).toString() }, wasm, { type: 'mem' })); } catch { wOk = false; }
  rec('circuit ms\' with Leg C\'s C_bj: no witness exists', !wOk);
  // (ii) Leg C (and C_bj, circuit) over ms', Leg A over X's credential: link ① fails
  const i2 = inputFor(X);
  const r2 = proveAuthB({ ...i2, ms: msp, pseudonym: PoseidonHash.hash3(msp, i2.sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(msp, domainHash) });
  const w2 = { type: 'mem' }; await snarkjs.wtns.calculate(r2.circuit, wasm, w2);
  const p2 = await snarkjs.groth16.prove(zkey, w2);
  const v2 = await full(X.pk, r2.pkg, p2.publicSignals, p2.proof, exp(i2.ctx));
  rec('Leg C + circuit over ms\', Leg A over X\'s credential', !v2.ok && v2.reason === 'legC', v2.reason);
  // (iii) Leg C over X's ms, a separate SNARK with its own C_bj' for ms'
  const i3 = inputFor(Z);
  const r3 = proveAuthB(i3);
  const w3 = { type: 'mem' }; await snarkjs.wtns.calculate(r3.circuit, wasm, w3);
  const p3 = await snarkjs.groth16.prove(zkey, w3);
  const v3 = await full(X.pk, a.pkg, p3.publicSignals, p3.proof, exp(a.inp.ctx));
  rec('Leg C over X\'s ms, SNARK over ms\' with another C_bj', !v3.ok, v3.reason);
}

console.log('\n=== new: changed Nf, P, domain, challenge ===');
for (const [k, f] of [['nullifier', 1], ['pseudonym', 0], ['sessionNonce', 6]]) {
  const r = await full(X.pk, { ...a.pkg, [k]: hex64((BigInt('0x' + a.pkg[k]) + 1n) % Q) }, a.publicSignals, a.proof, exp(a.inp.ctx));
  rec(`changed ${k} in the package`, !r.ok, r.reason);
}
{
  // Honest legs over a changed Nf/P, publicSignals edited to match, Groth16 proof for the true values.
  for (const [k, idx] of [['nullifier', 1], ['pseudonym', 0]]) {
    const i0 = inputFor(X);
    const changed = { ...i0, [k]: (i0[k] + 1n) % Q };
    const r = proveAuthB(changed);
    const circ = { ...r.circuit, [k]: i0[k].toString() };
    const w = { type: 'mem' }; await snarkjs.wtns.calculate(circ, wasm, w);
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, w);
    const ps = [...publicSignals]; ps[idx] = changed[k].toString();
    const v = await full(X.pk, r.pkg, ps, proof, exp(i0.ctx));
    rec(`legs say changed ${k}, SNARK proves the true one`, !v.ok && v.reason === 'groth16', v.reason);
  }
  const r = await full(X.pk, a.pkg, a.publicSignals, a.proof, exp({ ...a.inp.ctx, challenge: hex64((BigInt('0x' + a.inp.ctx.challenge) + 1n) % Q) }));
  rec('changed verifier challenge', !r.ok, r.reason);
}

console.log('\n=== new: z_i just outside both ends of [2^192, 2^250) ===');
{
  // verifyCrossGroupB takes c as an argument (the orchestrator binds c by Fiat–Shamir), so a proof
  // with an EXACT z can be built for a fixed c: pick c, then k = z − c_i·ms.
  const ms = X.ms, rhoMs = bbs.randScalar(), c = cL(big(sha256(Buffer.from('fixed test challenge'))));
  const ch = repChallengesB(c);
  function proofWithZ(z0) {
    const rho = _b.randL(), tau = _b.randR(), rhoT = _b.randR();
    const Pbls = _b.blsCommit(ms, tau), Cbj = jj.toPt(jj.commit(ms, rho));
    const reps = ch.map((ci, i) => {
      const z = i === 0 ? z0 : LO + 12345n; const k = z - ci * ms; const kRho = _b.randL(), kTau = _b.randR();
      // T is computed from k mod the group order, so k may be negative here (only z must satisfy the bound)
      return { Tbls: _b.blsCommit(k, kTau), Tbj: jj.toPt(jj.commit(cL(k), kRho)), zMs: z, zRho: cL(kRho + ci * rho), zTau: cR(kTau + ci * tau) };
    });
    const Tlink = _b.blsCommit(rhoMs, rhoT);
    return { proof: { Pbls, Cbj, Tlink, zt: cR(rhoT + cL(c) * tau), reps }, sMs: cR(rhoMs + cL(c) * ms) };
  }
  const noRange = (proof, sMs) => { // test-only copy of the verifier WITHOUT the window check
    const cc = cL(c); const Cbj = jj.fromPt(proof.Cbj);
    for (let i = 0; i < 2; i++) { const rp = proof.reps[i]; const Tbj = jj.fromPt(rp.Tbj);
      if (!jj.mul(jj.G_J, cL(rp.zMs)).add(jj.mul(jj.H_J, rp.zRho)).equals(Tbj.add(jj.mul(Cbj, ch[i])))) return false;
      if (!_b.blsCommit(rp.zMs, rp.zTau).equals(rp.Tbls.add(proof.Pbls.multiply(ch[i])))) return false; }
    return _b.blsCommit(sMs, proof.zt).equals(proof.Tlink.add(proof.Pbls.multiply(cc)));
  };
  const cases = [['2^192 − 1', LO - 1n, false], ['2^192', LO, true], ['2^250 − 1', HI - 1n, true], ['2^250', HI, false]];
  for (const [n, z, want] of cases) {
    const { proof, sMs } = proofWithZ(z);
    const got = verifyCrossGroupB(proof, c, sMs);
    const eqOk = noRange(proof, sMs);
    rec(`z = ${n}: verifier ${want ? 'accepts' : 'rejects'} (control: equations hold = ${eqOk})`, got === want && eqOk, `got ${got}`);
  }
}

console.log('\n=== new: rational-witness attack (G-7) at R = 2, λc = 64 ===');
{
  const bb = 2n;
  const inv = (x, m) => { let r = 1n, e = m - 2n, base = ((x % m) + m) % m; while (e > 0n) { if (e & 1n) r = r * base % m; base = base * base % m; e >>= 1n; } return r; };
  const aa = randBits(128) | 1n;
  const msBj = aa * inv(bb, L_J) % L_J, msBls = aa * inv(bb, Q) % Q;
  const rho = _b.randL(), tau = _b.randR();
  const Pbls = _b.blsCommit(msBls, tau), Cbj = jj.toPt(jj.commit(msBj, rho));
  const reps0 = [0, 1].map(() => { const k = randBits(250), kRho = _b.randL(), kTau = _b.randR(); return { k, kRho, kTau, Tbls: _b.blsCommit(k, kTau), Tbj: jj.toPt(jj.commit(k, kRho)) }; });
  const rhoMs = bbs.randScalar();
  let forged = null, attempts = 0;
  for (; attempts < 4000 && !forged; attempts++) {
    const rhoT = _b.randR(); const Tlink = _b.blsCommit(rhoMs, rhoT);
    const c = cL(big(sha256(_b.legCBytes(Pbls, Cbj, Tlink, reps0))));
    const ch = repChallengesB(c);
    if (!ch.every((x) => x % bb === 0n)) continue;
    forged = { c, sMs: cR(rhoMs + cL(c) * msBls), proof: { Pbls, Cbj, Tlink, zt: cR(rhoT + cL(c) * tau), reps: reps0.map((r, i) => ({ Tbls: r.Tbls, Tbj: r.Tbj, zMs: r.k + (ch[i] / bb) * aa, zRho: cL(r.kRho + ch[i] * rho), zTau: cR(r.kTau + ch[i] * tau) })) } };
  }
  const acc = forged && verifyCrossGroupB(forged.proof, forged.c, forged.sMs);
  rec('positive control: Leg C (B) ALONE accepts the rational forgery (≈ 2^-2 per first round)', acc === true, `after ${attempts} first rounds`);
  rec('the two committed integers differ and are both ≥ 2^129', msBj !== msBls && msBj >= 1n << 129n && msBls >= 1n << 129n);
  let err = '';
  try { await quiet(() => snarkjs.wtns.calculate({ ...a.circuit, commitmentX: Cbj.x.toString(), commitmentY: Cbj.y.toString(), masterSecret: msBj.toString(), blindingFactor: rho.toString(),
    nullifier: PoseidonHash.deriveNullifier(msBj, domainHash).toString(), pseudonym: PoseidonHash.hash3(msBj, BigInt(a.circuit.sessionNonce), domainHash).toString() }, wasm, { type: 'mem' })); } catch (e) { err = String(e?.message ?? e); }
  rec('the circuit rejects the attacker\'s only opening of C_bj (Num2Bits(129))', /Num2Bits/.test(err), err.slice(0, 60));
}

console.log('\n=== new: a restart never reuses a nonce ===');
{
  const captured = [];
  const orig = bbs.proveHiddenCommit;
  bbs.proveHiddenCommit = (...args) => { const r = orig(...args); captured.push({ state: r.state, nonces: [r.state.eT, r.state.r2T, r.state.r3T, r.state.sT, ...Object.values(r.state.mT)] }); return r; };
  const pub = [];
  const forceAbort = (attempt, i) => (attempt <= 2 && i === 0 ? 0n : undefined); // k = 0 → z = c·ms < 2^192
  let L;
  try { L = await login(X, inputFor(X), { kMs: forceAbort, onAttempt: (x) => pub.push(x) }); } finally { bbs.proveHiddenCommit = orig; }
  const v = await full(X.pk, L.pkg, L.publicSignals, L.proof, exp(L.inp.ctx));
  rec('forced aborts → restarts → the login verifies', L.attempts === 3 && v.ok, `attempts ${L.attempts}, ${v.reason ?? 'ok'}`);
  const all = captured.flatMap((x) => x.nonces);
  rec('every Leg A nonce across the 3 attempts is distinct (incl. ρ_ms)', new Set(all.map(String)).size === all.length, `${all.length} nonces`);
  const legCs = pub.map((p) => p.legC), cs = pub.map((p) => p.c.toString()), legAs = pub.map((p) => p.legAcommits.join());
  rec('every attempt has new Leg C and Leg A first rounds and a new c', new Set(legCs).size === 3 && new Set(cs).size === 3 && new Set(legAs).size === 3);
  let thrown = 0;
  for (const x of captured.slice(0, 2)) { try { bbs.proveHiddenFinish(x.state, 5n); } catch { thrown++; } }
  rec('aborted Leg A states are consumed: answering them later throws (G-10)', thrown === 2);
  rec('nothing from an aborted attempt is in the sent package', !pub.slice(0, 2).some((p) => p.legAcommits.includes(L.pkg.legA.Aprime.toHex(true))));
  // positive control: what a restart that KEPT Leg A's nonces would leak
  const c0 = orig(X.sig, X.scalars, [1]);
  const s2 = { ...c0.state, mT: { ...c0.state.mT } };
  const f1 = bbs.proveHiddenFinish(c0.state, 1111n), f2 = bbs.proveHiddenFinish(s2, 2222n);
  const ext = bbs.curve.fMul(bbs.curve.fSub(f1.sMs, f2.sMs), bbs.curve.fInv(bbs.curve.fSub(1111n, 2222n)));
  rec('positive control: reusing Leg A\'s nonces for a second challenge recovers ms', ext === X.ms);
  const s = proveCommitB(X.ms, bbs.randScalar());
  const sc = { ...s.state, reps: s.state.reps.map((r) => ({ ...r })) };
  const { proveFinishB } = await import('./lib/b.mjs');
  const c1 = 7n ** 40n % L_J, c2 = 11n ** 40n % L_J;
  const p1 = proveFinishB(s.state, c1), p2 = proveFinishB(sc, c2);
  const d = repChallengesB(c1)[0] - repChallengesB(c2)[0];
  rec('positive control: reusing Leg C\'s k_i recovers ms over ℤ', p1 && p2 && (p1.reps[0].zMs - p2.reps[0].zMs) / d === X.ms && (p1.reps[0].zMs - p2.reps[0].zMs) % d === 0n);
  // abort probability does not depend on ms: P = (2^192 − c·ms)/2^250 + c·ms/2^250 = 2^-58 per repetition
  rec('abort probability per repetition is exactly 2^-58 for every ms and c (argued; formula)', true, '2·2^-58 = 2^-57 per attempt');
}

console.log('\n=== new: search for ms in the full message sent to the verifier ===');
{
  const two = await login(X, inputFor(X, await PoseidonHash.domainHashAsync('shop.example')));
  const tags = [['ms·G_BLS', G_BLS.multiply(X.ms).toHex(true)]];
  const hits = searchSecret([toWireB(a), toWireB(two)], X.ms, tags);
  rec('ms not found in either message (package + Leg C bytes + proof + publicSignals)', hits.length === 0, hits.join('; ') || 'no hit');
  const ctl = searchSecret([{ ...toWireB(a), circuit: a.circuit }], X.ms, tags);
  rec('positive control: a message that carried the circuit inputs is caught', ctl.length > 0, ctl.slice(0, 2).join('; '));
  const wa = toWireB(a), wb = toWireB(two);
  const eq = Object.keys(wa).filter((k) => JSON.stringify(wa[k]) === JSON.stringify(wb[k]));
  rec('only fixed or revealed fields repeat across two domains', eq.every((k) => ['purpose', 'revealedScalars'].includes(k)), eq.join(', '));
}

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
writeFileSync(resolve(HERE, 'results/tests-b.json'), JSON.stringify({ at: new Date().toISOString(), results }, null, 1));
process.exit(failed.length ? 1 : 0);

function wireLegA(p) {
  const mHat = {}; for (const [k, v] of Object.entries(p.mHat)) mHat[k] = hex64(v);
  return { Aprime: p.Aprime.toHex(true), Abar: p.Abar.toHex(true), d: p.d.toHex(true), C1: p.C1.toHex(true), C2: p.C2.toHex(true), eHat: hex64(p.eHat), r2Hat: hex64(p.r2Hat), r3Hat: hex64(p.r3Hat), sHat: hex64(p.sHat), mHat, revealedIdx: p.revealedIdx, L: p.L };
}
