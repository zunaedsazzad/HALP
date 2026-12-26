/**
 * e2e-halp.mjs — HALP end-to-end measured path (A1, since 2026-12-26).
 *
 * This is the harness the paper's evaluation should cite. One login, in-process, on the real
 * circuit artifacts and real cryptography (no demo-mode fallback; any failure aborts):
 *
 *   Leg A   bbs-noble hidden-ms proof of the blind-issued BBS+ credential        (BLS12-381)
 *   D-link  D = ms·IC_ms + v·δ1, answered with Leg A's own response for ms        (BLS12-381 G1)
 *   Groth16 halp-auth.circom with ms as a COMMITTED public input (Crescent-style): it derives
 *           pseudonym and nullifier from the ms inside D; the wallet sends C' = C − v·G1
 *
 * all under one Fiat–Shamir transcript (HALP_AUTH_V4 ‖ VK_SHA256_D1 ‖ …). Leg C (the Jubjub
 * cross-group equality proof, C_bj, blindingFactor, Num2Bits(129)) was removed by A1: the circuit
 * and Leg A share one field, so one Schnorr response links them (docs/leg-c-checks.md §5).
 *
 * What is timed, per login:
 *   issue      blind issuance + unblind (one-time, not on the login path)
 *   prove      AuthOrchestrator.proveAuth, wall clock; of which proveLegs (Leg A + D-link + C'),
 *              wtns (witness), snarkProve (Groth16), snarkSelfVerify (G-15 self-check)
 *   parse      the website's parseAuthPackage of the wire JSON (point and range checks)
 *   verify     AuthOrchestrator.verifyLogin, wall clock; of which verifyLegs (context, transcript,
 *              Leg A, D-link) and verifySnark (committed Groth16 check)
 * Every session uses a NEW full-size master secret (uniform mod q). Then one login with a secret
 * stored under the old 128-bit rule, read back through MasterSecretManager, and the rejection cases.
 *
 * Daily IDs (docs/daily-ids.md): every run also makes one login with a daily ID, in alternating order,
 * same measurements (timings_daily_ms). Two steps are timed for both ID types because only they differ:
 *   prepare    loginTarget (domain, ID type, day, pin, context hash) + nonce, P and Nf, before proveAuth
 *   expected   the website computes the one value it expects (domainHash or contextHash)
 * Their cases are in dailyCases; the 22 cases of negativeTests are the same as before.
 *
 * Run:  cd wallet-sdk && RUNS=15 node e2e-halp.mjs
 *       taskset -c 2 node --import ./bench-single-thread.mjs e2e-halp.mjs     # one core
 * Out:  bench-results.json in BENCH_OUT_DIR (default: wallet-sdk/)
 *
 * Secrets rule: nothing here prints ms, v, ρ_v or a nonce (the ms search below prints hit labels only).
 */
import { readFileSync, writeFileSync } from 'fs';
import { randomBytes, createCipheriv } from 'crypto';
import { resolve } from 'path';
import { cpus, totalmem, loadavg } from 'os';
import {
  snarkjs, ao, gc, bi, bbs, vkpin, PoseidonHash, FieldOperations, loginDomain, Q, PATHS, PIN_D1, mem, readJson, readPin,
  require, ROOT, toHex, hexToBig, sampleVC, newContext, loginInput, expectation, verifyWire, adversary, zkeySection, wireOf,
  quiet, verifierService,
} from './test/lib/a1-fixtures.mjs';
import { searchMs } from './test/lib/ms-search.mjs';

const { MasterSecretManager } = require('./dist/master-secret-manager.js');
const { IdScopePins, IdScopeMismatchError, DayMismatchError, loginTarget, utcDay } = require('./dist/index.js');
const RUNS = Number(process.env.RUNS || 3);
// BENCH_OUT_DIR=<dir> writes the results there instead of wallet-sdk/ (scratch reruns).
const OUT_FILE = resolve(process.env.BENCH_OUT_DIR || '.', 'bench-results.json');
const L_J = 6554484396890773809930967563523245729705921265872317281365359162392183254199n; // Jubjub subgroup order ℓ_J

// ─── stats: median and p05–p95 (nearest rank), plus mean/std ───────────────────
function stats(a) {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.max(0, Math.ceil(p * s.length) - 1))];
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  const m = a.reduce((p, c) => p + c, 0) / a.length;
  const sd = Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1));
  return { n: a.length, median, p05: q(0.05), p95: q(0.95), mean: m, std: sd, p50: median, raw: a };
}
const show = (label, st) =>
  console.log(`  ${label.padEnd(36)} median=${st.median.toFixed(1).padStart(9)} ms   p05–p95 ${st.p05.toFixed(1).padStart(8)} – ${st.p95.toFixed(1).padStart(8)}   mean=${st.mean.toFixed(1).padStart(9)}`);

async function main() {
  console.log('='.repeat(98));
  console.log(' HALP — END-TO-END MEASURED PATH (A1: Leg A + D-link + committed-input Groth16)');
  console.log(` node ${process.version} · ${cpus()[0].model.trim()} · ${cpus().length} cores · ${(totalmem() / 2 ** 30).toFixed(1)} GiB · load ${loadavg().map((x) => x.toFixed(2)).join(' ')}`);
  console.log(` runs=${RUNS} after 1 warm-up`);
  console.log('='.repeat(98) + '\n');

  await PoseidonHash.init();
  const r1csInfo = await snarkjs.r1cs.info(PATHS.r1cs);
  const zkey = mem(PATHS.zkey);
  const wasm = mem(PATHS.wasm);
  const vk = readJson(PATHS.vk);
  const VK_PIN = readPin(PATHS.pin);
  // R-3 + A1: the wallet opens the proving key under VK_SHA256_D1 (vk and δ1, δ1 read twice,
  // δ well-formed, committed-key checks); every proof is self-checked (G-15).
  const wallet = await gc.openCommittedProver(zkey, wasm, PIN_D1);
  // The website's key: verification_key_with_delta1.json under the same pin.
  const key = gc.loadVerifierKey(readJson(PATHS.vkD1), PIN_D1);
  console.log(` VK_SHA256_D1 pinned: ${PIN_D1.slice(0, 16)}… (wallet: zkey + δ1; website: verification_key_with_delta1.json); every proof self-checked\n`);

  // G-11/G-12: the verifier's domain, from its origin.
  const ORIGIN = 'https://relying-party.example.com';
  const DOMAIN = loginDomain('https://relying-party.example.com');
  const domainHash = await PoseidonHash.domainHashAsync(DOMAIN);

  // ── one full session ───────────────────────────────────────────────────────
  async function session(ms = FieldOperations.randomMasterSecret(), idScope = 'permanent') {
    const t = {};
    // Blind issuance, timed as before A1 (key generation + commit + blind sign + unblind; the
    // holder's check of the signature is outside the timer).
    let t0 = performance.now();
    const { skHex, pkHex } = bi.issuerKeyGen();
    const cred = sampleVC();
    const { msg, sPrimeHex } = bi.holderCommit(ms);
    const { partial } = bi.issuerBlindSign(skHex, msg, cred);
    const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
    t.issue = performance.now() - t0;
    if (!bi.verifyCredentialSig(pkHex, sigStored, ms, cred)) throw new Error('issued credential failed verification');
    const X = { ms, pkHex, skHex, issuerPk: bbs.ser.g2FromHex(pkHex), cred, sig: bi.deserializeSig(sigStored), scalars: bi.fullScalars(ms, cred) };

    // What the website asks for (POST /auth/challenge) and what the wallet decides to prove for.
    const day = idScope === 'daily' ? utcDay() : undefined;
    const pins = new IdScopePins();
    t0 = performance.now();
    const target = loginTarget(ORIGIN, { domain: DOMAIN, ...(day === undefined ? {} : { idScope, day }) }, pins);
    const input = loginInput(X, target.contextHash);
    t.prepare = performance.now() - t0;
    t0 = performance.now();
    const expectedHash = PoseidonHash.scopeHash(DOMAIN, idScope, day);
    t.expected = performance.now() - t0;
    if ((target.contextHash === domainHash) !== (idScope === 'permanent')) throw new Error('wrong login target');
    const pt = {};
    t0 = performance.now();
    const pkg = await ao.proveAuth(input, wallet, pt);
    t.prove = performance.now() - t0;
    t.proveLegs = pt.legs; t.wtns = pt.witness; t.snarkProve = pt.groth16; t.snarkSelfVerify = pt.selfCheck;

    const body = JSON.stringify(ao.toWire(pkg));          // what goes on the wire
    t0 = performance.now();
    const parsed = ao.parseAuthPackage(JSON.parse(body));
    t.parse = performance.now() - t0;

    const vt = {};
    t0 = performance.now();
    const vr = await ao.verifyLogin(X.issuerPk, parsed, expectation(input, expectedHash), key, vt);
    t.verify = performance.now() - t0;
    t.verifyLegs = vt.legs; t.verifySnark = vt.groth16;
    if (!vr.ok) throw new Error(`verifyLogin failed: ${vr.reason}`);

    const wire = JSON.parse(body);
    const bin = ao.binarySize(wire);
    const sizes = { legA: bin.legA, groth16: bin.groth16, link: bin.link, publics: bin.publics, binaryTotal: bin.total, wireJson: Buffer.byteLength(body) };
    return { t, sizes, X, input, pkg, wire };
  }

  // ── rejection cases ────────────────────────────────────────────────────────
  async function negatives() {
    const a = await session();
    const b = await session();
    const exp = expectation(a.input);
    const out = {};
    const V = (w, e = exp, k = key, pk = a.X.issuerPk) => verifyWire(pk, w, e, k);
    const reasons = {};
    const rec = (name, r, want) => { reasons[name] = r.reason ?? 'accepted'; return r.ok === false && (want === undefined || [].concat(want).includes(r.reason)); };

    // Control: the package of a verifies untouched.
    if (!(await V(a.wire)).ok) throw new Error('control login of session a failed');

    // 1. spliceLegC → spliceLink (Leg C is gone; its role is the D-link): b's D, T_D, z_v with a's package.
    out.spliceLink = rec('spliceLink', await V({ ...a.wire, D: b.wire.D, TD: b.wire.TD, zv: b.wire.zv }));
    // 2. Leg A of b with the rest of a.
    out.spliceLegA = rec('spliceLegA', await V({ ...a.wire, legA: b.wire.legA }));
    // 3. foreignCbjRejected → foreignDRejected: b's D alone (the commitment the circuit's ms sits in).
    out.foreignDRejected = rec('foreignDRejected', await V({ ...a.wire, D: b.wire.D }), ['link-D', 'legA']);
    // 4. a public value of b in a's package.
    out.publicValueTamper = rec('publicValueTamper', await V({ ...a.wire, pseudonym: b.wire.pseudonym }));
    // 5. foreignPublicSignalsRejected → foreignGroth16Rejected: the website rebuilds the publics
    //    itself (none are sent), so the analogue is b's Groth16 proof (A, B, C') with a's package.
    out.foreignGroth16Rejected = rec('foreignGroth16Rejected', await V({ ...a.wire, A: b.wire.A, B: b.wire.B, Cp: b.wire.Cp }), 'groth16');
    // 6. G-11: an honest login for this domain, at a verifier of another domain.
    const otherDomain = await PoseidonHash.domainHashAsync('other-party.example.org');
    out.wrongDomainRejected = rec('wrongDomainRejected', await V(a.wire, { ...exp, domainHash: otherDomain }), 'domain');

    // 7–8. G-11 forgery: a banned holder feeds the circuit d_fake to get a fresh nullifier.
    const dFake = (domainHash + 1n) % Q;
    {
      const nonce = FieldOperations.randomScalar();
      const nymF = PoseidonHash.hash3(a.X.ms, nonce, dFake), nfF = PoseidonHash.deriveNullifier(a.X.ms, dFake);
      // transcript says d_real, circuit proves d_fake (with its own P, Nf)
      const inA = loginInput(a.X, domainHash, { sessionNonce: nonce });
      const fA = await adversary.prove({ ...inA, pseudonym: nymF, nullifier: nfF }, wallet, { circuit: { domainHash: dFake } });
      const rA = await V(fA.wire, expectation(inA));
      // the Groth16 proof itself is valid for d_fake (so only the website's own domain stops it)
      const chA = ao.snarkChallenge(a.X.issuerPk, fA.pkg, inA.context, key);
      const g16ValidForFake = await gc.groth16VerifyCommitted(key, [nymF, nfF, chA, dFake, nonce], fA.pkg.D, fA.pkg.A, fA.pkg.B, fA.pkg.Cp);
      out.forgedDomainSnarkRejected = g16ValidForFake === true && rec('forgedDomainSnarkRejected', rA, 'groth16');
      // both say d_fake
      const inB = loginInput(a.X, dFake);
      const fB = await adversary.prove(inB, wallet);
      out.forgedDomainTranscriptRejected = rec('forgedDomainTranscriptRejected', await V(fB.wire, { ...inB.context, domainHash }), 'domain');
    }

    // 9. G-5: a captured login under another challenge value (same id), or another record.
    const nc = newContext();
    const r1 = await V(a.wire, { ...exp, challenge: nc.challenge });
    const r2 = await V(a.wire, { ...nc, domainHash });
    out.replayUnderNewChallengeRejected = rec('replay (same id, new value)', r1, 'legA') && rec('replay (new record)', r2, 'context');

    // 10. Nf + q must not pass as a second spelling of the banned value.
    const nfPlusQ = toHex(hexToBig(a.wire.nullifier) + Q);
    let parserRefused = false;
    try { ao.parseAuthPackage({ ...a.wire, nullifier: nfPlusQ }); } catch { parserRefused = true; }
    const ch = ao.snarkChallenge(a.X.issuerPk, a.pkg, a.input.context, key);
    const g16Alias = await gc.groth16VerifyCommitted(key, [hexToBig(a.wire.pseudonym), hexToBig(a.wire.nullifier) + Q, ch, domainHash, hexToBig(a.wire.sessionNonce)], a.pkg.D, a.pkg.A, a.pkg.B, a.pkg.Cp);
    out.nullifierPlusQRejected = parserRefused && g16Alias === false;

    // 11–12.
    out.purposeMismatchRejected = rec('purposeMismatchRejected', await V(a.wire, { ...exp, purpose: 'self-revoke' }), 'purpose');
    out.wrongIssuerKeyRejected = rec('wrongIssuerKeyRejected', await V(a.wire, exp, key, b.X.issuerPk));

    // 13. R-3: keys from any other setup are refused before proving or verifying.
    const otherPin = 'f'.repeat(64);
    const refuses = async (fn) => { try { await fn(); return false; } catch (e) { return e instanceof vkpin.VkPinError || e instanceof gc.CommittedKeyError; } };
    out.unpinnedKeysRefused =
      (await refuses(() => vkpin.assertZkeyPinned(zkey, otherPin))) &&
      (await refuses(() => vkpin.assertVkPinned(vk, otherPin))) &&
      (await refuses(() => gc.loadVerifierKey(readJson(PATHS.vkD1), otherPin))) &&
      (await refuses(() => gc.openCommittedProver(zkey, wasm, otherPin))) &&
      (await refuses(() => gc.openCommittedProver(zkey, wasm, VK_PIN)));  // VK_SHA256 alone does not cover δ1

    // 14. Phase 1b: δ1 = identity keeps the pinned vk but makes A deterministic. Refused.
    {
      const { delta1: o1 } = vkpin.readZkeyDeltas(zkey.data).offsets;
      const bad = { type: 'mem', data: new Uint8Array(zkey.data) };
      bad.data.fill(0, o1, o1 + 96);
      let pinPasses = false;
      try { await vkpin.assertZkeyPinned(bad, VK_PIN); pinPasses = true; } catch { /* must pass */ }
      out.malformedZkeyRefused = pinPasses && (await refuses(() => vkpin.assertZkeyWellFormed(bad))) && (await refuses(() => gc.openCommittedProver(bad, wasm, PIN_D1)));
    }

    // 15. G-15: the pinned vk and δ, but the L entry of an internal wire that depends on ms alone
    //     (nullifierHasher.pEx.ark[0].out[1] = ms + const; ms itself is public since A1) replaced.
    //     Its proofs fail verification yet tag ms (test/zkey-query-tamper.test.mjs). Only the self-check stops it.
    {
      const wire = wireOf('main.nullifierHasher.pEx.ark[0].out[1]');
      const entry = wire - (vk.nPublic + 1);
      const lq = zkeySection(zkey.data, 8);
      const tagZkey = { type: 'mem', data: new Uint8Array(zkey.data) };
      tagZkey.data.copyWithin(lq.off + entry * 96, lq.off + (entry + 1) * 96, lq.off + (entry + 2) * 96);
      let opened = null;
      try { opened = await gc.openCommittedProver(tagZkey, wasm, PIN_D1); } catch { /* must open: every key check passes */ }
      let refused = false;
      if (opened) { try { await quiet(() => ao.proveAuth(loginInput(a.X, domainHash), opened)); } catch (e) { refused = e instanceof vkpin.VkPinError; } }
      out.taggingZkeyRefused = opened !== null && refused;
    }

    // 16–18. The ℓ_J alias of the retired Leg C. ms' = ms + ℓ_J opened the SAME Jubjub commitment
    //     C_bj but gave another nullifier; Num2Bits(129) was the only constraint that stopped it.
    //     Since A1 there is no Jubjub commitment and no range check: the circuit ACCEPTS ms' (it is
    //     just another field element), and the D-link rejects it, because Leg A's ms is ms.
    {
      const aliased = (a.X.ms + L_J) % Q;
      const nonce = FieldOperations.randomScalar();
      const nymA = PoseidonHash.hash3(aliased, nonce, domainHash), nfA = PoseidonHash.deriveNullifier(aliased, domainHash);
      out.aliasYieldsNewNullifier = toHex(nfA) !== a.wire.nullifier;
      // aliasKeepsSameCbj → aliasCircuitAccepts (the control that makes the next case mean something):
      // the circuit takes ms' and the Groth16 proof verifies for D' = ms'·IC_ms + v·δ1.
      let circuitAccepts = false;
      try {
        await snarkjs.wtns.calculate({ pseudonym: String(nymA), nullifier: String(nfA), challenge: '1', domainHash: String(domainHash), sessionNonce: String(nonce), masterSecret: String(aliased) }, wasm, { type: 'mem' });
        circuitAccepts = true;
      } catch { circuitAccepts = false; }
      const inA = { ...loginInput(a.X, domainHash, { sessionNonce: nonce }), pseudonym: nymA, nullifier: nfA };
      const f = await adversary.prove(inA, wallet, { msInLink: aliased, msInCircuit: aliased });
      const chF = ao.snarkChallenge(a.X.issuerPk, f.pkg, inA.context, key);
      const g16 = await gc.groth16VerifyCommitted(key, [nymA, nfA, chF, domainHash, nonce], f.pkg.D, f.pkg.A, f.pkg.B, f.pkg.Cp);
      out.aliasCircuitAccepts = circuitAccepts && g16 === true;
      // circuitRejectsAliasedMs → aliasedMsRejected: expected reason changed from "witness refused" to link-D.
      out.aliasedMsRejected = rec('aliasedMsRejected (ms + ℓ_J in D and circuit)', await V(f.wire, expectation(inA)), 'link-D');
    }

    // ── new in A1 ──
    // wrongDelta1Refused: a website key with another δ1 is refused (pin, and the point/pairing checks
    // alone); and the reason it matters: δ1' = IC_ms taken on trust accepts a ban-evasion forgery.
    {
      const vkD1 = readJson(PATHS.vkD1);
      const G1 = bbs.curve.G1;
      const d1 = key.delta1;
      const wrongs = [d1.add(G1.BASE), key.ICms, G1.BASE.multiply(FieldOperations.randomScalar())].map((P) => P.toAffine());
      let allRefused = true;
      for (const P of wrongs) {
        const f = { ...vkD1, vk_delta_1: [P.x.toString(), P.y.toString(), '1'] };
        allRefused &&= (await refuses(() => gc.loadVerifierKey(f, PIN_D1))) && (await refuses(() => gc.loadVerifierKey(f, vkpin.vkHash(f))));
      }
      const msp = FieldOperations.randomMasterSecret();
      const ctx = newContext(), nonce = FieldOperations.randomScalar();
      const nymP = PoseidonHash.hash3(msp, nonce, domainHash), nfP = PoseidonHash.deriveNullifier(msp, domainHash);
      const forged = await adversary.forgeDelta1EqICms(a.X, ctx, domainHash, nonce, msp, nymP, nfP, wallet);
      const onTrust = await V(forged.wire, { ...ctx, domainHash }, { ...key, delta1: key.ICms });
      const pinned = await V(forged.wire, { ...ctx, domainHash });
      reasons['δ1 forgery, on trust (positive control)'] = onTrust.reason ?? 'accepted';
      out.wrongDelta1Refused = allRefused && onTrust.ok === true && rec('δ1 forgery, pinned key', pinned);
    }
    // msInMessageRefused: ms is never in what is sent, and a message that carries it is refused.
    {
      const hits = searchMs([['wire', a.wire], ['binary', JSON.stringify(a.wire)]], a.X.ms);
      let refusedKey = false, refusedSignals = false;
      try { ao.parseAuthPackage({ ...a.wire, masterSecret: a.X.ms.toString() }); } catch { refusedKey = true; }
      try { ao.parseAuthPackage({ ...a.wire, publicSignals: [] }); } catch { refusedSignals = true; }
      const leg = JSON.parse(JSON.stringify(a.wire));
      leg.revealedScalars = { ...leg.revealedScalars, 0: toHex(a.X.ms) };
      leg.legA.revealedIdx = [0, ...leg.legA.revealedIdx];
      const rv = await V(leg);
      out.msInMessageRefused = hits.length === 0 && refusedKey && refusedSignals && rec('ms revealed as attribute 0', rv);
    }
    // cInsteadOfCPrimeRejected: the uncorrected C (C − C' = v·G1 would reveal v) does not verify.
    {
      const inC = loginInput(a.X, domainHash);
      const f = await adversary.prove(inC, wallet, { alsoWithC: true });
      const good = await V(f.wire, expectation(inC));   // control: the same login with C' verifies
      out.cInsteadOfCPrimeRejected = good.ok === true && rec('C instead of C\'', await V(f.wireWithC, expectation(inC)), 'groth16');
    }
    // publicSignalsInRequestRefused: the verifier service refuses a request carrying publicSignals (400).
    {
      const { ChallengeManager, verifyLoginRequest, NonceReplayGuard, loadTrustedIssuers } = verifierService();
      const cm = new ChallengeManager();
      const deps = { challenges: cm, nonces: new NonceReplayGuard(), issuers: loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: a.X.pkHex }), key, domain: DOMAIN, purpose: 'login', banCheck: async () => ({ banned: false }) };
      const login = async () => {
        const c = await quiet(() => cm.generateChallenge({ domain: DOMAIN }));
        const ctx = { challengeId: c.challengeId, challenge: c.challenge, purpose: 'login' };
        const pkg = await ao.proveAuth(loginInput(a.X, domainHash, { ctx }), wallet);
        return JSON.parse(JSON.stringify({ challengeId: c.challengeId, package: ao.toWire(pkg) }));
      };
      const reqGood = await login();
      const good = await quiet(() => verifyLoginRequest(reqGood, deps));
      const req = await login();
      const bad = await quiet(() => verifyLoginRequest({ ...req, publicSignals: ['1', '2', '3', '4', '5'] }, deps));
      reasons['service: request with publicSignals'] = `${bad.status ?? ''} ${bad.reason ?? 'accepted'}`;
      out.publicSignalsInRequestRefused = good.ok === true && bad.ok === false && bad.status === 400 && bad.reason === 'publicSignals';
    }
    return { out, reasons };
  }

  // ── daily IDs: through the wallet's loginTarget and the verifier service's own modules ──────────
  async function dailyCases() {
    const vs = verifierService();
    const { DailyBanStore, contextHashHex } = vs.r('services/daily-bans.ts');
    const X = (await session()).X;
    const DAY = 86400e3, day = utcDay(), out = {}, reasons = {};
    const v = { now: day * DAY + DAY / 2 };
    const clock = () => v.now;
    const cm = new vs.ChallengeManager(undefined, clock), bans = new DailyBanStore(undefined, clock);
    const issuers = vs.loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: X.pkHex });
    const challenge = (idScope) => quiet(() => cm.generateChallenge({ domain: DOMAIN, idScope }));
    const answer = async (c, contextHash) => {
      const pkg = await ao.proveAuth(loginInput(X, contextHash, { ctx: { challengeId: c.challengeId, challenge: c.challenge, purpose: 'login' } }), wallet);
      return JSON.parse(JSON.stringify({ challengeId: c.challengeId, package: ao.toWire(pkg) }));
    };
    const website = async (name, req, idScope) => {
      const r = await quiet(() => vs.verifyLoginRequest(req, {
        challenges: cm, nonces: new vs.NonceReplayGuard(), issuers, key, domain: DOMAIN, purpose: 'login', idScope,
        banCheck: idScope === 'daily' ? async (nf, ctx, d) => bans.check(d, ctx, nf) : async () => ({ banned: false }),
      }));
      reasons[name] = r.ok ? 'accepted' : `${r.status} ${r.reason}`;
      return r;
    };
    /** An honest login: the wallet decides from the challenge, or throws. */
    const honest = async (name, idScope, pins = new IdScopePins()) => {
      const c = await challenge(idScope);
      return website(name, await answer(c, loginTarget(ORIGIN, c, pins, v.now).contextHash), idScope);
    };
    const refuses = (fn, E) => { try { fn(); return false; } catch (e) { return e instanceof E; } };
    const ctx = (d) => PoseidonHash.contextHash(DOMAIN, d);
    const nfHex = (h) => toHex(PoseidonHash.deriveNullifier(X.ms, h));

    const ok = await honest('daily login', 'daily');
    out.dailyLoginAccepted = ok.ok === true && ok.nullifier === nfHex(ctx(day)) && ok.day === day;
    // a login made for yesterday or tomorrow, on today's challenge
    const y = await website('ID of yesterday', await answer(await challenge('daily'), ctx(day - 1)), 'daily');
    const t = await website('ID of tomorrow', await answer(await challenge('daily'), ctx(day + 1)), 'daily');
    out.wrongDayRejected = y.ok === false && t.ok === false && y.reason === 'domain' && t.reason === 'domain';
    out.permanentIdAtDailyVerifierRejected = (await website('permanent ID at a daily website', await answer(await challenge('daily'), domainHash), 'daily')).reason === 'domain';
    out.dailyIdAtPermanentVerifierRejected = (await website('daily ID at a permanent website', await answer(await challenge('permanent'), ctx(day)), 'permanent')).reason === 'domain'
      && (await honest('permanent login', 'permanent')).nullifier === nfHex(domainHash);
    // the wallet: the first ID type a website gets is the only one
    const cd = await challenge('daily'), cp = await challenge('permanent');
    const seen = (c) => { const p = new IdScopePins(); loginTarget(ORIGIN, c, p, v.now); return p; };
    out.permanentAfterDailyRefused = refuses(() => loginTarget(ORIGIN, cp, seen(cd), v.now), IdScopeMismatchError) && loginTarget(ORIGIN, cp, seen(cp), v.now).contextHash === domainHash;
    out.dailyAfterPermanentRefused = refuses(() => loginTarget(ORIGIN, cd, seen(cp), v.now), IdScopeMismatchError) && loginTarget(ORIGIN, cd, seen(cd), v.now).contextHash === ctx(day);
    out.walletRefusesAnotherDay = [day - 1, day + 1].every((d) => refuses(() => loginTarget(ORIGIN, { ...cd, day: d }, new IdScopePins(), v.now), DayMismatchError));
    // a ban holds for the rest of its day and no longer
    bans.ban(DOMAIN, day, ok.nullifier);
    const same = await honest('banned, same day', 'daily');
    v.now += DAY;
    const next = await honest('banned, next day', 'daily');
    out.dailyBanExpires = same.ok === false && same.status === 403 && next.ok === true && next.nullifier === nfHex(ctx(day + 1)) && bans.check(day + 1, contextHashHex(DOMAIN, day + 1), next.nullifier).banned === false;
    // 23:59:58 → 00:00:03
    v.now = (day + 2) * DAY - 2000;
    const c = await challenge('daily');
    v.now += 5000;
    const mid = await website('across midnight', await answer(c, loginTarget(ORIGIN, c, new IdScopePins(), v.now).contextHash), 'daily');
    out.loginAcrossMidnightAccepted = mid.ok === true && mid.day === day + 1;
    return { out, reasons };
  }

  // ── storage: a full-size secret from MasterSecretManager, and one stored under the 128-bit rule ──
  async function storedSecrets() {
    const m = new Map();
    const keyStore = { getPassword: async (s, a) => m.get(`${s}:${a}`) ?? null, setPassword: async (s, a, p) => { m.set(`${s}:${a}`, p); }, deletePassword: async (s, a) => m.delete(`${s}:${a}`) };
    const mgr = new MasterSecretManager({ keyStore });
    const res = {};
    await quiet(() => mgr.generateMasterSecret('did:example:new'));
    const msNew = await quiet(() => mgr.getMasterSecret('did:example:new'));
    const sNew = await session(msNew);
    res.fullSizeFromManager = msNew >= 1n << 128n && msNew < Q && sNew.pkg.nullifier.length === 64;
    // A v2 blob exactly as storeMasterSecret wrote it between 2026-08 and 2026-12-26 (ban-model-a:
    // msBits 128, AES-256-GCM under the keychain KEK, AAD "halp-ms-v2|<did>|<metadata JSON>").
    const did = 'did:example:old';
    const kek = Buffer.from(m.get('halp-credential-system:kek:v2'), 'base64');
    const old = BigInt('0x' + randomBytes(16).toString('hex'));
    const metadata = JSON.stringify({ msBits: 128, createdAt: Date.parse('2026-10-01T00:00:00Z'), version: 2 });
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', kek, iv);
    c.setAAD(Buffer.from(`halp-ms-v2|${did}|${metadata}`, 'utf8'));
    const ct = Buffer.concat([c.update(Buffer.from(FieldOperations.scalarToBytes(old))), c.final()]);
    m.set(`halp-credential-system:ms:${did}`, JSON.stringify({ version: 2, alg: 'A256GCM', iv: iv.toString('hex'), authTag: c.getAuthTag().toString('hex'), ciphertext: ct.toString('hex'), metadata }));
    const msOld = await quiet(() => mgr.getMasterSecret(did));
    const sOld = await session(msOld);
    res.stored128BitSecretLogsIn = msOld === old && sOld.pkg.nullifier.length === 64;
    return res;
  }

  // ── run ────────────────────────────────────────────────────────────────────
  const keys = ['prepare', 'expected', 'issue', 'prove', 'proveLegs', 'wtns', 'snarkProve', 'snarkSelfVerify', 'parse', 'verify', 'verifyLegs', 'verifySnark'];
  const acc = Object.fromEntries(keys.map((k) => [k, []]));
  const accDaily = Object.fromEntries(keys.map((k) => [k, []]));
  let sizes = null;
  // One unmeasured session first: @noble/curves and snarkjs build lazy tables on first use.
  await session();
  await session(undefined, 'daily');
  const daily = async () => {
    const r = await session(undefined, 'daily');
    for (const k of keys) accDaily[k].push(r.t[k]);
    if (Object.entries(r.sizes).some(([k, x]) => k !== 'wireJson' && sizes && x !== sizes[k])) throw new Error('a daily login has another size');
  };
  for (let i = 0; i < RUNS; i++) {
    if (i % 2) await daily(); // alternate which of the two goes first
    const r = await session();
    if (r.X.ms < 1n << 128n) throw new Error('a new master secret is below 2^128 (expected uniform mod q)');
    for (const k of keys) acc[k].push(r.t[k]);
    sizes = r.sizes;
    if (!(i % 2)) await daily();
    console.log(`  run ${i + 1}/${RUNS}: prove=${r.t.prove.toFixed(0)} ms (legs ${r.t.proveLegs.toFixed(0)}, wtns ${r.t.wtns.toFixed(0)}, groth16 ${r.t.snarkProve.toFixed(0)}, self-check ${r.t.snarkSelfVerify.toFixed(0)})  verify=${r.t.verify.toFixed(0)} ms`);
  }

  console.log('\n  stored secrets (MasterSecretManager)...');
  const storage = await storedSecrets();
  for (const [k, v] of Object.entries(storage)) console.log(`    ${v ? '✓' : '✗'} ${k}`);
  if (!Object.values(storage).every(Boolean)) throw new Error('a stored-secret login failed');

  console.log('\n  running rejection cases (each must be rejected)...');
  const { out: neg, reasons } = await negatives();
  for (const [k, v] of Object.entries(neg)) console.log(`    ${v ? '✓' : '✗'} ${k}`);
  console.log('  reasons: ' + Object.entries(reasons).map(([k, v]) => `${k} → ${v}`).join('; '));
  if (!Object.values(neg).every(Boolean)) throw new Error('a rejection case did NOT reject (or a control failed) — binding is broken');

  console.log('\n  daily IDs (wallet loginTarget + verifier service)...');
  const { out: dailyOut, reasons: dailyReasons } = await dailyCases();
  for (const [k, v] of Object.entries(dailyOut)) console.log(`    ${v ? '✓' : '✗'} ${k}`);
  console.log('  answers: ' + Object.entries(dailyReasons).map(([k, v]) => `${k} → ${v}`).join('; '));
  if (!Object.values(dailyOut).every(Boolean)) throw new Error('a daily-ID case failed');

  const S = Object.fromEntries(Object.entries(acc).map(([k, v]) => [k, stats(v)]));
  const SD = Object.fromEntries(Object.entries(accDaily).map(([k, v]) => [k, stats(v)]));
  console.log('\n WALLET (proveAuth)');
  show('total (wall clock)', S.prove);
  show('  Leg A + D-link + C\'', S.proveLegs);
  show('  witness', S.wtns);
  show('  Groth16 prove', S.snarkProve);
  show('  self-check (G-15)', S.snarkSelfVerify);
  console.log('\n WEBSITE');
  show('parseAuthPackage', S.parse);
  show('verifyLogin total (wall clock)', S.verify);
  show('  context + Leg A + D-link', S.verifyLegs);
  show('  committed Groth16', S.verifySnark);
  console.log('\n DAILY ID AGAINST PERMANENT ID (same runs, alternating)');
  show('wallet proveAuth, permanent', S.prove);
  show('wallet proveAuth, daily', SD.prove);
  show('website verifyLogin, permanent', S.verify);
  show('website verifyLogin, daily', SD.verify);
  show('wallet prepare, permanent', S.prepare);
  show('wallet prepare, daily', SD.prepare);
  show('website expected hash, permanent', S.expected);
  show('website expected hash, daily', SD.expected);
  console.log('\n ISSUANCE (one-time, off the login path)');
  show('blind issue + unblind', S.issue);
  console.log('\n LOGIN SIZE');
  console.log(`   Leg A  BBS+ hidden-ms proof          : ${sizes.legA.toLocaleString()} B`);
  console.log(`   Groth16 A, B, C' (compressed)        : ${sizes.groth16.toLocaleString()} B`);
  console.log(`   D-link D, T_D, z_v                   : ${sizes.link.toLocaleString()} B`);
  console.log(`   public values (P, Nf, dh, nonce, ch) : ${sizes.publics.toLocaleString()} B`);
  console.log(`   ${'TOTAL binary'.padEnd(37)}: ${sizes.binaryTotal.toLocaleString()} B`);
  console.log(`   (wire JSON as sent: ${sizes.wireJson.toLocaleString()} B)`);

  const snarkThreads = globalThis.curve_bls12381?.tm?.concurrency ?? null;
  const out = {
    generatedAt: new Date().toISOString(),
    platform: {
      node: process.version, cpu: cpus()[0].model.trim(), cores: cpus().length,
      memGiB: +(totalmem() / 2 ** 30).toFixed(1), loadavgAtEnd: loadavg(),
      // Leg A and the D-link are single-threaded JavaScript (noble); snarkjs proves and verifies with a worker pool.
      snarkThreads,
      runtime: `Leg A, D-link: single-threaded JavaScript; Groth16: snarkjs/ffjavascript, ${snarkThreads ?? '?'} thread(s)`,
    },
    config: {
      design: 'A1 (committed-input Groth16, D-link; no Leg C)', runs: RUNS, warmup: 1, msBits: FieldOperations.MS_BITS_FULL,
      revocation: 'verifier ban list (not in circuit)', revealedAttributes: 1, hiddenMessages: (sizes.legA - 5 * 48 - 4 * 32) / 32,
      // read from the r1cs the run proved with
      constraints: r1csInfo.nConstraints, nPublic: vk.nPublic, curve: vk.curve, vkSha256D1: PIN_D1,
    },
    timings_ms: S,
    timings_daily_ms: SD,
    sizes_bytes: sizes,
    storedSecrets: storage,
    negativeTests: neg,
    rejectionReasons: reasons,
    dailyCases: dailyOut,
    dailyAnswers: dailyReasons,
    note: 'Every value measured in-process against the repository circuit artifacts (dev keys). prove and verify are wall clock of proveAuth / verifyLogin; parse is separate.',
  };
  writeFileSync(OUT_FILE, JSON.stringify(out, null, 2));
  console.log(`\n  → ${OUT_FILE} written`);
  console.log('='.repeat(98));
}

main().then(() => process.exit(0)).catch((e) => { console.error('\nFAILED:', e.message); process.exit(1); });
