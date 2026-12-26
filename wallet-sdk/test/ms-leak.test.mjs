/**
 * A1 (2026-12-26): ms stays in the wallet. ms is a public input of the A1 circuit, so snarkjs puts
 * it into publicSignals[5]; proveAuth must drop it, and nothing else may carry it. Ported from
 * scratch/leg-c-checks/check2-ms-leak.mjs onto the real SDK path (proveAuth, toWire, verifyLogin)
 * and the verifier service's verifyLoginRequest.
 *
 * Searched for ms (test/lib/ms-search.mjs): decimal, hex, base64/base64url, raw bytes big- and
 * little-endian at 32 B, 16 B and minimal length, −ms mod q, and the tags ms·G1, ms·h1, ms·G_J,
 * ms·IC_ms (D without its blinding). Haystacks: the HTTP request body (JSON text and its bytes),
 * a binary encoding of the login, everything printed by wallet and verifier, the objects proveAuth,
 * verifyLogin and verifyLoginRequest return, error messages and stacks, snarkjs logger output.
 * Positive controls: the search fails when ms is put in on purpose, one encoding at a time.
 *
 * Prints names, counts and booleans only. Run:  node test/ms-leak.test.mjs
 */
import { strict as assert } from 'node:assert';
import { randomBytes } from 'crypto';
import {
  ao, gc, vkpin, snarkjs, PoseidonHash, FieldOperations, Q, PATHS, mem, readPin, openWallet, verifierKey,
  issue, newContext, loginInput, expectation, adversary, zkeySection, verifierService, quiet,
} from './lib/a1-fixtures.mjs';
import { searchMs, msPatterns, capture } from './lib/ms-search.mjs';
import { require, toHex } from './lib/a1-fixtures.mjs';

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();
const wallet = await openWallet();
const key = verifierKey();
const vs = verifierService();
const tags = (c) => [['ms·IC_ms (D without its blinding)', gc.mulG1(key.ICms, c.ms).toHex(true)]];

/** Points as compressed hex, bigints as decimal: how a return value would be logged or stored. */
const view = (o) => JSON.parse(JSON.stringify(o, function (k, v) {
  const raw = this[k];
  if (raw && typeof raw === 'object' && typeof raw.toHex === 'function') return raw.toHex(true);
  return typeof v === 'bigint' ? v.toString() : v;
}));

/** A compact binary encoding of a wire login (points compressed, scalars 32 B, u32 lengths). */
function encodeLoginBinary(wire) {
  const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(Number(n)); return b; };
  const lp = (s) => Buffer.concat([u32(Buffer.byteLength(s)), Buffer.from(s, 'utf8')]);
  const hx = (h) => Buffer.from(h, 'hex');
  const a = wire.legA;
  const parts = [u32(wire.v), lp(wire.challengeId), lp(wire.purpose), hx(a.Aprime), hx(a.Abar), hx(a.d), hx(a.C1), hx(a.C2),
    hx(a.eHat), hx(a.r2Hat), hx(a.r3Hat), hx(a.sHat), u32(a.L), u32(a.revealedIdx.length), ...a.revealedIdx.map(u32)];
  const hk = Object.keys(a.mHat).map(Number).sort((x, y) => x - y);
  parts.push(u32(hk.length)); for (const k of hk) parts.push(u32(k), hx(a.mHat[String(k)]));
  parts.push(hx(wire.D), hx(wire.TD), hx(wire.zv), hx(wire.A), hx(wire.B), hx(wire.Cp), hx(wire.pseudonym), hx(wire.nullifier), hx(wire.domainHash), hx(wire.sessionNonce));
  const rk = Object.keys(wire.revealedScalars).map(Number).sort((x, y) => x - y);
  parts.push(u32(rk.length)); for (const k of rk) parts.push(u32(k), hx(wire.revealedScalars[String(k)]));
  return new Uint8Array(Buffer.concat(parts));
}

/** One login, wallet → HTTP body → verifier service (in process), with all output captured. */
async function login(X, domain) {
  const dh = await PoseidonHash.domainHashAsync(domain);
  const cm = new vs.ChallengeManager();
  const deps = { challenges: cm, nonces: new vs.NonceReplayGuard(), issuers: vs.loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: X.pkHex }), key, domain, purpose: 'login', banCheck: async () => ({ banned: false }) };
  const cap = await capture(async () => {
    const ch = await cm.generateChallenge({ domain });
    const input = loginInput(X, dh, { ctx: { challengeId: ch.challengeId, challenge: ch.challenge, purpose: 'login' } });
    const timings = {};
    const pkg = await ao.proveAuth(input, wallet, timings);
    const body = JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg) });
    const direct = await ao.verifyLogin(X.issuerPk, ao.parseAuthPackage(JSON.parse(body).package), expectation(input), key);
    const served = await vs.verifyLoginRequest(JSON.parse(body), deps);
    return { pkg, body, direct, served, timings };
  });
  if (cap.error || !cap.result.direct.ok || !cap.result.served.ok) throw new Error(`honest login failed: ${cap.error ? 'threw ' + cap.error.constructor.name : ''} direct ${cap.result?.direct?.reason ?? 'ok'} served ${cap.result?.served?.reason ?? 'ok'}`);
  const { pkg, body, direct, served, timings } = cap.result;
  const wire = JSON.parse(body).package;
  return { wire, body, bin: encodeLoginBinary(wire), logs: cap.text, returned: view({ pkg, direct, served, timings }) };
}
const hay = (l, t) => [
  [`${t} HTTP body (JSON text and its UTF-8 bytes)`, l.body],
  [`${t} binary encoding`, l.bin],
  [`${t} everything printed by wallet + verifier`, l.logs],
  [`${t} objects returned by proveAuth, verifyLogin, verifyLoginRequest`, l.returned],
];

console.log('\n=== what leaves the wallet in honest logins ===');
let big = 0n; while (big < 1n << 254n) big = FieldOperations.randomMasterSecret();
const X = issue(), Y = issue(), W = issue(big), O = issue(BigInt('0x' + randomBytes(16).toString('hex')));
const lx1 = await login(X, 'bank.example'), lx2 = await login(X, 'shop.example'), ly = await login(Y, 'bank.example');
const lw = await login(W, 'bank.example'), lo = await login(O, 'bank.example');
const P = msPatterns(X.ms, tags(X));
assert.ok(P.text.length >= 20 && P.bytes.length >= 8);
ok(`the search covers ${P.text.length} text and ${P.bytes.length} byte encodings of ms`);
for (const [c, ls, t] of [[X, [lx1, lx2], 'X'], [Y, [ly], 'Y'], [W, [lw], 'W (ms ≥ 2^254)'], [O, [lo], 'O (old 128-bit ms)']]) {
  const hits = searchMs(ls.flatMap((l, k) => hay(l, `${t} login ${k + 1}`)), c.ms, tags(c));
  assert.deepEqual(hits, [], hits.join('; '));
  ok(`no encoding of ${t}'s ms in ${ls.length * 4} haystacks (body, bytes, output, return values)`);
}
{
  const hits = searchMs([...hay(lx1, 'X1'), ...hay(lx2, 'X2'), ...hay(lw, 'W')], Y.ms, tags(Y));
  assert.deepEqual(hits, []);
  ok("cross-check: Y's ms is not in X's or W's logins");
  const eq = Object.keys(lx1.wire).filter((k) => JSON.stringify(lx1.wire[k]) === JSON.stringify(lx2.wire[k]));
  assert.ok(eq.every((k) => ['v', 'purpose', 'revealedScalars'].includes(k)), eq.join(', '));
  ok(`only fixed or revealed fields repeat across one holder's logins at two domains (${eq.join(', ')})`);
  const body = JSON.parse(lx1.body);
  assert.deepEqual(Object.keys(body).sort(), ['challengeId', 'package']);
  assert.ok(!('publicSignals' in body.package) && !('proof' in body.package) && !('C' in body.package));
  ok('the HTTP body is exactly { challengeId, package }: no proof, publicSignals or C');
}

console.log('\n=== error paths ===');
{
  const i = loginInput(X, await PoseidonHash.domainHashAsync('bank.example'), { msCircuit: X.ms });
  const bad = { ...i, pseudonym: (i.pseudonym + 1n) % Q }; // P inconsistent → circom "Assert Failed"
  const cap = await capture(() => ao.proveAuth(bad, wallet));
  assert.ok(cap.error);
  assert.deepEqual(searchMs([['witness failure: output + error + stack', cap.text]], X.ms, tags(X)), []);
  ok('failed witness (circom Assert Failed) inside proveAuth: error and output carry no ms');
}
{
  const z = mem(PATHS.zkey).data, sec = zkeySection(z, 8);
  const tag = { type: 'mem', data: new Uint8Array(z) };
  tag.data.copyWithin(sec.off + 4 * 96, sec.off + 5 * 96, sec.off + 6 * 96);
  const tagged = { ...wallet, prover: await vkpin.openPinnedProver(tag, readPin(PATHS.pin)) };
  const cap = await capture(() => ao.proveAuth(loginInput(X, PoseidonHash.domainHash('bank.example')), tagged));
  assert.ok(cap.error instanceof vkpin.VkPinError);
  assert.deepEqual(searchMs([['self-check refusal: output + error', cap.text]], X.ms, tags(X)), []);
  ok('self-check refusal (VkPinError, G-15) inside proveAuth: error and output carry no ms');
}
{
  const cap = await capture(() => ao.proveAuth({ ...loginInput(X, PoseidonHash.domainHash('bank.example')), ms: Q + 1n }, wallet));
  assert.ok(cap.error);
  assert.deepEqual(searchMs([['invalid-ms refusal', cap.text]], X.ms, tags(X)), []);
  assert.deepEqual(searchMs([['invalid-ms refusal', cap.text]], Q + 1n), []);
  ok('proveAuth refusing an out-of-range ms: the error carries neither that value nor ms');
}
{
  const texts = [];
  const e = { challengeId: lx1.wire.challengeId, challenge: '0'.repeat(64), purpose: 'login', domainHash: PoseidonHash.domainHash('bank.example') };
  for (const w of [{ ...lx1.wire, nullifier: lx2.wire.nullifier }, { ...lx1.wire, D: ly.wire.D }, { ...lx1.wire, Cp: lx2.wire.Cp }, { ...lx1.wire, zv: 'zz' }]) {
    const cap = await capture(async () => { try { return await ao.verifyLogin(X.issuerPk, ao.parseAuthPackage(w), e, key); } catch (err) { return { thrown: String(err?.message) }; } });
    texts.push(cap.text + JSON.stringify(cap.result ?? {}));
  }
  assert.deepEqual(searchMs([['verifier rejections (output + returned reasons)', texts.join('\n')]], X.ms, tags(X)), []);
  ok('verifier rejections and parse errors carry no ms');
}
{
  // snarkjs with a logger at every level, on a proof whose publicSignals hold ms, and a failing verify.
  const i = loginInput(X, PoseidonHash.domainHash('bank.example'));
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: String(i.pseudonym), nullifier: String(i.nullifier), challenge: '7', domainHash: String(i.domainHash), sessionNonce: String(i.sessionNonce), masterSecret: String(X.ms) }, mem(PATHS.wasm), w);
  let lines = '';
  const logger = Object.fromEntries(['debug', 'info', 'warn', 'error', 'log'].map((l) => [l, (...a) => { lines += a.map(String).join(' ') + '\n'; }]));
  const cap = await capture(async () => {
    const { proof, publicSignals } = await snarkjs.groth16.prove(mem(PATHS.zkey), w, logger);
    const good = await snarkjs.groth16.verify(key.vk, publicSignals, proof, logger);
    const bad = await snarkjs.groth16.verify(key.vk, publicSignals.map((x, k) => (k === 0 ? String(BigInt(x) + 1n) : x)), proof, logger);
    return { good, bad, hasMs: publicSignals[gc.IDX_MS] === String(X.ms) };
  });
  assert.ok(cap.result?.good === true && cap.result?.bad === false);
  assert.deepEqual(searchMs([['snarkjs logger lines', lines], ['snarkjs console output', cap.text]], X.ms, tags(X)), []);
  ok(`snarkjs with a logger (debug mode), passing and failing verify: no ms logged (${lines.split('\n').length - 1} logger lines)`);
  assert.equal(cap.result.hasMs, true);
  ok('control: snarkjs publicSignals DOES hold ms (index 5) inside the wallet — proveAuth must and does drop it');
}

console.log('\n=== daily IDs (docs/daily-ids.md) ===');
{
  const { loginTarget, IdScopePins, NullifierManager, utcDay } = require('./dist/index.js');
  const cm = new vs.ChallengeManager();
  const nf = (dh) => toHex(PoseidonHash.deriveNullifier(X.ms, dh));
  const cap = await capture(async () => {
    const ch = await cm.generateChallenge({ domain: 'bank.example', idScope: 'daily' });
    const target = loginTarget('https://bank.example', ch, new IdScopePins());
    const input = loginInput(X, target.contextHash, { ctx: { challengeId: ch.challengeId, challenge: ch.challenge, purpose: 'login' } });
    const pkg = await ao.proveAuth(input, wallet);
    const body = JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg) });
    const served = await vs.verifyLoginRequest(JSON.parse(body), { challenges: cm, nonces: new vs.NonceReplayGuard(), issuers: vs.loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: X.pkHex }), key, domain: 'bank.example', purpose: 'login', idScope: 'daily', banCheck: async () => ({ banned: false }) });
    let refused = '';
    try { loginTarget('https://bank.example', { ...ch, day: ch.day - 1 }, new IdScopePins()); } catch (e) { refused = String(e.stack); }
    return { ch, target, pkg, body, served, refused };
  });
  assert.equal(cap.error, undefined);
  const { ch, target, pkg, body, served, refused } = cap.result;
  assert.equal(served.ok, true);
  assert.ok(refused.includes('DayMismatchError'));
  const l = { body, bin: encodeLoginBinary(JSON.parse(body).package), logs: cap.text, returned: view({ ch, target, pkg, served, refused }) };
  const hits = searchMs(hay(l, 'daily login'), X.ms, tags(X));
  assert.deepEqual(hits, [], hits.join('; '));
  ok('a daily login (body, bytes, output, return values, the wallet\'s refusal of another day) carries no encoding of ms');
  const all = [l.body, l.logs, JSON.stringify(l.returned)].join('\n');
  assert.equal(all.includes(nf(PoseidonHash.domainHash('bank.example'))), false);
  assert.equal(all.includes(nf(PoseidonHash.contextHash('bank.example', ch.day))), true);
  ok('it does not carry the permanent ID of the same website either (control: the daily ID is found)');
  const day = utcDay();
  const nm = await capture(() => NullifierManager.deriveDailyNullifier(X.ms, 'bank.example', day));
  assert.equal(nm.error, undefined);
  assert.deepEqual(searchMs([['NullifierManager output', nm.text]], X.ms, tags(X)), []);
  ok('NullifierManager.deriveDailyNullifier prints no encoding of ms');
}

console.log('\n=== positive controls: the search fails when ms is put in on purpose ===');
{
  const body = JSON.parse(lx1.body);
  const ps = ['1', '2', '3', '4', '5', String(X.ms)];
  assert.ok(searchMs([['body with publicSignals', { ...body, publicSignals: ps }]], X.ms).length > 0);
  ok('a body that also carries snarkjs-style publicSignals is caught');
  let missed = [];
  for (const [n, p] of P.text) if (!searchMs([['inject', { ...body, extra: p }]], X.ms, tags(X)).some((h) => h.endsWith(`: ${n}`))) missed.push(n);
  assert.deepEqual(missed, []);
  ok(`each of the ${P.text.length} text encodings, injected alone into the JSON body, is caught`);
  missed = [];
  for (const [n, b] of P.bytes) {
    const inj = new Uint8Array(lx1.bin.length + b.length); inj.set(lx1.bin); inj.set(b, lx1.bin.length);
    if (!searchMs([['inject', inj]], X.ms, tags(X)).some((h) => h.endsWith(`: ${n}`))) missed.push(n);
  }
  assert.deepEqual(missed, []);
  ok(`each of the ${P.bytes.length} byte encodings, appended alone to the binary login, is caught`);
  const mid = new Uint8Array(lx1.bin); mid.set(P.bytes.find(([n]) => n === 'bytes little-endian 32 B')[1], 100);
  assert.ok(searchMs([['inject', mid]], X.ms).some((h) => h.includes('little-endian 32 B')));
  ok('little-endian 32 B ms written over bytes 100..131 of the binary login is caught');
  const leakC = await adversary.prove(loginInput(X, PoseidonHash.domainHash('bank.example')), wallet, { sendC: true, v: 0n });
  assert.ok(searchMs([['login with C and v = 0', leakC.wire]], X.ms, tags(X)).some((h) => h.includes('ms·IC_ms')));
  ok('a login with v = 0 (D = ms·IC_ms, the static tag) is caught by the ms·IC_ms pattern');
  const c1 = await capture(() => { console.log('debug', X.ms); });
  const c2 = await capture(() => { throw new Error('bad input ' + X.ms.toString(16)); });
  assert.ok(searchMs([['log', c1.text]], X.ms).length > 0 && searchMs([['err', c2.text]], X.ms).length > 0);
  ok('ms printed by console.log, or put in an error message, inside capture() is caught');
}

console.log(`\n${passed} passed`);
process.exit(0);
