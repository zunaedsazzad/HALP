/**
 * Daily IDs, end to end (docs/daily-ids.md): the real SDK, the real circuit and keys, and the
 * verifier service's own modules, routes and process. Every refusal has a positive control: the same
 * thing, right, is accepted, or the check left out lets it through.
 *
 * Time is injected (ChallengeManager and DailyBanStore take a clock; for the routes Date.now is
 * replaced), so midnight is tested without waiting for it. The last group runs the real process.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/daily-login.test.mjs
 */
import { strict as assert } from 'node:assert';
import { createServer } from 'http';
import { createServer as tcpServer } from 'net';
import { spawn } from 'child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { ao, snarkjs, PATHS, PIN_D1, PoseidonHash, ROOT, SDK, issue, loginInput, mem, openWallet, quiet, require, toHex, hexToBig, verifierKey, verifierService } from './lib/a1-fixtures.mjs';
import { searchMs, capture } from './lib/ms-search.mjs';

const sdk = require(resolve(SDK, 'dist/index.js'));
const vs = verifierService();
const { DailyBanStore, DayEndedError, PRUNE_AFTER_MS, contextHashHex, dailyBans, _resetDailyBansForTests } = vs.r('services/daily-bans.ts');
const { FileDayLogs, configureStores, _resetStoresForTests } = vs.r('services/stores.ts');
const { loadVerifierIdScope } = vs.r('services/verifier-domain.ts');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();
const wallet = await openWallet();
const key = verifierKey();
const X = issue(), Y = issue(undefined, { pkHex: X.pkHex, skHex: X.skHex });
const DOMAIN = 'bank.example', URL_ = 'https://bank.example/login';
const HOUR = 3600e3, DAY = 86400e3;
const day = 20813, start = day * DAY, noon = start + 12 * HOUR; // 2026-12-26
const NfDay = (H, d, dom = DOMAIN) => toHex(PoseidonHash.deriveNullifier(H.ms, PoseidonHash.contextHash(dom, d)));
const NfPerm = (H, dom = DOMAIN) => toHex(PoseidonHash.deriveNullifier(H.ms, PoseidonHash.domainHash(dom)));
const tmp = mkdtempSync(join(tmpdir(), 'halp-daily-'));

/** One verifier with its own clock, nonce list and bans. */
function verifier({ idScope = 'daily', domain = DOMAIN, now = noon, logs } = {}) {
  const v = { now, domain, idScope };
  const clock = () => v.now;
  v.challenges = new vs.ChallengeManager(undefined, clock);
  v.bans = new DailyBanStore(logs, clock);
  v.nonces = new vs.NonceReplayGuard();
  v.challenge = () => quiet(() => v.challenges.generateChallenge({ domain, idScope }));
  v.deps = (over = {}) => ({
    challenges: v.challenges, nonces: v.nonces, issuers: [X.issuerPk], key, domain, purpose: 'login', idScope,
    banCheck: idScope === 'daily'
      ? async (nf, ctx, d) => v.bans.check(d, ctx, nf)
      : async () => ({ banned: false }),
    ...over,
  });
  v.verify = (body, over) => quiet(() => vs.verifyLoginRequest(body, v.deps(over)));
  return v;
}
/** The wallet: decide what to prove for (or refuse), then prove. `target` overrides the decision (an attacker). */
async function login(H, ch, { now, pins = new sdk.IdScopePins(), url = URL_, purpose = 'login', target } = {}) {
  const t = target ?? sdk.loginTarget(url, ch, pins, now);
  const pkg = await ao.proveAuth(loginInput(H, t.contextHash, { ctx: { challengeId: ch.challengeId, challenge: ch.challenge, purpose } }), wallet);
  return JSON.parse(JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg) }));
}

console.log('\n=== the circuit computes the same daily IDs ===');
{
  const wasm = mem(PATHS.wasm), T = PoseidonHash.TAG_DAILY;
  // The circuit asserts P = Poseidon(masterSecret, sessionNonce, domainHash) and Nf = Poseidon(masterSecret, domainHash).
  const circuit = async (m, nonce, dh, P, Nf) => quiet(() => snarkjs.wtns.calculate({ pseudonym: `${P}`, nullifier: `${Nf}`, challenge: '1', domainHash: `${dh}`, sessionNonce: `${nonce}`, masterSecret: `${m}` }, wasm, { type: 'mem' }).then(() => true, () => false));
  const dh = PoseidonHash.domainHash(DOMAIN), ctx = PoseidonHash.contextHash(DOMAIN, day), d = BigInt(day);
  assert.equal(await circuit(T, dh, d, ctx, PoseidonHash.hash2(T, d)), true);
  assert.equal(await circuit(T, dh, d, ctx + 1n, PoseidonHash.hash2(T, d)), false);
  const nf = hexToBig(NfDay(X, day));
  assert.equal(await circuit(X.ms, 5n, ctx, PoseidonHash.hash3(X.ms, 5n, ctx), nf), true);
  assert.equal(await circuit(X.ms, 5n, ctx, PoseidonHash.hash3(X.ms, 5n, ctx), nf + 1n), false);
  ok('contextHash and Nf_day satisfy the unchanged circuit; either one off by 1 does not');
}

console.log('\n=== a website with daily IDs ===');
const v = verifier();
const pins = new sdk.IdScopePins();
let today;
{
  const ch = await v.challenge();
  assert.deepEqual([ch.idScope, ch.day], ['daily', day]);
  const body = await login(X, ch, { now: v.now, pins });
  assert.deepEqual(Object.keys(body).sort(), ['challengeId', 'package']);
  const r = await v.verify(body);
  assert.equal(r.ok, true, r.reason);
  assert.deepEqual([r.nullifier, r.idScope, r.day], [NfDay(X, day), 'daily', day]);
  today = r;
  ok('login accepted; the website gets exactly Nf_day, the ID type and the day');
  v.now = start + 23 * HOUR;
  const again = await v.verify(await login(X, await v.challenge(), { now: v.now, pins }));
  assert.equal(again.nullifier, today.nullifier);
  assert.notEqual(again.pseudonym, today.pseudonym);
  const other = await v.verify(await login(Y, await v.challenge(), { now: v.now }));
  assert.equal(other.ok, true, other.reason);
  assert.notEqual(other.nullifier, today.nullifier);
  ok('the same holder the same day: same ID, new pseudonym; another holder: another ID');
  v.now = noon + DAY;
  const next = await v.verify(await login(X, await v.challenge(), { now: v.now, pins }));
  assert.deepEqual([next.ok, next.day, next.nullifier], [true, day + 1, NfDay(X, day + 1)]);
  assert.notEqual(next.nullifier, today.nullifier);
  ok('the next day: another ID');
  const text = JSON.stringify([body, today, again, next]);
  assert.equal(text.includes(NfPerm(X)), false);
  assert.equal(text.includes(NfDay(X, day)), true);
  ok('nothing the website receives holds the permanent ID (control: the daily ID is found in it)');
  v.now = noon;
}

console.log('\n=== the verifier refuses an ID for anything but its own day, type and domain ===');
{
  const permDh = PoseidonHash.domainHash(DOMAIN);
  const ctxOf = (d, dom = DOMAIN) => PoseidonHash.contextHash(dom, d);
  const cases = [
    ['yesterday', ctxOf(day - 1)], ['tomorrow', ctxOf(day + 1)], ['the permanent ID', permDh], ['another website, same day', ctxOf(day, 'shop.example')],
  ];
  for (const [name, contextHash] of cases) {
    const ch = await v.challenge();
    const body = await login(X, ch, { target: { contextHash } });
    const pkg = ao.parseAuthPackage(body.package);
    const expected = { challengeId: ch.challengeId, challenge: ch.challenge, purpose: 'login' };
    // control: the package itself is a perfect login for the value it was made for
    assert.equal((await ao.verifyLogin(X.issuerPk, pkg, { ...expected, domainHash: contextHash }, key)).ok, true, name);
    const r = await v.verify(body);
    assert.deepEqual([r.ok, r.status], [false, 401], name);
  }
  ok(`${cases.map((c) => c[0]).join(', ')}: all → 401 (control: each package verifies for the value it was made for)`);
  const p = verifier({ idScope: 'permanent' });
  const chp = await p.challenge();
  assert.equal('idScope' in chp || 'day' in chp, false);
  assert.equal((await p.verify(await login(X, chp, { target: { contextHash: ctxOf(day) } }))).ok, false);
  const good = await p.verify(await login(X, await p.challenge(), { now: noon }));
  assert.deepEqual([good.ok, good.nullifier, good.idScope, 'day' in good], [true, NfPerm(X), 'permanent', false]);
  ok('a verifier with permanent IDs refuses a daily one (control: it accepts the permanent one, unchanged)');
  const mk = async () => login(X, await v.challenge(), { now: noon });
  assert.deepEqual(await v.verify(await mk(), { idScope: undefined }), { ok: false, status: 401, reason: 'challenge-scope' });
  assert.deepEqual(await v.verify(await mk(), { idScope: 'permanent' }), { ok: false, status: 401, reason: 'challenge-scope' });
  const withRecord = async (change) => {
    const body = await mk();
    return v.verify(body, { challenges: { consume: (id) => { const c = v.challenges.consume(id); return c.valid ? { valid: true, challenge: change({ ...c.challenge }) } : c; } } });
  };
  for (const bad of [{ day: undefined }, { day: 1.5 }, { day: -1 }, { day: String(day) }]) assert.equal((await withRecord((c) => ({ ...c, ...bad }))).reason, 'challenge-scope');
  assert.equal((await withRecord((c) => c)).ok, true);
  ok('a record of the other type, or a daily record without a valid day → 401 challenge-scope (control: the untouched record passes)');
}

console.log('\n=== the wallet refuses before it proves ===');
{
  const ch = await v.challenge();
  const refuse = (over, now, p, E) => assert.throws(() => sdk.loginTarget(URL_, { ...ch, ...over }, p, now), E);
  refuse({ day: day - 1 }, noon, new sdk.IdScopePins(), sdk.DayMismatchError);
  refuse({ day: day + 1 }, noon, new sdk.IdScopePins(), sdk.DayMismatchError);
  refuse({ idScope: undefined, day: undefined }, noon, pins, sdk.IdScopeMismatchError);
  assert.equal(sdk.loginTarget(URL_, ch, pins, noon).contextHash, PoseidonHash.contextHash(DOMAIN, day));
  ok('yesterday, tomorrow, and the permanent ID after daily ones (control: the honest challenge passes with the same pins)');
}

console.log('\n=== midnight ===');
{
  const m = verifier({ now: start + DAY - 2000 }); // 23:59:58
  const ch = await m.challenge();
  assert.equal(ch.day, day);
  m.now = start + DAY + 3000; // 00:00:03 the next day
  const body = await login(X, ch, { now: m.now });
  const pkg = ao.parseAuthPackage(body.package);
  const r = await m.verify(body);
  assert.deepEqual([r.ok, r.day, r.nullifier], [true, day, NfDay(X, day)]);
  ok('a challenge made at 23:59:58 and answered at 00:00:03 is accepted, with the ID of the challenge\'s day');
  const byClock = { challengeId: ch.challengeId, challenge: ch.challenge, purpose: 'login', domainHash: PoseidonHash.contextHash(DOMAIN, sdk.utcDay(m.now)) };
  assert.equal((await ao.verifyLogin(X.issuerPk, pkg, byClock, key)).ok, false);
  ok('control: a verifier that takes the day from its clock at verification refuses this honest login');
  const after = await m.challenge();
  assert.equal(after.day, day + 1);
  assert.equal((await m.verify(await login(X, after, { now: m.now }))).nullifier, NfDay(X, day + 1));
  ok('a challenge made at 00:00:03 is for the new day');
  m.now = start + DAY - 2000;
  const late = await m.challenge();
  const lateBody = await login(X, late, { now: m.now });
  m.now += vs.r('services/challenge-manager.ts').CHALLENGE_TTL_MS + 1;
  assert.deepEqual(await m.verify(lateBody), { ok: false, status: 401, reason: 'challenge' });
  ok('five minutes later the old day\'s challenge has expired → 401');
}

console.log('\n=== bans ===');
{
  const dir = join(tmp, 'bans');
  const logs = () => new FileDayLogs(dir, 'daily-bans');
  const file = (d) => join(dir, `daily-bans-${d}.jsonl`);
  const b = verifier({ logs: logs() });
  const tryLogin = async (w, H) => w.verify(await login(H, await w.challenge(), { now: w.now }));
  assert.equal((await tryLogin(b, X)).ok, true);
  const res = b.bans.ban(DOMAIN, day, NfDay(X, day), 'test');
  assert.equal(res.endsAt, start + DAY);
  assert.deepEqual(await tryLogin(b, X), { ok: false, status: 403, reason: 'revoked' });
  b.now = start + DAY - 1000;
  assert.equal((await tryLogin(b, X)).status, 403);
  assert.equal((await tryLogin(b, Y)).ok, true);
  ok('a banned ID is refused until the end of the day; before the ban, and for another holder, login works');

  const r = verifier({ logs: logs(), now: noon });
  assert.equal((await tryLogin(r, X)).status, 403);
  assert.equal(statSync(file(day)).mode & 0o777, 0o600);
  assert.equal((await tryLogin(verifier({ now: noon }), X)).ok, true);
  ok('the ban survives a restart (control: a verifier with an empty store accepts)');

  r.now = start + DAY - 2000;
  const ch = await r.challenge();
  r.now = start + DAY + 200e3;
  assert.equal((await r.verify(await login(X, ch, { now: r.now }))).status, 403);
  assert.equal((await tryLogin(r, X)).ok, true);
  ok('after midnight the banned holder is still refused on a challenge of the old day, and accepted on the new day');

  r.bans.ban(DOMAIN, day + 1, NfDay(Y, day + 1));
  assert.equal(readFileSync(file(day), 'utf8').includes(NfDay(X, day)), true);
  r.now = start + DAY + PRUNE_AFTER_MS - 1;
  assert.deepEqual(r.bans.prune(), []);
  r.now += 1;
  assert.deepEqual(r.bans.prune(), [day]);
  assert.equal(existsSync(file(day)), false);
  assert.deepEqual([r.bans.days(), existsSync(file(day + 1))], [[day + 1], true]);
  assert.ok(r.bans.check(day, contextHashHex(DOMAIN, day), NfDay(X, day)).error);
  assert.equal((await r.verify(await login(Y, await r.challenge(), { now: r.now }))).status, 403);
  ok('ten minutes after its end a day\'s file is deleted, not earlier; the next day\'s bans stay; a pruned day gives no answer');

  assert.throws(() => r.bans.ban(DOMAIN, day, NfDay(X, day)), DayEndedError);
  for (const d of [day + 9, -1, 1.5, undefined]) assert.throws(() => r.bans.ban(DOMAIN, d, NfDay(X, day)));
  assert.throws(() => r.bans.ban(DOMAIN, day + 1, 'f'.repeat(64)));
  assert.equal(readdirSync(dir).length, 1);
  assert.equal((await verifier({ now: noon }).verify(await login(X, ch, { target: { contextHash: 1n } }))).reason, 'challenge');
  ok('a ban for an ended, future or invalid day, or for a nullifier ≥ q, is refused and writes nothing');

  const at = () => r.now;
  const good = readFileSync(file(day + 1), 'utf8');
  for (const bad of ['{"day":1}\n', good.replace(`"day":${day + 1}`, `"day":${day}`), good.replace(NfDay(Y, day + 1), NfDay(Y, day + 1).toUpperCase()), 'garbage\n' + good]) {
    writeFileSync(file(day + 1), bad);
    assert.throws(() => new DailyBanStore(logs(), at), sdk.StorageError);
  }
  writeFileSync(file(day + 1), good);
  assert.equal(new DailyBanStore(logs(), at).check(day + 1, contextHashHex(DOMAIN, day + 1), NfDay(Y, day + 1)).banned, true);
  ok('a damaged ban file stops the service (control: the undamaged file loads)');

  const broken = async () => ({ error: 'gone' });
  assert.deepEqual(await verifierVerify({ banCheck: broken }), { ok: false, status: 503, reason: 'registry' });
  assert.equal((await verifierVerify({})).ok, true);
  ok('no answer from the ban list → 503, never "not banned"');
  async function verifierVerify(over) { const w = verifier(); return w.verify(await login(X, await w.challenge(), { now: w.now }), over); }
}

console.log('\n=== configuration ===');
{
  assert.equal(loadVerifierIdScope({}), 'permanent');
  assert.equal(loadVerifierIdScope({ VERIFIER_ID_SCOPE: '' }), 'permanent');
  assert.equal(loadVerifierIdScope({ VERIFIER_ID_SCOPE: 'permanent' }), 'permanent');
  assert.equal(loadVerifierIdScope({ VERIFIER_ID_SCOPE: 'daily' }), 'daily');
  for (const bad of ['Daily', 'day', ' daily', 'weekly', '1']) assert.throws(() => loadVerifierIdScope({ VERIFIER_ID_SCOPE: bad }), /VERIFIER_ID_SCOPE/);
  ok('VERIFIER_ID_SCOPE: permanent by default; anything but permanent or daily refuses to start');
}

console.log('\n=== the routes ===');
const ADMIN = 'admin-key-for-tests-0123456789abcdef';
let registryCalls = 0;
const registry = createServer((q, s) => { registryCalls++; s.writeHead(500); s.end(); });
await new Promise((done) => registry.listen(0, '127.0.0.1', done));
const REGISTRY_SERVICE_URL = `http://127.0.0.1:${registry.address().port}`;
{
  const data = join(tmp, 'routes');
  Object.assign(process.env, {
    VERIFIER_DOMAIN: DOMAIN, ADMIN_API_KEY: ADMIN, ISSUER_PUBLIC_KEYS: X.pkHex, VK_SHA256_D1: PIN_D1, REGISTRY_SERVICE_URL,
    VERIFIER_REGISTRY_KEY: sdk.generateRegistryKeyPair().seed, VERIFIER_ID_SCOPE: 'daily',
  });
  configureStores({ HALP_DATA_DIR: data });
  _resetDailyBansForTests();
  const realNow = Date.now;
  let now = noon;
  Date.now = () => now;
  const app = vs.vsRequire('fastify')({ logger: false });
  app.register(vs.r('routes/auth-challenge.ts').default, { prefix: '/auth' });
  app.register(vs.r('routes/revocation.ts').default);
  const call = async (method, url, payload, headers) => { const r = await quiet(() => app.inject({ method, url, payload, headers })); return { status: r.statusCode, body: r.json(), text: r.body }; };
  const admin = (payload) => call('POST', '/admin/revoke', payload, { 'x-admin-key': ADMIN });
  const selfRevoke = async (H, ch) => call('POST', '/admin/self-revoke', await login(H, ch, { now, purpose: 'self-revoke' }));
  const fresh = async () => (await call('POST', '/auth/challenge', {})).body.challenge;
  try {
    const post = await fresh(), get = (await call('GET', '/auth/challenge')).body;
    assert.deepEqual([post.idScope, post.day, get.idScope, get.day], ['daily', day, 'daily', day]);
    ok('POST and GET /auth/challenge answer idScope "daily" and the day');

    const byNf = await admin({ nullifier: NfDay(X, day), reason: 't' });
    assert.equal(byNf.status, 200, byNf.text);
    assert.equal(byNf.body.banEndsAt, '2026-12-27T00:00:00.000Z');
    assert.match(byNf.body.note, /until the end of the day \(UTC\)/);
    assert.deepEqual([byNf.body.record.daily.day, byNf.body.record.daily.written, byNf.body.record.registryTxSuccess], [day, true, false]);
    assert.equal(dailyBans().check(day, contextHashHex(DOMAIN, day), NfDay(X, day)).banned, true);
    assert.equal((await selfRevoke(X, await fresh())).status, 403);
    ok('admin ban by nullifier: today\'s list, with the end of the ban in the answer; the banned holder is refused (403)');

    // By pseudonym: the login's day comes from the session, also after midnight.
    const tracker = vs.r('services/session-tracker.ts').default;
    now = start + DAY - 2000;
    const w = verifier({ now });
    const sess = await w.verify(await login(Y, await w.challenge(), { now }));
    tracker.recordSession(sess.pseudonym, sess.nullifier, DOMAIN, sess.day);
    now = start + DAY + 60e3;
    const byP = await admin({ pseudonym: sess.pseudonym, reason: 't' });
    assert.equal(byP.status, 200, byP.text);
    assert.deepEqual([byP.body.record.daily.day, byP.body.record.nullifier], [day, NfDay(Y, day)]);
    assert.equal(dailyBans().check(day, contextHashHex(DOMAIN, day), NfDay(Y, day)).banned, true);
    assert.equal(dailyBans().check(day + 1, contextHashHex(DOMAIN, day + 1), NfDay(Y, day)).banned, false);
    now = start + 3 * DAY;
    const ended = await admin({ pseudonym: sess.pseudonym, reason: 't' });
    assert.deepEqual([ended.status, ended.body.success], [409, false]);
    assert.match(ended.body.error, /Nothing was revoked/);
    ok('admin ban by pseudonym goes to the day of the login; once that day is over → 409, nothing revoked');

    const mine = await selfRevoke(Y, await fresh());
    assert.equal(mine.status, 200, mine.text);
    assert.deepEqual([mine.body.record.nullifier, mine.body.record.revokedBy], [NfDay(Y, day + 3), 'self']);
    assert.equal(mine.body.banEndsAt, '2026-12-30T00:00:00.000Z');
    assert.match(mine.body.note, /lasts until the end of the day \(UTC\)/);
    assert.equal((await selfRevoke(Y, await fresh())).status, 403);
    now += DAY;
    assert.equal((await selfRevoke(Y, await fresh())).status, 200);
    ok('self-revoke works, says that the ban ends with the day (UTC), and does end then');

    assert.equal(registryCalls, 0);
    const hist = vs.r('services/revocation-manager.ts').default.getRevocationHistory();
    assert.equal(hist.some((h) => h.nullifier === NfPerm(X) || h.nullifier === NfPerm(Y)), false);
    ok('a daily verifier never contacts the registry (control: the permanent verifier below does)');

    const ch = await fresh();
    const body = JSON.stringify(await login(X, ch, { now, purpose: 'self-revoke' }));
    const seen = await capture(async () => (await app.inject({ method: 'POST', url: '/admin/self-revoke', payload: body, headers: { 'content-type': 'application/json' } })).body);
    const files = readdirSync(data).map((f) => [f, readFileSync(join(data, f), 'utf8')]);
    assert.ok(files.length >= 4);
    assert.deepEqual(searchMs([['request', body], ['response', seen.result], ['output', seen.text], ...files], X.ms), []);
    assert.equal(searchMs([['request with ms', body + toHex(X.ms)]], X.ms).length > 0, true);
    ok('request, response, output and every state file carry no encoding of ms (control: ms put in on purpose is found)');
  } finally {
    Date.now = realNow;
    await app.close();
    _resetDailyBansForTests();
    _resetStoresForTests();
  }
}

console.log('\n=== the real process ===');
{
  // `now` is the real clock here; do not start in the last two minutes of a UTC day.
  const left = DAY - (Date.now() % DAY);
  if (left < 120e3) await new Promise((r) => setTimeout(r, left + 1000));
  const today_ = sdk.utcDay(Date.now());
  const freePort = () => new Promise((done) => { const s = tcpServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => done(port)); }); });
  const run = async (idScope, HALP_DATA_DIR) => {
    const PORT = String(await freePort());
    const env = { ...process.env, NODE_ENV: 'production', JWT_SECRET: 'jwt-secret-for-tests-0123456789abcdef', HALP_DATA_DIR, PORT, VERIFIER_ID_SCOPE: idScope };
    const p = spawn(process.execPath, ['-r', 'ts-node/register/transpile-only', 'src/app.ts'], { cwd: resolve(ROOT, 'verifier-service'), env });
    let out = '';
    p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (out += d));
    const exit = new Promise((done) => p.on('exit', (code) => done(code)));
    for (let i = 0; i < 300 && p.exitCode === null && !out.includes('Ready to process'); i++) await new Promise((r) => setTimeout(r, 100));
    const http = async (path, payload, headers = {}) => { const r = await fetch(`http://127.0.0.1:${PORT}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(payload) }); return { status: r.status, body: await r.json() }; };
    return { http, exit, out: () => out, kill: () => { p.kill('SIGKILL'); return exit; } };
  };
  const data = join(tmp, 'process');
  const bad = await run('weekly', data);
  assert.equal(await bad.exit, 1);
  assert.match(bad.out(), /VERIFIER_ID_SCOPE/);

  const selfRevoke = async (s, H) => s.http('/admin/self-revoke', await login(H, (await s.http('/auth/challenge', {})).body.challenge, { purpose: 'self-revoke' }));
  let s = await run('daily', data);
  assert.match(s.out(), /ID type \(VERIFIER_ID_SCOPE\): daily/);
  const banned = await s.http('/admin/revoke', { nullifier: NfDay(X, today_), reason: 't' }, { 'x-admin-key': ADMIN });
  assert.equal(banned.status, 200);
  await s.kill();
  s = await run('daily', data);
  assert.equal((await selfRevoke(s, X)).status, 403);
  assert.equal((await selfRevoke(s, Y)).status, 200);
  await s.kill();
  ok('VERIFIER_ID_SCOPE=weekly exits with 1; with daily, a ban survives kill -9 and a restart (another holder is still accepted)');

  writeFileSync(join(data, `daily-bans-${today_}.jsonl`), 'garbage\n{}\n');
  const damaged = await run('daily', data);
  assert.equal(await damaged.exit, 1);
  ok('a damaged ban file: the process does not start');

  s = await run('permanent', join(tmp, 'process-permanent'));
  const ch = (await s.http('/auth/challenge', {})).body.challenge;
  assert.deepEqual(Object.keys(ch).sort(), ['challenge', 'challengeId', 'circuitId', 'domain', 'expiresAt']);
  const before = registryCalls;
  assert.equal((await s.http('/admin/revoke', { nullifier: NfPerm(X), reason: 't' }, { 'x-admin-key': ADMIN })).status, 502);
  assert.equal(registryCalls > before, true);
  await s.kill();
  ok('control: with permanent IDs the challenge has the fields it always had, and a ban goes to the registry');
}

registry.close();
rmSync(tmp, { recursive: true, force: true });
console.log(`\n${passed} passed`);
process.exit(0);
