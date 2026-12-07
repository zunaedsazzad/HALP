/**
 * R-2 (option 1) regression: one live credential per vetted identity, a cool-down after
 * revocation, identities stored only as HMACs, state persisted (G-4).
 *
 * Before: the issuer queued any number of requests for the same identity, so a banned holder
 * could simply ask for a new credential (fresh ms → fresh nullifiers everywhere).
 *
 * Run:  node test/issuance-policy.test.mjs
 */
import { createRequire } from 'module';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { mkdtempSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const isRequire = createRequire(resolve(ROOT, 'issuer-service/package.json'));
isRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const sdk = isRequire('wallet-sdk');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
async function quiet(fn) { const l = console.log, w = console.warn; console.log = console.warn = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; } }

const dir = mkdtempSync(join(tmpdir(), 'halp-issuer-'));
const SECRET = 'issuer-policy-secret-for-tests-0123456789';
Object.assign(process.env, { HALP_DATA_DIR: dir, ISSUER_POLICY_SECRET: SECRET, ISSUER_IDENTITY_ATTRIBUTE: 'nationalId', ISSUER_REISSUE_COOLDOWN_DAYS: '30' });
const { IssuancePolicy, issuancePolicy, PolicyConfigError } = isRequire(resolve(ROOT, 'issuer-service/src/services/issuance-policy.ts'));
const DAY = 86_400_000;

console.log('\n=== R-2: the policy ===');
const mk = () => new IssuancePolicy({ secret: SECRET, identityAttribute: 'nationalId', cooldownMs: 30 * DAY, log: sdk.openLog('policy-unit', { HALP_DATA_DIR: dir }) });
let P = mk();
const id = P.idKey(P.identityOf({ claim: { nationalId: ' BD-1234 ' } }));
assert.equal(id, P.idKey(P.identityOf({ claim: { nationalId: 'bd-1234' } })), 'identity is normalised');
assert.equal(P.identityOf({ claim: {} }), null);
assert.deepEqual(P.check(id), { ok: true });
P.recordRequested(id, 'req-1');
assert.equal(P.check(id).reason, 'pending');
P.recordRejected(id, 'req-1');
assert.deepEqual(P.check(id), { ok: true });
P.recordRequested(id, 'req-2');
P.recordIssued(id, 'cred-2');
assert.equal(P.check(id).reason, 'live');
assert.equal(P.check(id).status, 409);
const t0 = Date.now();
P.recordRevoked(id, t0);
const cd = P.check(id, t0 + DAY);
assert.equal(cd.reason, 'cooldown');
assert.equal(cd.status, 429);
assert.ok(cd.retryAfterSeconds > 28 * 86400 && cd.retryAfterSeconds <= 29 * 86400);
assert.deepEqual(P.check(id, t0 + 31 * DAY), { ok: true });
ok('pending → 409; live credential → 409; revoked → 429 with Retry-After for 30 days; then allowed again');

P = mk(); // restart
assert.equal(P.check(id, t0 + DAY).reason, 'cooldown');
const raw = readFileSync(join(dir, 'policy-unit.jsonl'), 'utf8');
assert.ok(!/bd-1234/i.test(raw), 'the identity never appears in clear');
assert.notEqual(new IssuancePolicy({ secret: SECRET + 'x', identityAttribute: 'nationalId', cooldownMs: 0 }).idKey('bd-1234'), id, 'keyed by the secret');
ok('the state survives a restart; the log holds only HMAC keys of identities');

console.log('\n=== R-2: the issuer routes ===');
const Fastify = isRequire('fastify');
const app = Fastify({ logger: false });
app.register(isRequire(resolve(ROOT, 'issuer-service/src/routes/credential-issuance.ts')).default, { prefix: '/credentials' });
const req = (claim) => quiet(() => app.inject({ method: 'POST', url: '/credentials/request', payload: { subject: 'did:example:x', type: 'IdentityCredential', claim } }));
const first = await req({ nationalId: 'BD-5555', name: 'Alice' });
assert.equal(first.statusCode, 200);
assert.equal((await req({ nationalId: 'bd-5555 ', name: 'Alice again' })).statusCode, 409, 'second request for the same identity');
assert.equal((await req({ name: 'no identity' })).statusCode, 400, 'no vetted identity');
const rej = await quiet(() => app.inject({ method: 'POST', url: '/credentials/reject', payload: { requestId: first.json().requestId, reason: 't' } }));
assert.equal(rej.statusCode, 200);
assert.equal((await req({ nationalId: 'BD-5555' })).statusCode, 200, 'after a rejection the identity may ask again');
const pol = issuancePolicy();
const k = pol.idKey(pol.identityOf({ claim: { nationalId: 'BD-7777' } }));
pol.recordIssued(k, 'cred-x');
pol.recordRevoked(k);
const cool = await req({ nationalId: 'BD-7777' });
assert.equal(cool.statusCode, 429);
assert.ok(Number(cool.headers['retry-after']) > 0);
await app.close();
ok('/credentials/request: duplicate → 409, missing identity → 400, after reject → allowed, after revocation → 429 + Retry-After');


rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed`);
process.exit(0);
