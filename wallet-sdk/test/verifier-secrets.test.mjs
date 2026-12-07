/**
 * G-9 + admin key (G-2) regression: required, strong secrets; hardened JWTs; constant-time admin check.
 *
 * Before the fix: a JWT signed offline with "dev-secret" verified (Phase 1 PoC), tokens had no
 * iss/aud/jti and no algorithm pin, and the admin API accepted "halp-admin-dev-key" by default.
 *
 * Run:  node test/verifier-secrets.test.mjs
 */
import { createRequire } from 'module';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const vsRequire = createRequire(resolve(ROOT, 'verifier-service/package.json'));
vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const jwt = vsRequire('jsonwebtoken');
const { loadSecret, secretsEqual, SecretConfigError } = vsRequire(resolve(ROOT, 'verifier-service/src/services/secrets.ts'));
const { JwtManager } = vsRequire(resolve(ROOT, 'verifier-service/src/services/jwt-manager.ts'));

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const quietWarn = (fn) => { const w = console.warn; console.warn = () => {}; try { return fn(); } finally { console.warn = w; } };
const STRONG = 'k'.repeat(16) + '0123456789abcdefghij-strong'; // ≥ 32 bytes

console.log('\n=== Group 1: secrets are required and strong ===');
assert.throws(() => loadSecret('JWT_SECRET', {}), SecretConfigError);
assert.throws(() => loadSecret('JWT_SECRET', { JWT_SECRET: 'dev-secret', NODE_ENV: 'development' }), /placeholder/);
assert.throws(() => loadSecret('ADMIN_API_KEY', { ADMIN_API_KEY: 'halp-admin-dev-key' }), /placeholder/);
assert.throws(() => loadSecret('JWT_SECRET', { JWT_SECRET: 'x'.repeat(31) }), /at least 32 bytes/);
assert.throws(() => loadSecret('JWT_SECRET', { JWT_SECRET: 'x'.repeat(31), NODE_ENV: 'development' }), /at least 32 bytes/);
assert.equal(loadSecret('JWT_SECRET', { JWT_SECRET: STRONG }).value, STRONG);
const d1 = quietWarn(() => loadSecret('JWT_SECRET', { NODE_ENV: 'development' }));
const d2 = quietWarn(() => loadSecret('JWT_SECRET', { NODE_ENV: 'development' }));
assert.ok(d1.generated && d1.value !== d2.value && Buffer.byteLength(d1.value) >= 32);
ok('missing → refuse; placeholder or < 32 bytes → refuse in every mode; dev fallback is random per process');

console.log('\n=== Group 2: JWT ===');
const jm = new JwtManager({ JWT_SECRET: STRONG }, 'bank.example');
const tok = jm.sign({ sub: 'nym-123', dom: 'bank.example' });
const claims = jm.verify(tok);
assert.ok(claims && claims.sub === 'nym-123' && claims.iss === 'bank.example' && claims.aud === 'bank.example');
assert.ok(typeof claims.jti === 'string' && claims.exp - claims.iat === 15 * 60);
ok('sign → verify: iss = aud = VERIFIER_DOMAIN, random jti, 15-minute exp');

const forged = jwt.sign({ sub: 'anyone' }, 'dev-secret', { expiresIn: '1h', issuer: 'bank.example', audience: 'bank.example', jwtid: 'x' });
assert.equal(jm.verify(forged), null);
ok('the Phase 1 forgery (token signed with "dev-secret") is rejected');

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const none = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ sub: 'x', iss: 'bank.example', aud: 'bank.example', jti: 'j', exp: 9e9 })}.`;
const hs512 = jwt.sign({ sub: 'x', jti: 'j' }, STRONG, { algorithm: 'HS512', expiresIn: 60, issuer: 'bank.example', audience: 'bank.example' });
const otherAud = jwt.sign({ sub: 'x', jti: 'j' }, STRONG, { expiresIn: 60, issuer: 'bank.example', audience: 'shop.example' });
const otherIss = new JwtManager({ JWT_SECRET: STRONG }, 'shop.example').sign({ sub: 'x' });
const noJti = jwt.sign({ sub: 'x' }, STRONG, { expiresIn: 60, issuer: 'bank.example', audience: 'bank.example' });
const noExp = jwt.sign({ sub: 'x', jti: 'j' }, STRONG, { issuer: 'bank.example', audience: 'bank.example' });
const expired = jwt.sign({ sub: 'x', jti: 'j', exp: Math.floor(Date.now() / 1000) - 60 }, STRONG, { issuer: 'bank.example', audience: 'bank.example' });
const [h, p, s] = tok.split('.');
const tampered = `${h}.${b64({ ...JSON.parse(Buffer.from(p, 'base64url')), sub: 'admin' })}.${s}`;
for (const [name, t] of Object.entries({ none, hs512, otherAud, otherIss, noJti, noExp, expired, tampered })) {
  assert.equal(jm.verify(t), null, `${name} must be rejected`);
}
assert.equal(jm.verify(undefined), null);
assert.throws(() => jm.sign({ sub: '' }));
ok('alg:none, other algorithm, other audience / issuer, missing jti or exp, expired, tampered → rejected');

assert.throws(() => new JwtManager({}, 'bank.example').sign({ sub: 'x' }), SecretConfigError);
ok('without JWT_SECRET (and not development) nothing can be signed');

console.log('\n=== Group 3: admin key ===');
assert.equal(secretsEqual(STRONG, STRONG), true);
assert.equal(secretsEqual('halp-admin-dev-key', STRONG), false);
assert.equal(secretsEqual(undefined, STRONG), false);
assert.equal(secretsEqual('', STRONG), false);
assert.equal(secretsEqual(['x'], STRONG), false);

process.env.ADMIN_API_KEY = STRONG;
process.env.REGISTRY_SERVICE_URL = 'http://127.0.0.1:9';
const Fastify = vsRequire('fastify');
const app = Fastify({ logger: false });
app.register(vsRequire(resolve(ROOT, 'verifier-service/src/routes/revocation.ts')).default);
const get = (key) => app.inject({ method: 'GET', url: '/admin/revocations', headers: key === undefined ? {} : { 'x-admin-key': key } });
assert.equal((await get(undefined)).statusCode, 401);
assert.equal((await get('halp-admin-dev-key')).statusCode, 401);
assert.equal((await get(STRONG.slice(0, -1))).statusCode, 401);
assert.equal((await get(STRONG)).statusCode, 200);
await app.close();
ok('the old default key and near-misses → 401; the configured key → 200 (constant-time digest compare)');

console.log(`\n${passed} passed`);
process.exit(0);
