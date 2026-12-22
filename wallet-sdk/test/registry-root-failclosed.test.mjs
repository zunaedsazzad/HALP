/**
 * G-8 regression: no valid registry root → no challenge (503), never a placeholder root.
 *
 * Before the fix ChallengeManager fell back to SHA256("HALP_EMPTY_TREE_ROOT_V1") when the
 * registry was unreachable (Phase 1 PoC) and issued challenges no proof could satisfy.
 *
 * Run:  node test/registry-root-failclosed.test.mjs
 */
import { createRequire } from 'module';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { createHash } from 'crypto';
import { strict as assert } from 'node:assert';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const vsRequire = createRequire(resolve(ROOT, 'verifier-service/package.json'));
const regRequire = createRequire(resolve(ROOT, 'registry-service/package.json'));
vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });

process.env.REGISTRY_SERVICE_URL = 'http://127.0.0.1:9'; // read when the route module loads
process.env.VERIFIER_DOMAIN = 'bank.example';
const { ChallengeManager, RegistryUnavailableError, REGISTRY_TIMEOUT_MS } = vsRequire(resolve(ROOT, 'verifier-service/src/services/challenge-manager.ts'));
const Fastify = vsRequire('fastify');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
async function quiet(fn) { const l = console.log, e = console.error; console.log = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.error = e; } }
const PLACEHOLDER = createHash('sha256').update('HALP_EMPTY_TREE_ROOT_V1').digest('hex');
const Q_HEX = '73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001'; // BLS12-381 scalar field q

/** A stub registry whose /merkle/root behaves as `handler` says. */
async function stub(handler) {
  const s = Fastify({ logger: false });
  s.get('/merkle/root', handler);
  await s.listen({ port: 0, host: '127.0.0.1' });
  return { url: `http://127.0.0.1:${s.server.address().port}`, close: () => s.close() };
}
const challengeFor = (url) => quiet(() => new ChallengeManager(url).generateChallenge({ domain: 'bank.example' }));

console.log('\n=== G-8: registry root fails closed ===');
await assert.rejects(challengeFor('http://127.0.0.1:9'), RegistryUnavailableError);
ok('registry unreachable → RegistryUnavailableError (no placeholder root)');

const cases = {
  'HTTP 500': async (_q, r) => r.status(500).send({}),
  'not JSON': async (_q, r) => r.type('text/plain').send('oops'),
  'no root': async () => ({}),
  'root not hex': async () => ({ root: 'zz' }),
  'root wrong length': async () => ({ root: 'ab' }),
  // Was the old placeholder SHA256("HALP_EMPTY_TREE_ROOT_V1"), which is ≥ p_BN254 but < q, so it
  // no longer tests the range check after the BLS12-381 port; q itself is the first value outside.
  'root = q (not a field element)': async () => ({ root: Q_HEX }),
  'root ≥ q (all ones)': async () => ({ root: 'f'.repeat(64) }),
  'uppercase root': async () => ({ root: 'A'.repeat(64) }),
  [`slower than ${REGISTRY_TIMEOUT_MS} ms`]: async () => { await new Promise((r) => setTimeout(r, REGISTRY_TIMEOUT_MS + 800)); return { root: '0'.repeat(64) }; },
};
for (const [name, handler] of Object.entries(cases)) {
  const s = await stub(handler);
  await assert.rejects(challengeFor(s.url), RegistryUnavailableError, name);
  await s.close();
}
ok(`bad registry answers refused: ${Object.keys(cases).join('; ')}`);

// Control: the real registry tree's root is accepted and carried in the challenge.
const { IndexedMerkleTree } = regRequire(resolve(ROOT, 'registry-service/src/services/indexed-merkle-tree.ts'));
const tree = new IndexedMerkleTree(20); await quiet(() => tree.initialize());
const good = await stub(async () => ({ root: tree.getRoot() }));
const ch = await challengeFor(good.url);
assert.equal(ch.registryRoot, tree.getRoot());
await good.close();
ok('control: a valid Poseidon root from the registry is used as-is');

// The route answers 503 with Retry-After (registry at the unreachable URL set above).
const app = Fastify({ logger: false });
app.register(vsRequire(resolve(ROOT, 'verifier-service/src/routes/auth-challenge.ts')).default, { prefix: '/auth' });
for (const req of [{ method: 'POST', url: '/auth/challenge', payload: {} }, { method: 'GET', url: '/auth/challenge' }]) {
  const res = await quiet(() => app.inject(req));
  assert.equal(res.statusCode, 503, `${req.method} → ${res.statusCode}`);
  assert.equal(res.headers['retry-after'], '5');
  assert.ok(!JSON.stringify(res.json()).includes(PLACEHOLDER));
}
await app.close();
ok('POST and GET /auth/challenge → 503 + Retry-After while the registry is down');

console.log(`\n${passed} passed`);
process.exit(0);
