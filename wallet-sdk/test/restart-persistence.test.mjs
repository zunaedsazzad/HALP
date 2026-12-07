/**
 * G-4 regression: verifier and wallet state survive a restart (the registry's own restart test
 * is in registry-domains.test.mjs). Every component is "restarted" by constructing a fresh
 * instance over the same JSONL directory.
 *
 * Before the fix: challenges, used nonces, sessions, the revocation log and the wallet's
 * credentials lived in Maps and vanished on restart.
 *
 * Run:  node test/restart-persistence.test.mjs
 */
import { createRequire } from 'module';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { mkdtempSync, readFileSync, writeFileSync, appendFileSync, rmSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const vsRequire = createRequire(resolve(ROOT, 'verifier-service/package.json'));
const wsRequire = createRequire(resolve(ROOT, 'wallet-service/package.json'));
vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const sdk = vsRequire('wallet-sdk');
const { ChallengeManager } = vsRequire(resolve(ROOT, 'verifier-service/src/services/challenge-manager.ts'));
const { NonceReplayGuard } = vsRequire(resolve(ROOT, 'verifier-service/src/services/auth-checks.ts'));
const stores = vsRequire(resolve(ROOT, 'verifier-service/src/services/stores.ts'));
const { SessionTracker } = vsRequire(resolve(ROOT, 'verifier-service/src/services/session-tracker.ts'));
const { RevocationManager } = vsRequire(resolve(ROOT, 'verifier-service/src/services/revocation-manager.ts'));
const { CredentialStore } = wsRequire(resolve(ROOT, 'wallet-service/src/credential-store.ts'));
const Fastify = vsRequire('fastify');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
async function quiet(fn) { const l = console.log, w = console.warn, e = console.error; console.log = console.warn = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; } }

const dir = mkdtempSync(join(tmpdir(), 'halp-state-'));
const env = { HALP_DATA_DIR: dir, VERIFIER_DOMAIN: 'bank.example' };
Object.assign(process.env, { VERIFIER_DOMAIN: 'bank.example' });

console.log('\n=== storage primitive ===');
{
  const p = join(dir, 'prim.jsonl');
  const a = new sdk.JsonlLog(p);
  a.append({ n: 1 }); a.append({ n: 2 });
  assert.deepEqual(new sdk.JsonlLog(p).load(), [{ n: 1 }, { n: 2 }]);
  assert.equal(statSync(p).mode & 0o777, 0o600, 'state files are owner-only');
  appendFileSync(p, '{"n":3');
  assert.deepEqual(await quiet(() => new sdk.JsonlLog(p).load()), [{ n: 1 }, { n: 2 }]);
  new sdk.JsonlLog(p).append({ n: 4 });
  assert.deepEqual(new sdk.JsonlLog(p).load(), [{ n: 1 }, { n: 2 }, { n: 4 }]);
  writeFileSync(p, '{"n":1}\nnot json\n{"n":2}\n');
  assert.throws(() => new sdk.JsonlLog(p).load(), sdk.StorageError);
  const c = new sdk.ChainedLog(new sdk.JsonlLog(join(dir, 'chain.jsonl')));
  c.load(); c.append({ a: 1 }); c.append({ a: 2 });
  assert.equal(new sdk.ChainedLog(new sdk.JsonlLog(join(dir, 'chain.jsonl'))).load().length, 2);
  const t = readFileSync(join(dir, 'chain.jsonl'), 'utf8').replace('"a":1', '"a":9');
  writeFileSync(join(dir, 'chain.jsonl'), t);
  assert.throws(() => new sdk.ChainedLog(new sdk.JsonlLog(join(dir, 'chain.jsonl'))).load(), /modified/);
  assert.throws(() => sdk.openLog('x', {}), /HALP_DATA_DIR is required/);
  assert.ok(await quiet(() => sdk.openLog('x', { NODE_ENV: 'development' })) instanceof sdk.MemoryLog);
  ok('append + fsync + reload; torn tail cut; corrupt line refused; hash chain detects edits; no HALP_DATA_DIR → refused (dev: memory)');
}

console.log('\n=== verifier: challenges ===');
const stub = Fastify({ logger: false });
stub.get('/merkle/root', async () => ({ root: '0'.repeat(63) + '1' }));
await stub.listen({ port: 0, host: '127.0.0.1' });
const REG = `http://127.0.0.1:${stub.server.address().port}`;
{
  const cm1 = new ChallengeManager(REG, sdk.openLog('challenges', env));
  const a = await quiet(() => cm1.generateChallenge({ domain: 'bank.example' }));
  const b = await quiet(() => cm1.generateChallenge({ domain: 'bank.example' }));
  assert.equal(cm1.consume(a.challengeId).valid, true);
  const cm2 = new ChallengeManager(REG, sdk.openLog('challenges', env)); // restart
  assert.equal(cm2.consume(a.challengeId).valid, false, 'a consumed challenge stays consumed');
  const rb = cm2.consume(b.challengeId);
  assert.equal(rb.valid, true, 'an outstanding challenge survives');
  assert.equal(rb.challenge.challenge, b.challenge);
  assert.equal(new ChallengeManager(REG, sdk.openLog('challenges', env)).consume(b.challengeId).valid, false);
  ok('after a restart outstanding challenges can still be answered once, and consumed ones never again');
}

console.log('\n=== verifier: nonces, sessions, revocation log ===');
{
  const g1 = new NonceReplayGuard(60_000, sdk.openLog('nonces', env));
  assert.equal(g1.checkAndRecord('n1'), true);
  const g2 = new NonceReplayGuard(60_000, sdk.openLog('nonces', env));
  assert.equal(g2.checkAndRecord('n1'), false);
  assert.equal(g2.checkAndRecord('n2'), true);
  ok('used session nonces survive a restart');

  stores.configureStores(env);
  const s1 = new SessionTracker();
  s1.recordSession('nym-1', 'ab'.repeat(32), 'bank.example');
  stores._resetStoresForTests(); stores.configureStores(env);
  assert.equal(new SessionTracker().getNullifierByPseudonym('nym-1'), 'ab'.repeat(32));
  ok('pseudonym → nullifier sessions survive a restart (revoke-by-pseudonym keeps working)');

  process.env.REGISTRY_SERVICE_URL = 'http://127.0.0.1:9';
  process.env.VERIFIER_REGISTRY_KEY = sdk.generateRegistryKeyPair().seed;
  const rm1 = new RevocationManager('http://127.0.0.1:9');
  const rec = await quiet(() => rm1.revoke('cd'.repeat(32), null, 'bank.example', 'MANUAL_ADMIN', 'test', 'admin'));
  assert.equal(rec.registryTxSuccess, false);
  stores._resetStoresForTests(); stores.configureStores(env);
  const hist = new RevocationManager('http://127.0.0.1:9').getRevocationHistory();
  assert.ok(hist.some((r) => r.id === rec.id && r.registryError));
  ok('the revocation audit log (including failed writes and why) survives a restart');
}

console.log('\n=== wallet: credentials ===');
{
  const s1 = new CredentialStore().open(sdk.openLog('credentials', env));
  s1.set('c1', { id: 'c1', credential: { a: 1 }, storedAt: 'x' });
  s1.set('c2', { id: 'c2', credential: { a: 2 }, storedAt: 'y' });
  s1.delete('c1');
  const s2 = new CredentialStore().open(sdk.openLog('credentials', env));
  assert.equal(s2.size, 1);
  assert.equal(s2.get('c2').credential.a, 2);
  assert.equal(s2.has('c1'), false);
  ok('stored and deleted credentials are replayed after a restart');
}

await stub.close();
rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed`);
process.exit(0);
