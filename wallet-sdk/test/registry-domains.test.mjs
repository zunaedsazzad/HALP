/**
 * Registry regression: G-1a (keys by value), G-1b (per-domain ban lists, signed writes, audit log)
 * and G-4 (restart keeps every ban; a tampered log refuses to start).
 *
 * Before the fixes (Phase 1 PoC): anyone could POST /nullifiers/register any nullifier, with no
 * authentication, into ONE global list; spellings of one value became separate entries; and a
 * restart lifted every ban.
 *
 * Drives the real registry routes (Fastify inject) over the real DomainRegistry, with real
 * Ed25519 keys and a real JSONL audit log in a temporary directory.
 *
 * Run:  node test/registry-domains.test.mjs
 */
import { createRequire } from 'module';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { mkdtempSync, readFileSync, writeFileSync, appendFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const regRequire = createRequire(resolve(ROOT, 'registry-service/package.json'));
regRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const sdk = regRequire('wallet-sdk');
const { DomainRegistry, setRegistry, domainHashHex, parseVerifierConfig } = regRequire(resolve(ROOT, 'registry-service/src/services/domain-registry.ts'));
const { canonicalNullifier, InvalidNullifierError, NULLIFIER_BOUND } = sdk;
const Fastify = regRequire('fastify');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
async function quiet(fn) { const l = console.log, w = console.warn, e = console.error; console.log = console.warn = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; } }

const dir = mkdtempSync(join(tmpdir(), 'halp-registry-'));
const env = { HALP_DATA_DIR: dir };
const bank = sdk.generateRegistryKeyPair(), shop = sdk.generateRegistryKeyPair(), mallory = sdk.generateRegistryKeyPair();
const verifiers = parseVerifierConfig(JSON.stringify([{ domain: 'Bank.Example', publicKey: bank.publicKey }, { domain: 'shop.example', publicKey: shop.publicKey }]));
const DH_BANK = await domainHashHex('bank.example'), DH_SHOP = await domainHashHex('shop.example');
const DH_OTHER = await domainHashHex('other.example');
const bankKey = sdk.registryPrivateKey(bank.seed), shopKey = sdk.registryPrivateKey(shop.seed), malKey = sdk.registryPrivateKey(mallory.seed);

/** Boot a registry process: open from the audit log, serve the real routes. */
async function boot() {
  const reg = await quiet(() => DomainRegistry.open({ log: sdk.openLog('registry-audit', env), verifiers }));
  setRegistry(reg);
  const app = Fastify({ logger: false });
  app.register(regRequire(resolve(ROOT, 'registry-service/src/routes/nullifier-check.ts')).default, { prefix: '/nullifiers' });
  return { reg, app, post: (url, payload) => quiet(() => app.inject({ method: 'POST', url, payload })) };
}
const write = (key, dh, nf, now) => sdk.signRegistryWrite(key, { domainHash: dh, nullifier: nf, reason: 'test' }, now);
const hex = (x) => x.toString(16).padStart(64, '0');

console.log('\n=== G-1a: one key per value ===');
const v = 0x0abcdefn * (1n << 200n) + 12345n;
for (const s of [hex(v), hex(v).toUpperCase(), '0x' + hex(v), v.toString(16)]) assert.equal(canonicalNullifier(s), hex(v));
assert.equal(canonicalNullifier(hex(NULLIFIER_BOUND - 1n)), hex(NULLIFIER_BOUND - 1n));
for (const bad of ['', '0', 'xyz', '1'.repeat(65), NULLIFIER_BOUND.toString(16), 12345]) assert.throws(() => canonicalNullifier(bad), InvalidNullifierError);
ok('every spelling of a value maps to one 64-hex key; 0, ≥ q and non-hex are refused');

console.log('\n=== G-1b: authenticated, per-domain writes ===');
let R = await boot();
const NF = hex(v);
const phase1 = await R.post('/nullifiers/register', { nullifier: NF, domain: 'bank.example', pseudonym: 'x' });
assert.equal(phase1.statusCode, 401, 'the Phase 1 unauthenticated write');
assert.equal(R.reg.has(DH_BANK, NF), false);
ok(`the Phase 1 request (unsigned) → ${phase1.statusCode}; nothing written`);

assert.equal((await R.post('/nullifiers/register', write(malKey, DH_BANK, NF))).statusCode, 401, 'wrong key');
assert.equal((await R.post('/nullifiers/register', write(bankKey, DH_OTHER, NF))).statusCode, 403, 'domain with no key');
assert.equal((await R.post('/nullifiers/register', write(shopKey, DH_BANK, NF))).statusCode, 401, "shop's key for bank's domain");
assert.equal((await R.post('/nullifiers/register', write(bankKey, DH_BANK, NF, Date.now() - 120_000))).statusCode, 401, 'stale');
const tampered = { ...write(bankKey, DH_BANK, NF), nullifier: hex(v + 1n) };
assert.equal((await R.post('/nullifiers/register', tampered)).statusCode, 401, 'tampered body');
assert.equal(R.reg.has(DH_BANK, NF), false);
ok("another verifier's key, an unregistered domain, a stale timestamp or a tampered body → refused");

const w1 = write(bankKey, DH_BANK, NF);
const r1 = await R.post('/nullifiers/register', w1);
assert.equal(r1.statusCode, 200, r1.body);
assert.equal((await R.post('/nullifiers/register', w1)).statusCode, 401, 'replayed request (same nonce)');
assert.throws(() => write(bankKey, DH_BANK, '0x' + NF.toUpperCase()), /64 lowercase hex/, 'the signer refuses non-canonical input');
const odd = { domainHash: DH_BANK, nullifier: NF.toUpperCase(), ts: Date.now(), nonce: 'ab'.repeat(16), reason: '' };
const oddSigned = { ...odd, signature: (await import('crypto')).sign(null, sdk.registryWriteMessage(odd), bankKey).toString('base64') };
assert.equal((await R.post('/nullifiers/register', oddSigned)).statusCode, 401, 'a correctly signed but non-canonical body is refused too');
assert.equal((await R.post('/nullifiers/register', write(bankKey, DH_BANK, NF))).statusCode, 409, 'already banned');
ok('the domain owner bans → 200; replay → 401; second ban of the same value → 409');

assert.equal(R.reg.has(DH_BANK, NF), true);
assert.equal(R.reg.has(DH_SHOP, NF), false, 'a ban on bank.example does not touch shop.example');
const chk = (nf, dh) => R.post('/nullifiers/check', { nullifier: nf, domainHash: dh });
assert.deepEqual((await chk(v.toString(16), DH_BANK)).json(), { used: true });
assert.deepEqual((await chk(NF, DH_SHOP)).json(), { used: false });
assert.equal((await chk('f'.repeat(64), DH_BANK)).statusCode, 400);
assert.equal((await R.post('/nullifiers/check', { nullifier: NF })).statusCode, 400, 'domainHash is required');
ok('lists are per domain, and a check finds a value however it is spelled');

// More bans, mixed domains, to give the restart something to rebuild.
const more = [5n, 1n << 251n, 77n << 100n, NULLIFIER_BOUND - 1n];
for (const x of more) assert.equal((await R.post('/nullifiers/register', write(bankKey, DH_BANK, hex(x)))).statusCode, 200);
assert.equal((await R.post('/nullifiers/register', write(shopKey, DH_SHOP, hex(3n)))).statusCode, 200);
const before = R.reg.stats();

console.log('\n=== G-4: restart ===');
R = await boot(); // a fresh process image reading the same directory
assert.deepEqual(R.reg.stats(), before);
for (const x of [v, ...more]) assert.equal(R.reg.has(DH_BANK, hex(x)), true);
assert.equal(R.reg.has(DH_SHOP, hex(3n)), true);
assert.equal((await R.post('/nullifiers/register', write(bankKey, DH_BANK, NF))).statusCode, 409);
ok('after a restart every ban is still there, in its own domain');

const logPath = join(dir, 'registry-audit.jsonl');
const lines = readFileSync(logPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
assert.equal(lines.length, 6);
assert.ok(lines.every((e, i) => e.seq === i + 1 && e.signature && e.keyId && e.domain));
ok('the audit log holds one hash-chained record per ban, with the signed request and the key id');

appendFileSync(logPath, '{"seq":7,"torn');            // crash mid-write
R = await boot();
assert.deepEqual(R.reg.stats(), before);
assert.equal(readFileSync(logPath, 'utf8').endsWith('\n'), true);
ok('a torn final line (crash mid-write) is cut off and the registry starts');

const good = readFileSync(logPath, 'utf8');
const edited = good.split('\n'); const e2 = JSON.parse(edited[1]); e2.nullifier = hex(999n); edited[1] = JSON.stringify(e2);
writeFileSync(logPath, edited.join('\n'));
await assert.rejects(boot(), /modified|chain/);
const deleted = good.split('\n'); deleted.splice(1, 1);
writeFileSync(logPath, deleted.join('\n'));
await assert.rejects(boot(), /chain/);
writeFileSync(logPath, good);
ok('an edited or deleted audit record → the registry refuses to start');

// A log from the tree design (records carry a root) holds 252-bit nullifiers that no current
// login produces. Replaying it would look like success while every one of those bans was gone.
const old = new sdk.MemoryLog();
new sdk.ChainedLog(old).append({ at: 1, domain: 'bank.example', domainHash: DH_BANK, nullifier: NF, root: hex(1n), keyId: 'k', ts: 1, nonce: 'n', reason: '', signature: 's' });
await assert.rejects(DomainRegistry.open({ log: old, verifiers }), /before 2026-12-23/);
const junk = new sdk.MemoryLog();
new sdk.ChainedLog(junk).append({ at: 1, domain: 'bank.example', domainHash: DH_BANK, nullifier: NF.toUpperCase(), keyId: 'k', ts: 1, nonce: 'n', reason: '', signature: 's' });
await assert.rejects(DomainRegistry.open({ log: junk, verifiers }), /not canonical/);
ok('a log written by the tree design, or a non-canonical nullifier in a record → refused at start');

assert.throws(() => parseVerifierConfig('{"not":"an array"}'));
assert.throws(() => parseVerifierConfig('[{"domain":"x.example","publicKey":"short"}]'));
await assert.rejects(DomainRegistry.open({ log: new sdk.MemoryLog(), verifiers: [...verifiers, verifiers[0]] }), /twice/);
assert.throws(() => sdk.openLog('registry-audit', {}), /HALP_DATA_DIR is required/);
ok('bad REGISTRY_VERIFIERS, duplicate domains, or no HALP_DATA_DIR outside development → refused');

rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed`);
process.exit(0);
