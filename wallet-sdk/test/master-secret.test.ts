/**
 * G-3 regression: the master secret at rest.
 *
 * Before the fix (Phase 1 PoC) the keychain blob was AES-GCM under SHA256 of a CONSTANT string
 * in the source, so reading the entry was enough to recover ms; and without keytar the store
 * silently fell back to process memory.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/master-secret.test.js
 */
import { strict as assert } from 'node:assert';
import { createHash, createDecipheriv, createCipheriv, randomBytes } from 'crypto';
import { MasterSecretManager, MasterSecretStorageError, KeyStore } from '../src/master-secret-manager';
import { FieldOperations, G1Operations } from '../src/crypto-utils';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
const quiet = async <T>(fn: () => Promise<T>): Promise<T> => {
  const l = console.log, w = console.warn; console.log = console.warn = () => {};
  try { return await fn(); } finally { console.log = l; console.warn = w; }
};

/** An inspectable stand-in for the OS keychain. */
function memoryKeyStore(): KeyStore & { m: Map<string, string> } {
  const m = new Map<string, string>();
  return {
    m,
    getPassword: async (s, a) => m.get(`${s}:${a}`) ?? null,
    setPassword: async (s, a, p) => { m.set(`${s}:${a}`, p); },
    deletePassword: async (s, a) => m.delete(`${s}:${a}`),
  };
}
const LEGACY = createHash('sha256').update('halp-master-secret-encryption-key-v1').digest();
const ENTRY = (did: string) => `halp-credential-system:ms:${did}`;

async function main() {
  console.log('\n=== Group 1: no constant key ===');
  const ks = memoryKeyStore();
  const mgr = new MasterSecretManager({ keyStore: ks });
  const did = 'did:example:alice';
  await quiet(() => mgr.generateMasterSecret(did));
  const ms = await mgr.getMasterSecret(did);
  const blob = JSON.parse(ks.m.get(ENTRY(did))!);
  assert.equal(blob.version, 2);
  assert.throws(() => {
    const d = createDecipheriv('aes-256-gcm', LEGACY, Buffer.from(blob.iv, 'hex'));
    d.setAuthTag(Buffer.from(blob.authTag, 'hex'));
    Buffer.concat([d.update(Buffer.from(blob.ciphertext, 'hex')), d.final()]);
  });
  ok('the Phase 1 attack (decrypt with SHA256 of the constant) now fails');

  const kek = Buffer.from(ks.m.get('halp-credential-system:kek:v2')!, 'base64');
  assert.equal(kek.length, 32);
  assert.notDeepEqual(kek, LEGACY);
  const ks2 = memoryKeyStore();
  await quiet(() => new MasterSecretManager({ keyStore: ks2 }).generateMasterSecret(did));
  assert.notEqual(ks2.m.get('halp-credential-system:kek:v2'), ks.m.get('halp-credential-system:kek:v2'));
  assert.ok(!JSON.stringify([...ks.m.values()]).includes(ms.toString(16)), 'ms never stored in clear');
  ok('the KEK is 32 random bytes in the keychain, different per keychain; ms is never stored in clear');

  // Plan Phase 1c: no legacy G1 "base pseudonym" (H(ms)·G1) is derived or stored any more.
  assert.equal('pseudonym' in JSON.parse(blob.metadata), false, 'new blob metadata has no G1 pseudonym');
  assert.equal('pseudonym' in ((await mgr.getMetadata(did)) as object), false);
  assert.deepEqual(Object.keys(JSON.parse(blob.metadata)).sort(), ['createdAt', 'msBits', 'version']);
  ok('Phase 1c: a new blob stores only {msBits, createdAt, version} — no G1 point');

  console.log('\n=== Group 2: blobs are authenticated and bound to their DID ===');
  const tampered = { ...blob, ciphertext: (blob.ciphertext[0] === '0' ? '1' : '0') + blob.ciphertext.slice(1) };
  ks.m.set(ENTRY(did), JSON.stringify(tampered));
  await assert.rejects(mgr.getMasterSecret(did), MasterSecretStorageError);
  ks.m.set(ENTRY(did), JSON.stringify(blob));
  assert.equal(await mgr.getMasterSecret(did), ms);
  ks.m.set(ENTRY('did:example:mallory'), JSON.stringify(blob));
  await assert.rejects(mgr.getMasterSecret('did:example:mallory'), MasterSecretStorageError);
  const meta = JSON.parse(blob.metadata);
  ks.m.set(ENTRY(did), JSON.stringify({ ...blob, metadata: JSON.stringify({ ...meta, createdAt: meta.createdAt + 1 }) }));
  await assert.rejects(mgr.getMasterSecret(did), MasterSecretStorageError);
  ks.m.set(ENTRY(did), JSON.stringify(blob));
  ok('tampered ciphertext, a blob copied to another DID, or swapped metadata → refused');

  console.log('\n=== Group 3: v1 blobs migrate ===');
  const ks3 = memoryKeyStore();
  const legacyMs = FieldOperations.randomMasterSecret();
  const iv = randomBytes(16);
  const c = createCipheriv('aes-256-gcm', LEGACY, iv);
  const ct = Buffer.concat([c.update(Buffer.from(FieldOperations.scalarToBytes(legacyMs))), c.final()]);
  ks3.m.set(ENTRY(did), JSON.stringify({ version: 1, iv: iv.toString('hex'), authTag: c.getAuthTag().toString('hex'),
    ciphertext: ct.toString('hex'), metadata: { pseudonym: 'aa', msBits: 128, createdAt: 1, version: 1 } }));
  const m3 = new MasterSecretManager({ keyStore: ks3 });
  assert.equal(await quiet(() => m3.getMasterSecret(did)), legacyMs);
  assert.equal(JSON.parse(ks3.m.get(ENTRY(did))!).version, 2, 're-wrapped as v2');
  assert.equal(await m3.getMasterSecret(did), legacyMs);
  assert.equal('pseudonym' in JSON.parse(JSON.parse(ks3.m.get(ENTRY(did))!).metadata), false, 'the re-wrap drops the legacy G1 pseudonym');
  ok('a v1 (constant-key) blob is read once and re-wrapped under the KEK (legacy pseudonym dropped)');

  // An old v2 blob whose (authenticated) metadata still carries the G1 pseudonym keeps loading.
  const ks4 = memoryKeyStore();
  const m4 = new MasterSecretManager({ keyStore: ks4 });
  await quiet(() => m4.generateMasterSecret('did:example:seed')); // creates the KEK
  const kek4 = Buffer.from(ks4.m.get('halp-credential-system:kek:v2')!, 'base64');
  const oldMs = FieldOperations.randomMasterSecret();
  const oldMeta = JSON.stringify({ pseudonym: 'a1'.repeat(48), msBits: 128, createdAt: 1, version: 2 });
  const iv4 = randomBytes(12);
  const c4 = createCipheriv('aes-256-gcm', kek4, iv4);
  c4.setAAD(Buffer.from(`halp-ms-v2|${did}|${oldMeta}`, 'utf8'));
  const ct4 = Buffer.concat([c4.update(Buffer.from(FieldOperations.scalarToBytes(oldMs))), c4.final()]);
  ks4.m.set(ENTRY(did), JSON.stringify({ version: 2, alg: 'A256GCM', iv: iv4.toString('hex'),
    authTag: c4.getAuthTag().toString('hex'), ciphertext: ct4.toString('hex'), metadata: oldMeta }));
  assert.equal(await m4.getMasterSecret(did), oldMs);
  assert.equal('pseudonym' in ((await m4.getMetadata(did)) as object), false, 'the legacy field is not surfaced');
  const exp4 = JSON.parse(await m4.exportMasterSecret(did, 'correct horse battery staple'));
  assert.equal('pseudonym' in exp4.metadata, false, 'nor exported');
  ok('Phase 1c: an old v2 blob with a G1 pseudonym in its metadata still loads; the field is ignored');

  console.log('\n=== Group 4: passphrase-protected export / import ===');
  const pass = 'correct horse battery staple';
  const exp = await mgr.exportMasterSecret(did, pass);
  assert.ok(!exp.includes(ms.toString(16)));
  const e = JSON.parse(exp);
  assert.equal(e.kdf.alg, 'scrypt');
  assert.equal(e.kdf.N, 1 << 17);
  const other = new MasterSecretManager({ keyStore: memoryKeyStore() });
  await assert.rejects(other.importMasterSecret(exp, 'wrong passphrase!!'), /wrong passphrase/);
  await other.importMasterSecret(exp, pass);
  assert.equal(await other.getMasterSecret(did), ms);
  await assert.rejects(other.importMasterSecret(exp, pass), /already exists/);
  await other.importMasterSecret(exp, pass, { overwrite: true });
  await assert.rejects(mgr.exportMasterSecret(did, 'short'), /at least 12/);
  await assert.rejects(other.importMasterSecret(JSON.stringify({ ...e, did: 'did:example:mallory' }), pass), /wrong passphrase/);
  await assert.rejects(other.importMasterSecret(JSON.stringify({ ...e, kdf: { ...e.kdf, N: 1024 } }), pass), /unsupported/);
  ok('round trip to another device; wrong passphrase, short passphrase, re-targeted DID, weakened KDF, overwrite → refused');
  const fromOld = await new MasterSecretManager({ keyStore: memoryKeyStore() })
    .importMasterSecret(JSON.stringify({ ...e, metadata: { ...e.metadata, pseudonym: 'bb' } }), pass);
  assert.equal('pseudonym' in fromOld, false);
  ok('Phase 1c: importing an export from an old wallet drops its G1 pseudonym');

  console.log('\n=== Phase 1c: the legacy G1 pseudonym API is gone ===');
  for (const f of ['deriveNymKey', 'derivePseudonym']) assert.equal((G1Operations as any)[f], undefined, `G1Operations.${f}`);
  for (const f of ['deriveContextPseudonym', 'getBasePseudonym']) assert.equal((mgr as any)[f], undefined, `MasterSecretManager.${f}`);
  ok('G1Operations.deriveNymKey / derivePseudonym and MasterSecretManager.deriveContextPseudonym / getBasePseudonym are removed');

  console.log('\n=== Group 5: fail closed without the OS keychain ===');
  let keytarLoads = true;
  try { require('keytar'); } catch { keytarLoads = false; }
  if (!keytarLoads) {
    const noKc = new MasterSecretManager({ env: {} });
    await assert.rejects(noKc.generateMasterSecret('did:example:x'), MasterSecretStorageError);
    const dev = new MasterSecretManager({ env: { NODE_ENV: 'development' } });
    await quiet(() => dev.generateMasterSecret('did:example:x'));
    ok('keytar unavailable: refused outside development; development falls back to memory with a warning');
  } else {
    ok('keytar loads on this machine: the OS keychain is used (fail-closed branch not exercised here)');
  }

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
