/**
 * Master Secret Manager
 * Manages generation, storage, and retrieval of master secrets.
 * (Plan Phase 1c: the legacy G1 "base pseudonym" is no longer derived or stored.)
 */

import { FieldOperations } from './crypto-utils';

import { createCipheriv, createDecipheriv, randomBytes, createHash, scrypt as scryptCb } from 'crypto';

/**
 * Master-secret storage (G-3).
 *
 * Before: AES-256-GCM under a key derived from a CONSTANT string in this file, so anyone who
 * could read the keychain entry (or the silent in-memory fallback) could decrypt `ms`.
 *
 * Now:
 *   - the key-encryption key (KEK) is 32 random bytes kept in the OS keychain (its own entry),
 *     created on first use; nothing secret is in the source;
 *   - each blob is AES-256-GCM with a 12-byte random IV and AAD = "halp-ms-v2|<did>|<metadata>",
 *     so a blob cannot be moved to another DID or have its metadata swapped;
 *   - v1 blobs (constant key) are decrypted once with the legacy key and re-wrapped as v2;
 *   - FAIL CLOSED: without the OS keychain (keytar) the store refuses to work, unless
 *     NODE_ENV=development, where it falls back to process memory with a loud warning;
 *   - exportMasterSecret / importMasterSecret move `ms` between devices under a passphrase
 *     (scrypt N=2^17, r=8, p=1, 16-byte salt; AES-256-GCM).
 * Initialisation is lazy: importing the SDK never touches the keychain or throws.
 */

/** The OS-keychain interface (keytar's shape). Injectable for tests and for a later persistent store (G-4). */
export interface KeyStore {
  getPassword(service: string, account: string): Promise<string | null>;
  setPassword(service: string, account: string, password: string): Promise<void>;
  deletePassword(service: string, account: string): Promise<boolean>;
}

export class MasterSecretStorageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MasterSecretStorageError';
  }
}

const SERVICE_NAME = 'halp-credential-system';
const STORAGE_VERSION = 2;
const KEK_ACCOUNT = 'kek:v2';
/** v1 only: the constant the old code hashed into its key. Kept solely to migrate old blobs. */
const LEGACY_V1_KEY = createHash('sha256').update('halp-master-secret-encryption-key-v1').digest();
export const EXPORT_SCRYPT = { N: 1 << 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 } as const;
export const MIN_PASSPHRASE_LENGTH = 12;

function scrypt(pass: string, salt: Buffer, len: number): Promise<Buffer> {
  return new Promise((res, rej) => scryptCb(pass, salt, len, EXPORT_SCRYPT, (err, key) => (err ? rej(err) : res(key as Buffer))));
}

/** The OS keychain if keytar loads; otherwise dev-only memory, or null. */
function defaultKeyStore(env: NodeJS.ProcessEnv): KeyStore | null {
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    return require('keytar') as KeyStore;
  } catch {
    if (env.NODE_ENV !== 'development') return null;
    const bar = '!'.repeat(78);
    console.warn(
      `\n${bar}\n!! [MasterSecretManager] OS keychain (keytar) unavailable. NODE_ENV=development, so master\n` +
        '!! secrets live in PROCESS MEMORY ONLY and vanish on exit. Never run like this in production.\n' +
        `${bar}\n`,
    );
    const m = new Map<string, string>();
    return {
      getPassword: async (s, a) => m.get(`${s}:${a}`) ?? null,
      setPassword: async (s, a, p) => { m.set(`${s}:${a}`, p); },
      deletePassword: async (s, a) => m.delete(`${s}:${a}`),
    };
  }
}

export interface MasterSecretMetadata {
  // Plan Phase 1c: the `pseudonym` field (a G1 point H(ms)·G1) is gone. Blobs written before
  // keep it inside their authenticated metadata; it is ignored on read and dropped on re-wrap,
  // import and export (see withoutLegacy).
  /**
   * Which rule the stored secret was minted under (checkStoredSecret):
   *   255 (FieldOperations.MS_BITS_FULL)   — uniform mod q, since 2026-12-26 (A1); 0 <= ms < q.
   *   128 (FieldOperations.MS_BITS_LEGACY) — the Leg C bound of 2026-08 → 2026-12-26; still
   *        accepted, with 0 <= ms < 2^128 (~2^64 Grover work per holder until re-issued).
   * Anything else, including no `msBits` (the 250-bit secrets of before 2026-08), is refused.
   */
  msBits?: number;
  createdAt: number;
  version: number;
}

/** Drop fields older builds stored in the metadata (the G1 `pseudonym`). */
function withoutLegacy<T extends object | null | undefined>(m: T): T {
  if (!m || typeof m !== 'object' || !('pseudonym' in m)) return m;
  const { pseudonym: _legacy, ...rest } = m as Record<string, unknown>;
  return rest as T;
}

/**
 * The storage rule for a master secret and its `msBits` tag. `raw` is the value as stored, NOT
 * reduced mod q (a value ≥ q must be refused, not silently rewritten). Messages carry no value.
 */
function checkStoredSecret(raw: bigint, msBits: unknown, where: string): bigint {
  if (msBits === FieldOperations.MS_BITS_FULL) {
    if (raw >= 0n && raw < FieldOperations.FIELD_MODULUS) return raw;
    throw new MasterSecretStorageError(`${where}: secret tagged msBits=${FieldOperations.MS_BITS_FULL} is not below q`);
  }
  if (msBits === FieldOperations.MS_BITS_LEGACY) {
    if (raw >= 0n && raw < 1n << 128n) return raw;
    throw new MasterSecretStorageError(`${where}: secret tagged msBits=${FieldOperations.MS_BITS_LEGACY} is not below 2^128`);
  }
  throw new MasterSecretStorageError(
    `${where}: stored secret declares msBits=${msBits === undefined ? 'none' : String(msBits)}; this build accepts ` +
      `${FieldOperations.MS_BITS_FULL} (uniform mod q) and ${FieldOperations.MS_BITS_LEGACY} (the old 128-bit rule). ` +
      'Secrets minted under the 250-bit bound of before 2026-08 are not valid — regenerate with generateMasterSecret().',
  );
}

const rawScalar = (b: Uint8Array): bigint => BigInt('0x' + (Buffer.from(b).toString('hex') || '0'));

const aad = (did: string, metadataJson: string) => Buffer.from(`halp-ms-v2|${did}|${metadataJson}`, 'utf8');

/**
 * Secure storage backend using OS keychain
 */
class SecureStorage {
  private store: KeyStore | null | undefined;
  private kek: Buffer | undefined;

  constructor(private readonly opts: { keyStore?: KeyStore; env?: NodeJS.ProcessEnv } = {}) {}

  private keys(): KeyStore {
    if (this.store === undefined) this.store = this.opts.keyStore ?? defaultKeyStore(this.opts.env ?? process.env);
    if (!this.store) {
      throw new MasterSecretStorageError(
        'OS keychain (keytar) unavailable: refusing to store or read the master secret unprotected. ' +
          'Install the keychain backend (libsecret on Linux) so keytar loads, or set NODE_ENV=development for testing.',
      );
    }
    return this.store;
  }

  /** The random KEK from the keychain, created on first use. */
  private async getKek(): Promise<Buffer> {
    if (this.kek) return this.kek;
    const ks = this.keys();
    const stored = await ks.getPassword(SERVICE_NAME, KEK_ACCOUNT);
    if (stored) {
      const k = Buffer.from(stored, 'base64');
      if (k.length !== 32) throw new MasterSecretStorageError('stored key-encryption key is corrupt');
      this.kek = k;
    } else {
      this.kek = randomBytes(32);
      await ks.setPassword(SERVICE_NAME, KEK_ACCOUNT, this.kek.toString('base64'));
    }
    return this.kek;
  }

  async storeMasterSecret(holderDid: string, masterSecret: bigint, metadata: MasterSecretMetadata): Promise<void> {
    FieldOperations.assertMasterSecret(masterSecret, 'SecureStorage.storeMasterSecret');
    checkStoredSecret(masterSecret, metadata?.msBits, 'SecureStorage.storeMasterSecret');
    const kek = await this.getKek();
    const metadataJson = JSON.stringify(metadata);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', kek, iv);
    cipher.setAAD(aad(holderDid, metadataJson));
    const ct = Buffer.concat([cipher.update(Buffer.from(FieldOperations.scalarToBytes(masterSecret))), cipher.final()]);
    const blob = JSON.stringify({
      version: STORAGE_VERSION, alg: 'A256GCM',
      iv: iv.toString('hex'), authTag: cipher.getAuthTag().toString('hex'), ciphertext: ct.toString('hex'),
      metadata: metadataJson,
    });
    await this.keys().setPassword(SERVICE_NAME, `ms:${holderDid}`, blob);
  }

  async getMasterSecret(holderDid: string): Promise<bigint | null> {
    const stored = await this.keys().getPassword(SERVICE_NAME, `ms:${holderDid}`);
    if (!stored) return null;
    const data = JSON.parse(stored);
    let plain: Buffer;
    let metadata: MasterSecretMetadata;
    if (data.version === 1) {
      // Legacy blob under the constant key: decrypt once, then re-wrap under the KEK (v2).
      const d = createDecipheriv('aes-256-gcm', LEGACY_V1_KEY, Buffer.from(data.iv, 'hex'));
      d.setAuthTag(Buffer.from(data.authTag, 'hex'));
      plain = Buffer.concat([d.update(Buffer.from(data.ciphertext, 'hex')), d.final()]);
      metadata = data.metadata;
    } else if (data.version === STORAGE_VERSION) {
      const d = createDecipheriv('aes-256-gcm', await this.getKek(), Buffer.from(data.iv, 'hex'));
      d.setAAD(aad(holderDid, data.metadata));
      d.setAuthTag(Buffer.from(data.authTag, 'hex'));
      try {
        plain = Buffer.concat([d.update(Buffer.from(data.ciphertext, 'hex')), d.final()]);
      } catch {
        throw new MasterSecretStorageError('master secret blob failed authentication (tampered, wrong key, or another DID)');
      }
      metadata = JSON.parse(data.metadata);
    } else {
      throw new MasterSecretStorageError(`unknown master secret storage version ${data.version}`);
    }

    // Read the stored value WITHOUT reducing mod q (bytesToScalar would silently rewrite a value
    // ≥ q), then apply the rule of its msBits tag, so a failure names storage rather than
    // surfacing later as an unexplained login rejection.
    const ms = checkStoredSecret(rawScalar(plain), metadata?.msBits, 'SecureStorage.getMasterSecret');
    if (data.version === 1) {
      console.warn(`[MasterSecretManager] migrated the master secret of ${holderDid} from the v1 (constant-key) format`);
      await this.storeMasterSecret(holderDid, ms, { ...withoutLegacy(metadata), version: STORAGE_VERSION });
    }
    return ms;
  }

  async getMetadata(holderDid: string): Promise<MasterSecretMetadata | null> {
    const stored = await this.keys().getPassword(SERVICE_NAME, `ms:${holderDid}`);
    if (!stored) return null;
    const data = JSON.parse(stored);
    return withoutLegacy(typeof data.metadata === 'string' ? JSON.parse(data.metadata) : data.metadata);
  }

  async deleteMasterSecret(holderDid: string): Promise<boolean> {
    return await this.keys().deletePassword(SERVICE_NAME, `ms:${holderDid}`);
  }
}

/**
 * Master Secret Manager
 */
export class MasterSecretManager {
  private storage: SecureStorage;

  /** `keyStore` replaces the OS keychain (tests, or a persistent store); `env` is read for NODE_ENV. */
  constructor(opts: { keyStore?: KeyStore; env?: NodeJS.ProcessEnv } = {}) {
    this.storage = new SecureStorage(opts);
  }

  /**
   * Passphrase-protected export of a holder's master secret (to move it to another device).
   * scrypt(passphrase, 16-byte salt) → AES-256-GCM, AAD bound to the DID. The JSON contains no
   * secret in the clear; without the passphrase it is useless.
   */
  async exportMasterSecret(holderDid: string, passphrase: string): Promise<string> {
    if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
      throw new MasterSecretStorageError(`export passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
    }
    const ms = await this.getMasterSecret(holderDid);
    const metadata = await this.storage.getMetadata(holderDid);
    const salt = randomBytes(16);
    const key = await scrypt(passphrase, salt, 32);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(`halp-ms-export-v1|${holderDid}`, 'utf8'));
    const ct = Buffer.concat([cipher.update(Buffer.from(FieldOperations.scalarToBytes(ms))), cipher.final()]);
    return JSON.stringify({
      format: 'halp-ms-export', v: 1, did: holderDid,
      kdf: { alg: 'scrypt', N: EXPORT_SCRYPT.N, r: EXPORT_SCRYPT.r, p: EXPORT_SCRYPT.p, salt: salt.toString('hex') },
      iv: iv.toString('hex'), tag: cipher.getAuthTag().toString('hex'), ct: ct.toString('hex'),
      metadata,
    });
  }

  /** Import an export made by exportMasterSecret. Refuses to overwrite an existing secret unless asked. */
  async importMasterSecret(exported: string, passphrase: string, opts: { overwrite?: boolean } = {}): Promise<MasterSecretMetadata> {
    let e: any;
    try {
      e = JSON.parse(exported);
    } catch {
      throw new MasterSecretStorageError('not a master secret export');
    }
    if (e?.format !== 'halp-ms-export' || e.v !== 1 || e.kdf?.alg !== 'scrypt' || typeof e.did !== 'string') {
      throw new MasterSecretStorageError('not a master secret export');
    }
    if (e.kdf.N !== EXPORT_SCRYPT.N || e.kdf.r !== EXPORT_SCRYPT.r || e.kdf.p !== EXPORT_SCRYPT.p) {
      throw new MasterSecretStorageError('unsupported key-derivation parameters');
    }
    const key = await scrypt(passphrase, Buffer.from(e.kdf.salt, 'hex'), 32);
    const d = createDecipheriv('aes-256-gcm', key, Buffer.from(e.iv, 'hex'));
    d.setAAD(Buffer.from(`halp-ms-export-v1|${e.did}`, 'utf8'));
    d.setAuthTag(Buffer.from(e.tag, 'hex'));
    let plain: Buffer;
    try {
      plain = Buffer.concat([d.update(Buffer.from(e.ct, 'hex')), d.final()]);
    } catch {
      throw new MasterSecretStorageError('wrong passphrase or corrupted export');
    }
    // The export keeps the secret's msBits tag: an old 128-bit secret stays tagged 128.
    const msBits = e.metadata?.msBits;
    const ms = checkStoredSecret(rawScalar(plain), msBits, 'importMasterSecret');
    if (!opts.overwrite && (await this.storage.getMetadata(e.did))) {
      throw new MasterSecretStorageError('a master secret already exists for this DID (pass { overwrite: true } to replace it)');
    }
    const metadata: MasterSecretMetadata = { ...withoutLegacy(e.metadata), msBits, version: STORAGE_VERSION };
    await this.storage.storeMasterSecret(e.did, ms, metadata);
    return metadata;
  }

  /**
   * Generate a new master secret for holder
   * Returns metadata only (never exposes the actual secret)
   */
  async generateMasterSecret(holderDid: string): Promise<MasterSecretMetadata> {
    console.log('\n╔═══════════════════════════════════════════════════════════╗');
    console.log('║       MASTER SECRET GENERATION (Demonstration)           ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('\n[Teacher Demo] Cryptographic Master Secret Generation Process\n');
    
    // Check if master secret already exists
    const existing = await this.storage.getMetadata(holderDid);
    if (existing) {
      throw new Error('Master secret already exists for this DID');
    }

    console.log('Step 1: Generating cryptographically secure random scalar');
    console.log('  Algorithm: uniform scalar mod q (BLS12-381 scalar field), 48 random bytes from crypto.randomBytes()');
    // Uniform mod q (FieldOperations.randomMasterSecret); see FieldOperations.MS_BITS_FULL.
    const masterSecret = FieldOperations.randomMasterSecret();
    console.log('  ✓ Master secret generated (never exposed)\n');

    const metadata: MasterSecretMetadata = {
      msBits: FieldOperations.MS_BITS_FULL,
      createdAt: Date.now(),
      version: STORAGE_VERSION
    };
    
    console.log('Step 2: Encrypting and storing in OS keychain');
    console.log('  Encryption: AES-256-GCM');
    console.log('  Storage: System keychain (keytar)');
    console.log(`  Account: ${holderDid}`);
    // Store master secret securely
    await this.storage.storeMasterSecret(holderDid, masterSecret, metadata);
    console.log('  ✓ Master secret encrypted and stored securely\n');
    
    console.log('═══════════════════════════════════════════════════════════');
    console.log('✅ MASTER SECRET GENERATION COMPLETE');
    console.log(`   Holder DID: ${holderDid}`);
    console.log(`   Created: ${new Date(metadata.createdAt).toISOString()}`);
    console.log('═══════════════════════════════════════════════════════════\n');
    
    return metadata;
  }

  /**
   * Get master secret (internal use only - use carefully!)
   */
  async getMasterSecret(holderDid: string): Promise<bigint> {
    const ms = await this.storage.getMasterSecret(holderDid);
    
    if (ms === null) {
      throw new Error('Master secret not found for this DID');
    }
    
    return ms;
  }

  /**
   * Check if master secret exists for DID
   */
  async hasMasterSecret(holderDid: string): Promise<boolean> {
    const metadata = await this.storage.getMetadata(holderDid);
    return metadata !== null;
  }

  /**
   * Get metadata for master secret
   */
  async getMetadata(holderDid: string): Promise<MasterSecretMetadata | null> {
    return await this.storage.getMetadata(holderDid);
  }

  /**
   * Delete master secret (WARNING: This will invalidate all credentials!)
   */
  async deleteMasterSecret(holderDid: string): Promise<boolean> {
    console.warn('⚠️  Deleting master secret - all credentials will be invalidated!');
    return await this.storage.deleteMasterSecret(holderDid);
  }
}

export default new MasterSecretManager();
