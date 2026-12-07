/**
 * Master Secret Manager
 * Manages generation, storage, and retrieval of master secrets
 * Provides pseudonym derivation for privacy-preserving credential issuance
 */

import { FieldOperations, G1Operations, HashOperations, CryptoUtils } from './crypto-utils';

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
  pseudonym: string; // Hex-encoded public pseudonym
  /**
   * Bit bound of the stored secret. Secrets minted before the 128-bit bound have no
   * `msBits` and are rejected on retrieval: they are out of range for Leg C, and their
   * pseudonyms were derived as ms·G rather than from a hashed key. Regenerate.
   */
  msBits?: number;
  createdAt: number;
  version: number;
}

export interface PseudonymData {
  pseudonym: Uint8Array;
  context: string;
}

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

    // bytesToScalar reduces mod BN254 Fr, which is a no-op for an in-range secret but
    // would silently rewrite a legacy 250-bit one. Check the bound here so the failure
    // names storage, rather than surfacing later as an unexplained Leg C rejection.
    const ms = FieldOperations.bytesToScalar(plain);
    if (metadata?.msBits !== FieldOperations.MS_BITS) {
      throw new Error(
        `SecureStorage.getMasterSecret: stored secret declares msBits=${metadata?.msBits ?? 'none'}, ` +
          `this build requires ${FieldOperations.MS_BITS}. Secrets minted under the old ` +
          `250-bit bound are not valid — regenerate with generateMasterSecret().`,
      );
    }
    FieldOperations.assertMasterSecret(ms, 'SecureStorage.getMasterSecret');
    if (data.version === 1) {
      console.warn(`[MasterSecretManager] migrated the master secret of ${holderDid} from the v1 (constant-key) format`);
      await this.storeMasterSecret(holderDid, ms, { ...metadata, version: STORAGE_VERSION });
    }
    return ms;
  }

  async getMetadata(holderDid: string): Promise<MasterSecretMetadata | null> {
    const stored = await this.keys().getPassword(SERVICE_NAME, `ms:${holderDid}`);
    if (!stored) return null;
    const data = JSON.parse(stored);
    return typeof data.metadata === 'string' ? JSON.parse(data.metadata) : data.metadata;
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
    const ms = FieldOperations.bytesToScalar(plain);
    FieldOperations.assertMasterSecret(ms, 'importMasterSecret');
    if (!opts.overwrite && (await this.storage.getMetadata(e.did))) {
      throw new MasterSecretStorageError('a master secret already exists for this DID (pass { overwrite: true } to replace it)');
    }
    const metadata: MasterSecretMetadata = { ...e.metadata, msBits: FieldOperations.MS_BITS, version: STORAGE_VERSION };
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
    console.log(`  Algorithm: Random ${FieldOperations.MS_BITS}-bit scalar (Baby JubJub / BN254 compatible)`);
    console.log(`  Security: ${FieldOperations.MS_BITS}-bit entropy from crypto.randomBytes()`);
    // Generate cryptographically secure master secret.
    // Bounded to < 2^128 — the parameter `t` of Leg C's bounded-response cross-group
    // proof, and what lets that proof avoid bit decomposition. See FieldOperations.MS_BITS.
    const masterSecret = FieldOperations.randomMasterSecret();
    console.log('  ✓ Master secret generated (never exposed)');
    console.log(`  Bit length: ${masterSecret.toString(2).length} bits (bound: 2^${FieldOperations.MS_BITS})\n`);

    console.log('Step 2: Deriving base pseudonym using elliptic curve');
    console.log('  Formula: Nym = G1^k,  k = H("HALP_NYM_KEY_V1" ‖ ms) mod r');
    console.log('  Purpose: Public commitment to secret, enables unlinkable pseudonyms');
    // NOT G1^ms. `ms` is only 128 bits, and a published ms·G would fall to Pollard
    // kangaroo in ~2^64 operations; the hashed key is uniform over the full scalar
    // field. See G1Operations.deriveNymKey.
    const pseudonymPoint = G1Operations.derivePseudonym(masterSecret, '');
    const pseudonymBytes = G1Operations.serialize(pseudonymPoint);
    const pseudonymHex = CryptoUtils.bytesToHex(pseudonymBytes);
    console.log(`  ✓ Base pseudonym computed`);
    console.log(`  Pseudonym (hex): ${pseudonymHex.substring(0, 32)}...`);
    console.log(`  Length: ${pseudonymBytes.length} bytes\n`);

    const metadata: MasterSecretMetadata = {
      pseudonym: pseudonymHex,
      msBits: FieldOperations.MS_BITS,
      createdAt: Date.now(),
      version: STORAGE_VERSION
    };
    
    console.log('Step 3: Encrypting and storing in OS keychain');
    console.log('  Encryption: AES-256-GCM');
    console.log('  Storage: System keychain (keytar)');
    console.log(`  Account: ${holderDid}`);
    // Store master secret securely
    await this.storage.storeMasterSecret(holderDid, masterSecret, metadata);
    console.log('  ✓ Master secret encrypted and stored securely\n');
    
    console.log('═══════════════════════════════════════════════════════════');
    console.log('✅ MASTER SECRET GENERATION COMPLETE');
    console.log(`   Holder DID: ${holderDid}`);
    console.log(`   Base Pseudonym: ${metadata.pseudonym.substring(0, 16)}...`);
    console.log(`   Created: ${new Date(metadata.createdAt).toISOString()}`);
    console.log('═══════════════════════════════════════════════════════════\n');
    
    return metadata;
  }

  /**
   * Derive context-specific pseudonym for unlinkability
   * Different contexts produce unlinkable pseudonyms
   * 
   * @param holderDid - Holder's DID
   * @param context - Context string (e.g., "credential:UniversityDegree")
   * @returns Context-specific pseudonym
   */
  async deriveContextPseudonym(holderDid: string, context: string): Promise<PseudonymData> {
    console.log('\n╔═══════════════════════════════════════════════════════════╗');
    console.log('║     CONTEXT-SPECIFIC PSEUDONYM DERIVATION (Demo)        ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('\n[Teacher Demo] Unlinkable Pseudonym Generation\n');
    
    console.log('Step 1: Retrieving master secret from secure storage');
    console.log(`  Holder DID: ${holderDid}`);
    const masterSecret = await this.storage.getMasterSecret(holderDid);
    
    if (!masterSecret) {
      throw new Error('Master secret not found for this DID. Generate one first.');
    }
    console.log('  ✓ Master secret retrieved (encrypted in keychain)\n');

    console.log('Step 2: Generating context-specific curve generator');
    console.log(`  Context: "${context}"`);
    console.log('  Algorithm: Hash-to-Curve (BLS12-381 G1)');
    console.log(`  Hash input: "BBS_PSEUDONYM_${context}"`);
    console.log('  ✓ Context generator computed\n');

    console.log('Step 3: Computing context-specific pseudonym');
    console.log('  Formula: Nym_context = G_context^k_context');
    console.log('           k_context = H("HALP_NYM_KEY_V1" ‖ ms ‖ context) mod r');
    console.log('  Property: Different contexts yield unlinkable pseudonyms');
    // A PER-CONTEXT exponent, not the shared `ms`. Sharing one exponent across contexts
    // is not directly linkable on BLS12-381 (that is co-DDH, and hard here), but it
    // makes unlinkability depend on that assumption and lets one leaked G2 witness of
    // the exponent confirm every context at once. Independent keys remove both.
    const pseudonymPoint = G1Operations.derivePseudonym(masterSecret, context);
    const pseudonym = G1Operations.serialize(pseudonymPoint);
    const pseudonymHex = CryptoUtils.bytesToHex(pseudonym);
    console.log('  ✓ Pseudonym computed\n');
    
    console.log('═══════════════════════════════════════════════════════════');
    console.log('✅ CONTEXT PSEUDONYM DERIVED');
    console.log(`   Context: ${context}`);
    console.log(`   Pseudonym (hex): ${pseudonymHex.substring(0, 32)}...`);
    console.log(`   Full length: ${pseudonym.length} bytes`);
    console.log('   Unlinkability: ✓ (cannot link to other contexts)');
    console.log('═══════════════════════════════════════════════════════════\n');
    
    return {
      pseudonym,
      context
    };
  }

  /**
   * Get base pseudonym (derived from master secret)
   */
  async getBasePseudonym(holderDid: string): Promise<Uint8Array> {
    const metadata = await this.storage.getMetadata(holderDid);
    
    if (!metadata) {
      throw new Error('Master secret not found for this DID');
    }
    
    return CryptoUtils.hexToBytes(metadata.pseudonym);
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
