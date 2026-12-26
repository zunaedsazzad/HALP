/**
 * The verifier's Groth16 key for HALP logins (committed-input method, A1 since 2026-12-26).
 *
 * The proof attests that ONE master secret derives the pseudonym Poseidon(ms, nonce, domain) and
 * the nullifier Poseidon(ms, domain) (STATIC per domain, for revocation). ms is a COMMITTED public
 * input: the client sends D = ms·IC_ms + v·δ1 and C' = C − v·G1, never ms (wallet-sdk
 * groth16-committed.ts). The proof does NOT attest that the nullifier is unbanned: the caller looks
 * it up in the ban list (auth-checks.ts).
 *
 * The key file is verification_key_with_delta1.json: snarkjs's verification key with vk_delta_1
 * added. δ1 must be pinned, or a verifier that took δ1' = IC_ms would accept a D for one ms and a
 * Groth16 proof for another (docs/leg-c-checks.md §3). So the fingerprint is
 * VK_SHA256_D1 = SHA-256 of that object as canonical JSON (wallet-sdk vk-pin), and at load the key
 * must also pass Groth16Committed.loadVerifierKey: γ2 = the G2 generator, δ1 a valid non-identity
 * point with e(δ1, g2) = e(g1, δ2), IC_ms ≠ 0.
 *
 * Fails closed: missing pin, unreadable key, a mismatch or a failed key check → not ready, every
 * login rejected, and app.ts refuses to start. Only NODE_ENV=development may run without a pin: it
 * then trusts the key on disk (after the key checks) and prints the hash to pin.
 *
 * The earlier verify(proof, publicInputs, publicSignals) method is gone: it verified an ordinary
 * Groth16 proof against client-supplied public signals (which would now have to hold ms) and logged
 * them. Logins are verified by AuthOrchestrator.verifyLogin with getCommittedKey().
 */

import * as fs from 'fs';
import * as path from 'path';
import { vkHash, parseVkPin, Groth16Committed } from 'wallet-sdk';

// verifier-service/circuits/ from both src/services/ (ts-node) and dist/services/ (built).
// It used to be path.join(__dirname, '..', 'circuits'), i.e. src/circuits or dist/circuits,
// which do not exist: the key never loaded and every proof was rejected (found while fixing G-2).
const CIRCUITS_DIR = path.join(__dirname, '..', '..', 'circuits');
const VERIFICATION_KEY_PATH = path.join(CIRCUITS_DIR, 'verification_key_with_delta1.json');

export type CommittedKey = Groth16Committed.CommittedKey;

export interface VkStatus {
  ready: boolean;
  /** VK_SHA256_D1 of the key on disk (when it could be read) */
  vkHash?: string;
  /** the configured pin, if any */
  pinned?: string;
  error?: string;
}

export class SnarkVerifier {
  private key: CommittedKey | null = null;
  private vkStatus: VkStatus = { ready: false };
  private readonly vkPath: string;
  private readonly env: NodeJS.ProcessEnv;

  constructor(opts: { vkPath?: string; env?: NodeJS.ProcessEnv } = {}) {
    this.vkPath = opts.vkPath ?? VERIFICATION_KEY_PATH;
    this.env = opts.env ?? process.env;
    this.loadVerificationKey();
  }

  /** Why the verifier is (not) ready: app.ts refuses to start unless ready. */
  status(): VkStatus {
    return { ...this.vkStatus };
  }

  isCircuitReady(): boolean {
    return this.key !== null;
  }

  /** The checked, pinned key, or null (callers must then refuse to verify). */
  getCommittedKey(): CommittedKey | null {
    return this.key;
  }

  /**
   * Load the key and check it against VK_SHA256_D1 and the committed-input key checks. Never
   * throws: the result is in status(); anything but a pinned, checked key leaves the verifier not
   * ready (every login rejected).
   */
  private loadVerificationKey(): void {
    const fail = (error: string, extra: Partial<VkStatus> = {}) => {
      this.key = null;
      this.vkStatus = { ready: false, error, ...extra };
      console.error(`[SnarkVerifier] ✗ ${error} — every login will be rejected`);
    };
    let vkD1: unknown;
    let hash: string;
    try {
      vkD1 = JSON.parse(fs.readFileSync(this.vkPath, 'utf-8'));
      hash = vkHash(vkD1);
    } catch (e) {
      return fail(`cannot load a Groth16 verification key from ${this.vkPath}: ${(e as Error).message}`);
    }
    const raw = this.env.VK_SHA256_D1;
    let pin: string | undefined;
    if (raw === undefined || raw === '') {
      if (this.env.NODE_ENV !== 'development') {
        const old = this.env.VK_SHA256 ? ' (VK_SHA256 alone is not enough: it does not cover δ1)' : '';
        return fail(`VK_SHA256_D1 is required (the published fingerprint of verification_key_with_delta1.json; this key is ${hash})${old}`, { vkHash: hash });
      }
      console.warn(
        `!! [SnarkVerifier] VK_SHA256_D1 is not set (NODE_ENV=development): trusting the key on disk.\n` +
          `!! Pin it with VK_SHA256_D1=${hash}`,
      );
    } else {
      try {
        pin = parseVkPin(raw);
      } catch (e) {
        return fail((e as Error).message.replace('VK_SHA256 ', 'VK_SHA256_D1 '), { vkHash: hash });
      }
      if (pin !== hash) {
        return fail(`verification key ${hash.slice(0, 16)}… does not match the pinned VK_SHA256_D1 ${pin.slice(0, 16)}…`, { vkHash: hash, pinned: pin });
      }
    }
    try {
      this.key = Groth16Committed.loadVerifierKey(vkD1, hash);
    } catch (e) {
      return fail((e as Error).message, { vkHash: hash, ...(pin ? { pinned: pin } : {}) });
    }
    this.vkStatus = { ready: true, vkHash: hash, ...(pin ? { pinned: pin } : {}) };
    if (pin) console.log(`[SnarkVerifier] ✓ Verification key pinned (VK_SHA256_D1 ${hash.slice(0, 16)}…), committed-input key checks passed`);
  }

  /** Replace the key (tests, dynamic loading). The replacement must match the pin too (or the dev rule). */
  setVerificationKey(vkD1: unknown): void {
    const pin = this.env.VK_SHA256_D1 ? parseVkPin(this.env.VK_SHA256_D1) : undefined;
    const hash = vkHash(vkD1);
    if (pin ? pin !== hash : this.env.NODE_ENV !== 'development') {
      throw new Error(`setVerificationKey: key ${hash.slice(0, 16)}… is not the pinned verification key`);
    }
    this.key = Groth16Committed.loadVerifierKey(vkD1, hash);
    this.vkStatus = { ready: true, vkHash: hash, ...(pin ? { pinned: pin } : {}) };
  }
}

export default new SnarkVerifier();
