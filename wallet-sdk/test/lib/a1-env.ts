/**
 * Shared fixtures for the TypeScript tests (A1, 2026-12-26): the real dev keys of circuits/build,
 * the wallet's prover, the website's key, blind issuance, login inputs and the test-only adversary
 * (test/lib/adversary.cjs, given THIS build's modules). Not a test itself (run-suite runs
 * _tbuild/test/*.test.js only). Nothing here prints a secret.
 */
import { existsSync, readFileSync } from 'fs';
import { resolve } from 'path';
import * as ao from '../../src/auth-orchestrator';
import * as gc from '../../src/groth16-committed';
import * as bi from '../../src/blind-issuance';
import * as bbs from '../../src/bbs-noble';
import { PoseidonHash } from '../../src/poseidon-hash';
import { FieldOperations } from '../../src/crypto-utils';

/** The repository root: the first ancestor of this file with circuits/build (works from test/ and _tbuild/test/). */
export const ROOT = (() => {
  let d = __dirname;
  for (let i = 0; i < 8; i++, d = resolve(d, '..')) if (existsSync(resolve(d, 'circuits/build/halp-auth_final.zkey'))) return d;
  throw new Error('circuits/build not found above ' + __dirname);
})();
const BUILD = resolve(ROOT, 'circuits/build');
export const PATHS = {
  wasm: resolve(BUILD, 'halp-auth_js/halp-auth.wasm'),
  zkey: resolve(BUILD, 'halp-auth_final.zkey'),
  vkD1: resolve(BUILD, 'verification_key_with_delta1.json'),
  pinD1: resolve(BUILD, 'verification_key_with_delta1.sha256'),
};
export const mem = (f: string) => ({ type: 'mem' as const, data: new Uint8Array(readFileSync(f)) });
export const PIN_D1 = readFileSync(PATHS.pinD1, 'utf8').trim();
export const openWallet = () => gc.openCommittedProver(mem(PATHS.zkey), mem(PATHS.wasm), PIN_D1);
export const verifierKey = () => gc.loadVerifierKey(JSON.parse(readFileSync(PATHS.vkD1, 'utf8')), PIN_D1);

export const Q = FieldOperations.FIELD_MODULUS;
export const hex = (x: bigint) => x.toString(16).padStart(64, '0');
let n = 0;
/** A verifier challenge record (uniform below q). */
export const newCtx = (over: Partial<ao.LoginContext> = {}): ao.LoginContext =>
  ({ challengeId: `ch_${++n}`, challenge: hex(FieldOperations.randomScalar()), purpose: 'login', ...over });

export interface Holder { ms: bigint; pkHex: string; issuerPk: ReturnType<typeof bbs.ser.g2FromHex>; cred: any; sig: bbs.Signature; scalars: bigint[] }
/** A blind-issued credential for `ms` (default: a new secret, uniform mod q). */
export function issue(ms: bigint = FieldOperations.randomMasterSecret(), subject: any = { id: 'nym:x', name: 'Alice', age: 30 }): Holder {
  const { skHex, pkHex } = bi.issuerKeyGen();
  const cred = { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:a1', type: ['VerifiableCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z', credentialSubject: subject };
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sig = bi.deserializeSig(bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred));
  return { ms, pkHex, issuerPk: bbs.ser.g2FromHex(pkHex), cred, sig, scalars: bi.fullScalars(ms, cred) };
}

/** proveAuth input for holder X at domainHash dh (P and Nf computed from `msCircuit`, default X.ms). */
export function loginInput(X: Holder, dh: bigint, o: { ctx?: ao.LoginContext; revealedIdx?: number[]; msCircuit?: bigint; sessionNonce?: bigint } = {}): ao.AuthProveInput {
  const sessionNonce = o.sessionNonce ?? FieldOperations.randomScalar();
  const m = o.msCircuit ?? X.ms;
  return { context: o.ctx ?? newCtx(), issuerPk: X.issuerPk, sig: X.sig, ms: X.ms, scalars: X.scalars, revealedIdx: o.revealedIdx ?? [1],
    domainHash: dh, sessionNonce, pseudonym: PoseidonHash.hash3(m, sessionNonce, dh), nullifier: PoseidonHash.deriveNullifier(m, dh) };
}
export const expectation = (i: ao.AuthProveInput, dh: bigint = i.domainHash): ao.LoginExpectation => ({ ...i.context, domainHash: dh });

/** Wire round trip, as a website receives it. */
export const roundTrip = (pkg: ao.AuthPackage): ao.AuthPackage => ao.parseAuthPackage(JSON.parse(JSON.stringify(ao.toWire(pkg))));

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { makeAdversary } = require(resolve(ROOT, 'wallet-sdk/test/lib/adversary.cjs'));
// eslint-disable-next-line @typescript-eslint/no-var-requires
const snarkjs = require('snarkjs');
export interface AdvHooks {
  legANonceMs?: bigint; v?: bigint; rhoV?: bigint | ((rhoMs: bigint) => bigint);
  msInLink?: bigint; msInCircuit?: bigint; circuit?: Record<string, bigint>;
  sendC?: boolean; alsoWithC?: boolean; prover?: unknown; key?: gc.CommittedKey;
}
export const adversary: {
  prove(input: ao.AuthProveInput, wallet: gc.WalletProver, h?: AdvHooks): Promise<{ pkg: ao.AuthPackage; wire: ao.AuthPackageWire; pkgWithC?: ao.AuthPackage; wireWithC?: ao.AuthPackageWire }>;
} = makeAdversary({ ao, bbs, gc, FieldOperations, snarkjs });
