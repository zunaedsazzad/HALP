/**
 * G-5 unit tests: every proof is bound to ONE verifier challenge record
 * {challengeId, challenge, registryRoot, purpose}, the pinned issuer key and the revealed
 * attributes, through the HALP_AUTH_V2 transcript and the SNARK binding value.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/login-context.test.js
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as bi from '../src/blind-issuance';
import * as bbs from '../src/bbs-noble';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';

let passed = 0;
const own = (p: ao.AuthPackage) => ({ commitmentX: p.commitmentX, commitmentY: p.commitmentY });
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
const P = FieldOperations.FIELD_MODULUS;
const hex = (x: bigint) => x.toString(16).padStart(64, '0');
const fieldHex = () => hex(bbs.randScalar() % P);
let n = 0;
const newCtx = (over: Partial<ao.LoginContext> = {}): ao.LoginContext =>
  ({ challengeId: `ch_${++n}`, challenge: fieldHex(), registryRoot: fieldHex(), purpose: 'login', ...over });

async function main() {
  await PoseidonHash.init();
  const ms = FieldOperations.randomMasterSecret();
  const issue = () => {
    const { skHex, pkHex } = bi.issuerKeyGen();
    const cred = { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:g5', type: ['VerifiableCredential'],
      issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z', credentialSubject: { id: 'nym:x', name: 'Alice', age: 30 } };
    const { msg, sPrimeHex } = bi.holderCommit(ms);
    const { partial } = bi.issuerBlindSign(skHex, msg, cred);
    return { cred, pk: bbs.ser.g2FromHex(pkHex), sig: bi.deserializeSig(bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred)) };
  };
  const I = issue(), other = issue();
  const D = PoseidonHash.domainHash('bank.example');
  const input = (context: unknown, revealedIdx: number[] = [1]): ao.AuthProveInput => {
    const sessionNonce = bbs.randScalar() % P;
    return { context: context as ao.LoginContext, issuerPk: I.pk, sig: I.sig, ms, scalars: bi.fullScalars(ms, I.cred), revealedIdx,
      domainHash: D, sessionNonce, pseudonym: PoseidonHash.hash3(ms, sessionNonce, D), nullifier: PoseidonHash.deriveNullifier(ms, D) };
  };

  console.log('\n=== Group 1: no proof without a valid challenge record ===');
  const badCtx: unknown[] = [
    undefined, null, {},
    newCtx({ challenge: hex(P) }), newCtx({ challenge: hex(P + 5n) }),
    newCtx({ challenge: 'AB'.repeat(32) }), newCtx({ challenge: 'ab' }),
    newCtx({ registryRoot: 'f'.repeat(64) }), newCtx({ challengeId: '' }), newCtx({ challengeId: 'a b' }),
    newCtx({ challengeId: 'x'.repeat(129) }), newCtx({ purpose: 'admin' as any }),
  ];
  for (const c of badCtx) assert.throws(() => ao.proveAuth(input(c)), ao.LoginContextError, JSON.stringify(c));
  assert.throws(() => ao.proveAuth({ ...input(newCtx()), issuerPk: undefined as any }), /issuerPk/);
  ok('missing context, challenge / root ≥ p_BN254 or not 64 lowercase hex, bad id or purpose, no issuer key → refused');

  console.log('\n=== Group 2: verifyAuth recomputes the transcript from the VERIFIER\'s record ===');
  const ctx = newCtx();
  const pkg = ao.proveAuth(input(ctx));
  assert.equal(pkg.challengeId, ctx.challengeId);
  assert.equal(pkg.purpose, 'login');
  assert.equal(ao.verifyAuth(I.pk, pkg, ctx, own(pkg)).ok, true);
  const cases: [string, ao.LoginContext, string][] = [
    ['another challenge value', { ...ctx, challenge: fieldHex() }, 'legA'],
    ['another registry root', { ...ctx, registryRoot: fieldHex() }, 'legA'],
    ['another challengeId', { ...ctx, challengeId: 'ch_other' }, 'context'],
    ['another purpose', { ...ctx, purpose: 'self-revoke' }, 'purpose'],
  ];
  for (const [name, c, reason] of cases) assert.equal(ao.verifyAuth(I.pk, pkg, c, own(pkg)).reason, reason, name);
  assert.equal(ao.verifyAuth(I.pk, pkg, { ...ctx, challenge: 'zz' } as ao.LoginContext, own(pkg)).reason, 'context');
  assert.equal(ao.verifyAuth(other.pk, pkg, ctx, own(pkg)).ok, false, 'another (unpinned) issuer key');
  ok('challenge, registry root, challengeId, purpose and issuer key are all bound');

  // Changing what the package says about itself does not help: the verifier uses its own record.
  assert.equal(ao.verifyAuth(I.pk, { ...pkg, challengeId: 'ch_other' }, { ...ctx, challengeId: 'ch_other' }, own(pkg)).reason, 'legA');
  assert.equal(ao.verifyAuth(I.pk, { ...pkg, purpose: 'self-revoke' }, { ...ctx, purpose: 'self-revoke' }, own(pkg)).reason, 'legA');
  ok('relabelling a package (challengeId / purpose) breaks the transcript');

  console.log('\n=== Group 3: SNARK binding value ===');
  const lb = ao.snarkLegBInputs(pkg);
  assert.equal(BigInt('0x' + lb.challenge), ao.snarkChallenge(I.pk, pkg, ctx));
  assert.ok(BigInt('0x' + lb.challenge) < P);
  assert.equal(lb.registryRoot, ctx.registryRoot);
  assert.notEqual(ao.snarkChallenge(I.pk, pkg, { ...ctx, challenge: fieldHex() }), BigInt('0x' + lb.challenge));
  assert.notEqual(ao.snarkChallenge(other.pk, pkg, ctx), BigInt('0x' + lb.challenge));
  assert.notEqual(ao.snarkChallenge(I.pk, pkg, ctx), ao.fiatShamirChallenge(I.pk, pkg, ctx), 'domain-separated from c');
  ok('SNARK challenge = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p; changes with the challenge and the issuer key');

  const dec = (h: string) => BigInt('0x' + h).toString();
  const signals = ao.PUBLIC_SIGNAL_ORDER.map((k) => dec((lb as unknown as Record<string, string>)[k]));
  const expect: ao.LoginExpectation = { ...ctx, domainHash: D };
  assert.equal(ao.verifyLogin(I.pk, pkg, signals, expect).ok, true);
  assert.equal(ao.verifyLogin(I.pk, pkg, signals, { ...expect, challenge: fieldHex() }).reason, 'snark-challenge');
  assert.equal(ao.verifyLogin(I.pk, pkg, signals, { ...expect, registryRoot: fieldHex() }).reason, 'registryRoot');
  assert.equal(ao.verifyLogin(I.pk, pkg, signals, { ...expect, purpose: 'self-revoke' }).reason, 'purpose');
  assert.equal(ao.verifyLogin(I.pk, pkg, signals, { ...ctx } as any).reason, 'context');
  ok('verifyLogin: replay under another challenge, root or purpose is rejected');

  console.log('\n=== Group 4: revealed attributes are in the transcript ===');
  const c2 = newCtx();
  const p3 = ao.proveAuth(input(c2, [1, 2]));
  assert.equal(ao.verifyAuth(I.pk, p3, c2, own(p3)).ok, true);
  const dropped = { ...p3, revealedScalars: { 1: p3.revealedScalars[1] } };
  assert.equal(ao.verifyAuth(I.pk, dropped, c2, own(dropped)).ok, false, 'dropping a revealed attribute');
  ok('changing the revealed set breaks verification');

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
