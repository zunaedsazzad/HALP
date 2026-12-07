/**
 * G-12 unit tests: canonicalizeDomain, domainFromOrigin, loginDomain, and that
 * PoseidonHash.domainHash canonicalizes.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/domain.test.js
 */
import { strict as assert } from 'node:assert';
import {
  canonicalizeDomain, domainFromOrigin, loginDomain, DomainError, DomainMismatchError,
} from '../src/domain';
import { PoseidonHash } from '../src/poseidon-hash';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
const bad = (input: string) => assert.throws(() => canonicalizeDomain(input), DomainError, `should reject ${JSON.stringify(input)}`);

async function main() {
  console.log('\n=== Group 1: canonical forms ===');
  for (const [input, want] of [
    ['bank.example', 'bank.example'],
    ['BANK.Example', 'bank.example'],
    ['bank.example.', 'bank.example'],
    ['bank.example:443', 'bank.example'],
    ['bank.example:8443', 'bank.example'],
    ['https://bank.example', 'bank.example'],
    ['https://BANK.example:443/login?x=1#y', 'bank.example'],
    ['http://bank.example:80/', 'bank.example'],
    ['login.bank.example', 'login.bank.example'],
  ] as const) assert.equal(canonicalizeDomain(input), want, input);
  ok('case, one trailing dot, port, scheme, path, query and fragment are normalized away');
  assert.notEqual(canonicalizeDomain('login.bank.example'), canonicalizeDomain('bank.example'));
  ok('the domain is the exact host: a subdomain is a different domain');

  assert.equal(canonicalizeDomain('bücher.example'), 'xn--bcher-kva.example');
  assert.equal(canonicalizeDomain('BÜCHER.example'), 'xn--bcher-kva.example');
  assert.equal(canonicalizeDomain('xn--bcher-kva.example'), 'xn--bcher-kva.example');
  assert.equal(canonicalizeDomain('ｂａｎｋ.example'), 'bank.example'); // full-width folds (UTS #46)
  ok('IDN → punycode (Unicode and A-label agree); full-width characters fold');

  assert.equal(canonicalizeDomain('localhost:3002'), 'localhost');
  assert.equal(canonicalizeDomain('127.0.0.1:3002'), '127.0.0.1');
  assert.equal(canonicalizeDomain('http://0x7f.1'), '127.0.0.1');
  assert.equal(canonicalizeDomain('[::1]:3002'), '[::1]');
  assert.equal(canonicalizeDomain('http://[0:0:0:0:0:0:0:1]/'), '[::1]');
  ok('localhost and IPv4 / IPv6 literals normalize');

  const l63 = 'a'.repeat(63);
  const max = [l63, l63, l63, 'a'.repeat(61)].join('.'); // 253 characters
  assert.equal(canonicalizeDomain(max), max);
  assert.equal(canonicalizeDomain(max + '.'), max);
  ok('63-character labels and a 253-character name are accepted');

  console.log('\n=== Group 2: rejected inputs ===');
  for (const s of [
    '', ' bank.example', 'bank .example', 'bank.example\n',
    'bank.example/login', 'bank.example?x', 'bank.example#x', 'user@bank.example',
    'https://user:pw@bank.example', 'ftp://bank.example', 'javascript://bank.example',
    'bank..example', '.bank.example', 'bank.example..', '.', '..',
    '-bank.example', 'bank-.example', 'ba_nk.example', 'a'.repeat(64) + '.example',
    max + 'a', 'https://', 'bank.example:99999',
  ]) bad(s);
  ok('whitespace, paths, credentials, non-http schemes, empty labels, bad LDH, over-long names');

  console.log('\n=== Group 3: wallet derives the domain from the verifier origin ===');
  assert.equal(domainFromOrigin('https://Bank.Example:8443/api'), 'bank.example');
  assert.equal(domainFromOrigin('http://localhost:3002'), 'localhost');
  assert.equal(domainFromOrigin('http://127.0.0.1:3002'), '127.0.0.1');
  assert.throws(() => domainFromOrigin('http://bank.example'), DomainError);
  assert.throws(() => domainFromOrigin('bank.example'), DomainError);
  ok('https origins only; plain http only for loopback');

  assert.equal(loginDomain('https://bank.example'), 'bank.example');
  assert.equal(loginDomain('https://bank.example', {}), 'bank.example');
  assert.equal(loginDomain('https://bank.example', { domain: 'BANK.example.' }), 'bank.example');
  ok('a challenge naming the same domain (any spelling), or none, proves for the origin');

  assert.throws(() => loginDomain('https://evil.example', { domain: 'bank.example' }), DomainMismatchError);
  assert.throws(() => loginDomain('https://bank.example', { domain: 'login.bank.example' }), DomainMismatchError);
  assert.throws(() => loginDomain('https://bank.example', { domain: 'bank.example/x' }), DomainMismatchError);
  assert.throws(() => loginDomain('https://bank.example', { domain: 42 }), DomainMismatchError);
  try {
    loginDomain('https://evil.example', { domain: 'bank.example' });
  } catch (e) {
    assert.match((e as Error).message, /refusing to prove.*evil\.example.*bank\.example/);
  }
  ok('a challenge naming another domain → DomainMismatchError with a clear message');

  console.log('\n=== Group 4: domainHash canonicalizes ===');
  await PoseidonHash.init();
  const h = PoseidonHash.domainHash('bank.example');
  for (const v of ['BANK.example', 'bank.example.', 'https://bank.example:443/login', 'bank.example:8443']) {
    assert.equal(PoseidonHash.domainHash(v), h, v);
  }
  assert.notEqual(PoseidonHash.domainHash('login.bank.example'), h);
  assert.equal(PoseidonHash.domainHash('bücher.example'), PoseidonHash.domainHash('xn--bcher-kva.example'));
  assert.throws(() => PoseidonHash.domainHash('bank..example'), DomainError);
  ok('spelling variants share one domainHash; invalid domains throw');

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
