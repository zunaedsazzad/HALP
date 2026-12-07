/**
 * Circuit range checks that system soundness depends on (G-7, R-1). Witness generation only:
 * circom's `===` constraints abort witness computation, so a rejected witness throws.
 *
 * G-7: Leg C (crossgroup-bounded) is NOT sound on its own — a rational-witness prover is
 *      accepted with advantage ≈ 2^-8 (audit 2026-11-24). The system stays sound only because
 *      halp-auth.circom range-checks masterSecret with Num2Bits(129). Pinned here: ms = 2^129
 *      fails, ms = 2^129 − 1 passes. If someone widens that range check, this test fails.
 * R-1: the low-252-bit nullifier uses Num2Bits_strict (254 bits + AliasCheck). Pinned here: a
 *      witness claiming the low 252 bits of the ALIAS H + p (what plain Num2Bits(254) accepts)
 *      fails, while the honest nullifier passes.
 *
 * Run (needs circuits/build/*):  node test/circuit-bounds.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import * as snarkjs from 'snarkjs';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const bj = require(resolve(SDK, 'dist/babyjub-noble.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm'))) };
const circuitSrc = readFileSync(resolve(ROOT, 'circuits/halp-auth.circom'), 'utf8');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();
const P = FieldOperations.FIELD_MODULUS;
const MASK = (1n << 252n) - 1n;

// Empty indexed tree as the circuit sees it with all-zero witness (same construction as e2e-halp.mjs).
let root = PoseidonHash.hash3(0n, 0n, 0n);
for (let i = 0; i < 20; i++) root = PoseidonHash.hash2(root, 0n);

/** A witness that is consistent in every constraint EXCEPT possibly the ones under test. */
function witness(ms, domainHash, { nullifier } = {}) {
  const r = 123456789n;
  const C = bj.toPt(bj.commit(ms, r)); // ms·G + r·H on Baby JubJub (ms reduced mod ℓ, as the curve does)
  const sessionNonce = 42n;
  return {
    pseudonym: PoseidonHash.hash3(ms, sessionNonce, domainHash).toString(),
    nullifier: (nullifier ?? PoseidonHash.deriveNullifier(ms, domainHash)).toString(),
    commitmentX: C.x.toString(), commitmentY: C.y.toString(),
    registryRoot: root.toString(), challenge: '7', domainHash: domainHash.toString(), sessionNonce: sessionNonce.toString(),
    masterSecret: ms.toString(), blindingFactor: r.toString(),
    lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
    merkleSiblings: Array(20).fill('0'), merklePathIndices: Array(20).fill(0),
  };
}
async function accepts(input) {
  const l = console.log, e = console.error; console.log = console.error = () => {};
  try { await snarkjs.wtns.calculate(input, wasm, { type: 'mem' }); return true; } catch { return false; } finally { console.log = l; console.error = e; }
}
const D = PoseidonHash.domainHash('bank.example');

console.log('\n=== G-7: Num2Bits(129) on masterSecret is what keeps Leg C sound ===');
assert.match(circuitSrc, /HalpAuth\(20, 129\)/, 'main is instantiated with msBitWidth = 129');
assert.equal(await accepts(witness(FieldOperations.randomMasterSecret(), D)), true, 'control: a 128-bit ms');
assert.equal(await accepts(witness((1n << 128n), D)), true, '2^128 is inside the 129-bit range (one bit of headroom)');
assert.equal(await accepts(witness((1n << 129n) - 1n, D)), true, '2^129 − 1 is the largest accepted ms');
assert.equal(await accepts(witness(1n << 129n, D)), false, 'ms = 2^129 must be rejected');
assert.equal(await accepts(witness(bj.L_BJ + 5n, D)), false, 'ms = ℓ_bj + 5 (same C_bj as ms = 5) must be rejected');
ok('ms < 2^129 accepted; ms = 2^129 and the ℓ_bj alias rejected by the range check alone');

console.log('\n=== R-1: strict decomposition of the nullifier ===');
assert.match(circuitSrc, /component nfBits = Num2Bits_strict\(\);/, 'nullifier bits come from Num2Bits_strict');
// Find a (ms, domain) whose Poseidon output H has a 254-bit alias H + p (≈ 38 % of values).
let ms, d, H;
for (let k = 0; k < 200; k++) {
  ms = FieldOperations.randomMasterSecret();
  d = PoseidonHash.domainHash(`d${k}.example`);
  H = PoseidonHash.hash2(ms, d);
  if (H + P < (1n << 254n)) break;
}
assert.ok(H + P < (1n << 254n), 'found an aliasable Poseidon output');
const honest = H & MASK, alias = (H + P) & MASK;
assert.notEqual(honest, alias, 'the alias really gives a different 252-bit nullifier');
assert.equal(await accepts(witness(ms, d, { nullifier: honest })), true, 'control: honest nullifier');
assert.equal(await accepts(witness(ms, d, { nullifier: alias })), false, 'alias nullifier must be rejected');
ok('low252(H) accepted; low252(H + p) — a second nullifier for the same (ms, domain) — rejected');

console.log(`\n${passed} passed`);
process.exit(0);
