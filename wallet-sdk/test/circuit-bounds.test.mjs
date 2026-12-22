/**
 * halp-auth.circom on BLS12-381: the port itself, and the range checks system soundness depends
 * on (G-7, R-1). Witness generation only: circom's `===` constraints abort witness computation,
 * so a rejected witness throws. (Groth16 proofs with the key: test/groth16-bls12381.test.mjs, e2e-halp.mjs
 * and the other tests that prove.)
 *
 * Port: circuits/build is the current source compiled with --prime bls12381 (recompiled here and
 *      compared byte-for-byte): 7,288 constraints over q; every include comes from the vendored
 *      BLS12-381 circomlib fork; BASE_G / BASE_H equal jubjub-noble's G_J / H_J; the build
 *      scripts pass --prime bls12381 (docs/leg-b-curve-migration.md §3).
 * Honest users: witnesses pass and satisfy the r1cs, whatever the size of the nullifier hash.
 * G-7: Leg C (crossgroup-bounded) is NOT sound on its own — a rational-witness prover is accepted
 *      with advantage ≈ 2^-8 (audit 2026-11-24). The system stays sound because the circuit
 *      range-checks masterSecret with Num2Bits(129): ms = 2^129 fails, 2^129 − 1 and 0 pass,
 *      ms = ℓ_J + 5 (the same C_bj as ms = 5) fails.
 * Nullifier: the full Poseidon output, with no ban tree and no 252-bit mask (2026-12-23; the
 *      verifier checks bans, test/ban-check.test.mjs).
 * Other negatives (the prototype's scratch/bls12381-legb-port-2026-12-13/witness-bench.json):
 *      tampered pseudonym or commitment, a pseudonym hashed with BN254 Poseidon.
 *
 * Run (needs `npm run build`, circuits/build/* and circom on PATH):  node test/circuit-bounds.test.mjs
 */
import { createRequire } from 'module';
import { execFileSync } from 'child_process';
import { createHash } from 'crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { join, resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';
import * as snarkjs from 'snarkjs';
import { poseidon } from '@noble/curves/abstract/poseidon.js';
import { Field } from '@noble/curves/abstract/modular.js';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const CIRCUITS = resolve(ROOT, 'circuits');
const require = createRequire(import.meta.url);
const jj = require(resolve(SDK, 'dist/jubjub-noble.js'));
const K = require(resolve(SDK, 'dist/poseidon-constants-bls12381.js'));
const { buildPoseidon } = require('circomlibjs');
const R1CS = resolve(CIRCUITS, 'build/halp-auth.r1cs');
const WASM = resolve(CIRCUITS, 'build/halp-auth_js/halp-auth.wasm');
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(WASM)) };
const circuitSrc = readFileSync(resolve(CIRCUITS, 'halp-auth.circom'), 'utf8');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const q = K.POSEIDON_FIELD_MODULUS;
const MASK = (1n << 252n) - 1n;
const P254 = 1n << 254n;

// Poseidon over q from the generated constants (plain form, circomlib convention). Independent of
// the circuit's optimized-form constants: agreement below is what makes honest witnesses pass.
const Fq = Field(q);
const perms = new Map();
function H(xs) {
  const t = xs.length + 1;
  if (!perms.has(t)) {
    const k = K.POSEIDON_CONSTANTS[t];
    perms.set(t, poseidon({ Fp: Fq, t, roundsFull: 8, roundsPartial: k.roundsPartial, sboxPower: 5, mds: k.mds.map((r) => [...r]), roundConstants: k.roundConstants.map((r) => [...r]) }));
  }
  return perms.get(t)([0n, ...xs.map((x) => ((x % q) + q) % q)])[0];
}

// Deterministic stream: a failure must be reproducible.
let seed = 0x6a09e667f3bcc908b2fb1367ea8a1d3a5be0cd19137e2179n;
const next128 = () => (seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 192n)) >> 64n;

const dec = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, String(v)]));
/** A witness that is consistent in every constraint EXCEPT possibly the ones under test. */
function witness(ms, domainHash, { nullifier, pseudonym, r = 123456789n } = {}) {
  const C = jj.toPt(jj.commit(ms, r)); // ms·G_J + r·H_J on Jubjub (ms reduced mod ℓ_J, as the curve does)
  const sessionNonce = 42n;
  return dec({
    pseudonym: pseudonym ?? H([ms, sessionNonce, domainHash]),
    nullifier: nullifier ?? H([ms, domainHash]),
    commitmentX: C.x, commitmentY: C.y,
    challenge: 7n, domainHash, sessionNonce,
    masterSecret: ms, blindingFactor: r,
  });
}
async function accepts(input) {
  const l = console.log, e = console.error; console.log = console.error = () => {};
  try { await snarkjs.wtns.calculate(input, wasm, { type: 'mem' }); return true; } catch { return false; } finally { console.log = l; console.error = e; }
}
/** Search domains d = H([k]) for a fresh ms until pred(H(ms, d)) holds. */
function findUser(pred, tries = 2000) {
  for (let k = 0n; k < BigInt(tries); k++) {
    const ms = next128(), d = H([k, 0xd0d0n]);
    const raw = H([ms, d]);
    if (pred(raw)) return { ms, d, raw };
  }
  throw new Error('no user found for the predicate');
}
const D = H([0xbadn]); // a fixed domain hash

console.log('\n=== Port: the circuit is the BLS12-381 build of the current source ===');
{
  const info = await snarkjs.r1cs.info(R1CS);
  assert.equal(BigInt(info.prime), q, 'r1cs prime = BLS12-381 scalar field');
  assert.equal(info.nConstraints, 7288, 'constraint count (with the ban tree: 19,837)');
  assert.equal(info.nVars, 7292, 'wires');
  assert.equal(info.nPubInputs, 7, '7 public inputs');
  assert.equal(info.nPrvInputs, 2, 'private inputs: masterSecret, blindingFactor');
  const dir = mkdtempSync(join(tmpdir(), 'halp-circ-'));
  try {
    execFileSync('circom', ['halp-auth.circom', '--r1cs', '--prime', 'bls12381', '-o', dir], { cwd: CIRCUITS, stdio: 'pipe' });
    assert.equal(sha256(readFileSync(join(dir, 'halp-auth.r1cs'))), sha256(readFileSync(R1CS)), 'circuits/build/halp-auth.r1cs is stale: rebuild (circuits/build-circuit.sh)');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  ok('circuits/build/halp-auth.r1cs = fresh --prime bls12381 compile: 7,288 constraints, 7,292 wires, 7 public / 2 private inputs');

  const includes = [...circuitSrc.matchAll(/^include "([^"]+)";/gm)].map((m) => m[1]);
  assert.ok(includes.length >= 4 && includes.every((p) => p.startsWith('vendor/circomlib-bls12381/circuits/')), `includes: ${includes}`);
  for (const [file, re] of [
    ['build-circuit.sh', /^circom halp-auth\.circom [^\n]*--prime bls12381[^\n]*$/m],
    ['build-circuit.ps1', /\$compileCmd = "circom halp-auth\.circom [^"]*--prime bls12381[^"]*"/],
    ['package.json', /"compile": "circom halp-auth\.circom [^"]*--prime bls12381[^"]*"/],
  ]) {
    const src = readFileSync(resolve(CIRCUITS, file), 'utf8');
    const line = src.match(re);
    assert.ok(line, `${file}: compile command passes --prime bls12381`);
    assert.doesNotMatch(line[0], /-l node_modules/, `${file}: no stock circomlib on the include path`);
  }
  ok('every include is vendor/circomlib-bls12381; build-circuit.sh, build-circuit.ps1, package.json compile with --prime bls12381 and no -l node_modules');

  const base = (name) => {
    const m = circuitSrc.match(new RegExp(`var ${name}\\[2\\] = \\[\\s*(\\d+),\\s*(\\d+)\\s*\\];`));
    assert.ok(m, `${name} found in halp-auth.circom`);
    return { x: BigInt(m[1]), y: BigInt(m[2]) };
  };
  assert.deepEqual(base('BASE_G'), jj.G_J_COORDS, 'BASE_G = G_J');
  assert.deepEqual(base('BASE_H'), jj.H_J_COORDS, 'BASE_H = H_J');
  assert.match(circuitSrc, /= HalpAuth\(129\);/, 'main is instantiated with msBitWidth = 129');
  assert.match(circuitSrc, /component rBits = Num2Bits\(252\);/, 'blinding factor: 252 bits (ℓ_J < 2^252)');
  ok("BASE_G / BASE_H = jubjub-noble G_J / H_J (GroupHash(\"G\"/\"H\", \"HALP_PC_\")); HalpAuth(129); r in 252 bits");
}

console.log('\n=== Honest users ===');
{
  const ms = next128();
  const dir = mkdtempSync(join(tmpdir(), 'halp-wtns-'));
  try {
    const wtnsFile = join(dir, 'honest.wtns');
    await snarkjs.wtns.calculate(witness(ms, D), wasm, wtnsFile);
    assert.equal(await snarkjs.wtns.check(R1CS, wtnsFile), true, 'wtns.check');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  ok('an honest witness is generated and satisfies every r1cs constraint (wtns.check)');

  let high = 0, highOk = 0;
  for (let i = 0; i < 20; i++) {
    const u = findUser(() => true);
    if (u.raw >= P254) { high++; if (await accepts(witness(u.ms, u.d))) highOk++; }
    else assert.equal(await accepts(witness(u.ms, u.d)), true, 'honest user, hash < 2^254');
  }
  assert.ok(high > 0, 'some of 20 users have a raw nullifier hash ≥ 2^254');
  assert.equal(highOk, high, 'every user with a raw hash ≥ 2^254 is accepted');
  const top = findUser((h) => h >= P254 + (P254 >> 1n));
  assert.equal(await accepts(witness(top.ms, top.d)), true, 'a hash ≥ 1.5·2^254');
  ok(`20 random users accepted, ${high} of them with a nullifier ≥ 2^254`);

  // The SDK's PoseidonHash (wallet, verifier, registry) is the H these witnesses use.
  const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
  for (let i = 0; i < 8; i++) {
    const a = next128() * next128() % q, b = next128(), c = next128();
    assert.equal(PoseidonHash.hash2(a, b), H([a, b]), 'hash2');
    assert.equal(PoseidonHash.hash3(a, b, c), H([a, b, c]), 'hash3');
  }
  assert.equal(PoseidonHash.domainHash('bank.example'), H(PoseidonHash.domainChunks('bank.example')), 'domainHash');
  assert.equal(PoseidonHash.hash3(0n, 0n, 0n), H([0n, 0n, 0n]), 'empty leaf');
  const sdk = next128();
  const sdkD = PoseidonHash.domainHash('bank.example');
  assert.equal(await accepts(witness(sdk, sdkD, { nullifier: PoseidonHash.deriveNullifier(sdk, sdkD), pseudonym: PoseidonHash.hash3(sdk, 42n, sdkD) })), true,
    'a witness built with PoseidonHash');
  ok("the SDK's PoseidonHash equals the reference H, and a witness built from it (domainHash, nullifier, pseudonym) is accepted");

}

console.log('\n=== G-7: Num2Bits(129) on masterSecret is what keeps Leg C sound ===');
{
  assert.equal(await accepts(witness(next128(), D)), true, 'control: a 128-bit ms');
  assert.equal(await accepts(witness(1n << 128n, D)), true, '2^128 is inside the 129-bit range (one bit of headroom)');
  assert.equal(await accepts(witness((1n << 129n) - 1n, D)), true, '2^129 − 1 is the largest accepted ms');
  assert.equal(await accepts(witness(0n, D)), true, 'ms = 0 is in range');
  assert.equal(await accepts(witness(1n << 129n, D)), false, 'ms = 2^129 must be rejected');
  assert.deepEqual(jj.toPt(jj.commit(jj.L_J + 5n, 123456789n)), jj.toPt(jj.commit(5n, 123456789n)), 'ms = ℓ_J + 5 opens the same C_bj as ms = 5');
  assert.equal(await accepts(witness(jj.L_J + 5n, D)), false, 'ms = ℓ_J + 5 must be rejected');
  const ms = next128();
  assert.equal(await accepts(witness(ms + jj.L_J, D)), false, 'ms + ℓ_J must be rejected');
  ok('ms ∈ {0, 2^128, 2^129 − 1} accepted; ms = 2^129 and the ℓ_J aliases (same C_bj) rejected by the range check');
}

console.log('\n=== The nullifier is the full Poseidon output ===');
{
  assert.doesNotMatch(circuitSrc, /Num2Bits_strict\(\)|NonMembershipProof|MerkleProof/, 'no in-circuit ban proof, no mask');
  const u = findUser((h) => h >= 1n << 252n);
  assert.equal(await accepts(witness(u.ms, u.d)), true, 'control: Nf = H(ms, d)');
  assert.equal(await accepts(witness(u.ms, u.d, { nullifier: u.raw & MASK })), false, 'the masked nullifier of the tree design');
  assert.equal(await accepts(witness(u.ms, u.d, { nullifier: (u.raw + 1n) % q })), false, 'another value');
  ok('only Nf = H(ms, d) is accepted: a holder cannot show the verifier any other value than the one a ban names');
}

console.log('\n=== Other negative cases (prototype witness-bench) ===');
{
  const ms = next128();
  const w = witness(ms, D);
  assert.equal(await accepts({ ...w, pseudonym: String((BigInt(w.pseudonym) + 1n) % q) }), false, 'tampered pseudonym');
  assert.equal(await accepts({ ...w, commitmentX: String((BigInt(w.commitmentX) + 1n) % q) }), false, 'tampered commitment');
  const other = jj.toPt(jj.commit(ms, 987654321n));
  assert.equal(await accepts({ ...w, commitmentX: String(other.x), commitmentY: String(other.y) }), false, 'commitment to another blinding factor');
  const bn = await buildPoseidon();
  const P_BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const bnPseudonym = bn.F.toObject(bn([ms, 42n, D % P_BN].map((x) => bn.F.e(x))));
  assert.equal(await accepts(witness(ms, D, { pseudonym: bnPseudonym })), false, 'pseudonym hashed with BN254 Poseidon');
  ok('tampered pseudonym, tampered or foreign commitment and a BN254-Poseidon pseudonym all rejected');
}

console.log(`\n${passed} passed`);
process.exit(0);
