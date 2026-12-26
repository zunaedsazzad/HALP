/**
 * halp-auth.circom on BLS12-381: the port itself, and what the circuit does and does not check
 * since A1 (2026-12-26). Witness generation only: circom's `===` constraints abort witness
 * computation, so a rejected witness throws. (Groth16 proofs with the key: test/groth16-bls12381.test.mjs,
 * test/committed-groth16.test.mjs, e2e-halp.mjs and the other tests that prove.)
 *
 * Port: circuits/build is the current source compiled with --prime bls12381 (recompiled here and
 *      compared byte-for-byte): 1,125 constraints over q, 6 public inputs (ms the last, committed),
 *      no private input; every include comes from the vendored BLS12-381 circomlib fork; the build
 *      scripts pass --prime bls12381 (docs/leg-b-curve-migration.md §3).
 * Honest users: witnesses pass and satisfy the r1cs, whatever the size of ms or of the nullifier hash.
 * G-7 (changed by A1): until 2026-12-26 Leg C (crossgroup-bounded) was not sound on its own (2^-8,
 *      audit 2026-11-24) and the circuit's Num2Bits(129) on masterSecret kept the system sound:
 *      ms = 2^129 and ms = ℓ_J + 5 (the same C_bj as ms = 5) were rejected here. A1 removes Leg C,
 *      the Jubjub commitment and the range check: ms is any element of the one field q, and the
 *      D-link binds it to the credential's ms in the same group. So those witnesses are now
 *      ACCEPTED by the circuit, and the logins they would give are rejected by the D-link
 *      (test/committed-groth16.test.mjs: ms + ℓ_J in the circuit → groth16, in the circuit and D →
 *      link-D). An input ms + q is reduced by circom to ms: the same witness, no second nullifier.
 * Nullifier: the full Poseidon output, with no ban tree and no 252-bit mask (2026-12-23; the
 *      verifier checks bans, test/ban-check.test.mjs).
 * Other negatives: tampered pseudonym or nullifier, another ms than P and Nf were computed from,
 *      a pseudonym hashed with BN254 Poseidon.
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
const L_J = 0xe7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n; // the old Jubjub subgroup order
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
function witness(ms, domainHash, { nullifier, pseudonym, msInput = ms } = {}) {
  const sessionNonce = 42n;
  return dec({
    pseudonym: pseudonym ?? H([ms, sessionNonce, domainHash]),
    nullifier: nullifier ?? H([ms, domainHash]),
    challenge: 7n, domainHash, sessionNonce,
    masterSecret: msInput,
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
  assert.equal(info.nConstraints, 1125, 'constraint count (Leg C circuit: 7,288; with the ban tree: 19,837)');
  assert.equal(info.nVars, 1130, 'wires');
  assert.equal(info.nPubInputs, 6, '6 public inputs: P, Nf, ch, domainHash, sessionNonce, masterSecret (committed)');
  assert.equal(info.nPrvInputs, 0, 'no private input (masterSecret is a committed public input; blindingFactor is gone)');
  const dir = mkdtempSync(join(tmpdir(), 'halp-circ-'));
  try {
    execFileSync('circom', ['halp-auth.circom', '--r1cs', '--prime', 'bls12381', '-o', dir], { cwd: CIRCUITS, stdio: 'pipe' });
    assert.equal(sha256(readFileSync(join(dir, 'halp-auth.r1cs'))), sha256(readFileSync(R1CS)), 'circuits/build/halp-auth.r1cs is stale: rebuild (circuits/build-circuit.sh)');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  ok('circuits/build/halp-auth.r1cs = fresh --prime bls12381 compile: 1,125 constraints, 1,130 wires, 6 public / 0 private inputs');

  const includes = [...circuitSrc.matchAll(/^include "([^"]+)";/gm)].map((m) => m[1]);
  assert.ok(includes.length >= 1 && includes.every((p) => p.startsWith('vendor/circomlib-bls12381/circuits/')), `includes: ${includes}`);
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

  const code = circuitSrc.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, ''); // without comments
  assert.match(code, /component main \{public \[pseudonym, nullifier, challenge, domainHash, sessionNonce, masterSecret\]\} = HalpAuth\(\);/, 'main: six public inputs, masterSecret last');
  assert.doesNotMatch(code, /BASE_G|BASE_H|Num2Bits|EscalarMul|BabyAdd|blindingFactor|commitmentX|signal input .*private/, 'no Jubjub commitment, no range check, no blinding factor');
  ok('main = HalpAuth() with public [pseudonym, nullifier, challenge, domainHash, sessionNonce, masterSecret]; no Jubjub commitment, range check or blinding factor in the code');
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

console.log('\n=== G-7 (changed by A1): no range check; ms is any element of q ===');
{
  assert.equal(await accepts(witness(next128(), D)), true, 'control: a 128-bit ms (the old size)');
  for (const [name, ms] of [['2^128', 1n << 128n], ['2^129 − 1', (1n << 129n) - 1n], ['0', 0n], ['2^129 (rejected before A1)', 1n << 129n],
    ['ℓ_J + 5 (the old Jubjub alias of 5, rejected before A1)', L_J + 5n], ['q − 1', q - 1n], ['a full-size random ms', BigInt('0x' + (await import('crypto')).randomBytes(32).toString('hex')) % q]]) {
    assert.equal(await accepts(witness(ms, D)), true, `ms = ${name} is accepted by the A1 circuit`);
  }
  // ℓ_J + 5 is just another field element here: it has its OWN nullifier, so it is no alias of 5.
  assert.notEqual(H([L_J + 5n, D]), H([5n, D]));
  ok('ms ∈ {0, 2^128, 2^129 − 1, 2^129, ℓ_J + 5, q − 1, random < q} accepted: the circuit has no range check (the D-link binds ms instead)');
  // An input ≥ q is reduced mod q by circom: the SAME witness (same P and Nf), not a second identity.
  const ms = next128();
  assert.equal(await accepts(witness(ms, D, { msInput: ms + q })), true, 'ms + q as the input, with P and Nf of ms');
  assert.equal(await accepts(witness(ms + q, D)), true);
  assert.equal(H([ms + q, D]), H([ms, D]), 'and its nullifier is that of ms');
  ok('an input ms + q is reduced to ms (same P, same Nf): no alias of ms exists in one field');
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

console.log('\n=== Other negative cases ===');
{
  const ms = next128();
  const w = witness(ms, D);
  assert.equal(await accepts({ ...w, pseudonym: String((BigInt(w.pseudonym) + 1n) % q) }), false, 'tampered pseudonym');
  assert.equal(await accepts({ ...w, nullifier: String((BigInt(w.nullifier) + 1n) % q) }), false, 'tampered nullifier');
  assert.equal(await accepts({ ...w, masterSecret: String(ms + 1n) }), false, 'another ms than P and Nf were computed from');
  assert.equal(await accepts({ ...w, domainHash: String((D + 1n) % q) }), false, 'another domainHash than P and Nf were computed from');
  assert.equal(await accepts({ ...w, sessionNonce: '43' }), false, 'another sessionNonce than P was computed from');
  const bn = await buildPoseidon();
  const P_BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const bnPseudonym = bn.F.toObject(bn([ms, 42n, D % P_BN].map((x) => bn.F.e(x))));
  assert.equal(await accepts(witness(ms, D, { pseudonym: bnPseudonym })), false, 'pseudonym hashed with BN254 Poseidon');
  ok('tampered pseudonym or nullifier; ms, domainHash or sessionNonce other than P and Nf were computed from; a BN254-Poseidon pseudonym: all rejected');
}

console.log(`\n${passed} passed`);
process.exit(0);
