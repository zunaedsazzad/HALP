/**
 * Regression test for G-14: a banned holder proved non-membership through an EMPTY tree slot.
 *
 * The circuit's NonMembershipProof accepts a low leaf (low = 0, next = 0, idx = 0) as "end of the
 * list" for any nullifier > 0 (halp-auth.circom, the isZero OR gate). The registry used to fill
 * every unused slot with Poseidon3(0, 0, 0), the hash of exactly that leaf. So a banned holder took
 * the first unused slot, its siblings, and that leaf, and got a VALID Groth16 proof against the
 * registry's current root. Only the verifier's separate registry lookup stopped the login.
 *
 * Fix (registry only, no circuit or key change): every empty node is the field element 0. Opening
 * an empty slot now needs a Poseidon3 preimage of 0.
 *
 * This test uses the REAL registry IndexedMerkleTree and DomainRegistry (through registry-service's
 * ts-node), the real wasm, zkey and the verifier's copy of the verification key, and asserts:
 *   1. control: an un-banned holder's honest witness from the registry gives an accepted proof;
 *   2. after the ban the registry refuses a witness for the banned nullifier;
 *   3. the attack: the (0, 0, 0) leaf at unused slots (first free, next, last) is REJECTED by the
 *      circuit, because its path no longer hashes to the registry's root;
 *   4. positive control: against a root built with the OLD empty-slot hash, the same forged
 *      witness is still accepted (the circuit is unchanged; the registry's encoding is the fix);
 *   5. empty slots and empty subtrees are 0, and the empty-tree root is the all-zero-sibling root
 *      that e2e-halp.mjs and the circuit tests use (also DomainRegistry's root of a domain with no bans).
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/registry-empty-slot.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import * as snarkjs from 'snarkjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SDK = resolve(HERE, '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const jj = require(resolve(SDK, 'dist/jubjub-noble.js'));

// The registry's own code, loaded through registry-service's ts-node (no copy).
const regRequire = createRequire(resolve(ROOT, 'registry-service/package.json'));
regRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const { IndexedMerkleTree } = regRequire(resolve(ROOT, 'registry-service/src/services/indexed-merkle-tree.ts'));
const { DomainRegistry } = regRequire(resolve(ROOT, 'registry-service/src/services/domain-registry.ts'));

const WASM = resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm');
const ZKEY = resolve(ROOT, 'circuits/build/halp-auth_final.zkey');
const VK = resolve(ROOT, 'verifier-service/circuits/verification_key.json'); // the verifier's copy

const LEVELS = 20;
const toHex = (x) => x.toString(16).padStart(64, '0');
const fromHex = (h) => BigInt('0x' + h);
const quiet = async (fn) => { const l = console.log; console.log = () => {}; try { return await fn(); } finally { console.log = l; } };

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };

const vKey = JSON.parse(readFileSync(VK, 'utf8'));
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(WASM)) };
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(ZKEY)) };

const domainHash = PoseidonHash.domainHash('bank.example');
const holder = (ms) => ({ ms, Nf: PoseidonHash.deriveNullifier(ms, domainHash) });
const victim = holder(FieldOperations.randomMasterSecret()); // will be banned
const other = holder(FieldOperations.randomMasterSecret());  // never banned

/** Circuit input for `h` with a given non-membership witness and root. */
function circuitInput(h, w, root) {
  const nonce = 0x1234n, r = 0xabcdefn;
  const C = jj.toPt(jj.commit(h.ms, r));
  const dec = (x) => x.toString();
  return {
    pseudonym: dec(PoseidonHash.hash3(h.ms, nonce, domainHash)), nullifier: dec(h.Nf),
    commitmentX: dec(C.x), commitmentY: dec(C.y), registryRoot: dec(root), challenge: '7',
    domainHash: dec(domainHash), sessionNonce: dec(nonce), masterSecret: dec(h.ms), blindingFactor: dec(r),
    lowNullifier: dec(w.low), lowNullifierNextValue: dec(w.next), lowNullifierNextIdx: dec(w.idx),
    merkleSiblings: w.siblings.map(dec), merklePathIndices: w.pathIndices,
  };
}

/** True when the circuit accepts the input (witness generation aborts on a failed constraint). */
async function circuitAccepts(input) {
  try {
    await quiet(() => snarkjs.wtns.calculate(input, wasm, { type: 'mem' }));
    return true;
  } catch {
    return false;
  }
}

async function proveAndVerify(input) {
  const wtns = { type: 'mem' };
  await snarkjs.wtns.calculate(input, wasm, wtns);
  const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
  return snarkjs.groth16.verify(vKey, publicSignals, proof);
}

/** The forged witness: leaf (0, 0, 0) at `slot`, with the tree's own siblings for that slot. */
const forgedAt = (tree, slot) => ({
  low: 0n, next: 0n, idx: 0n,
  siblings: tree.getSiblings(slot).map(fromHex),
  pathIndices: tree.getPathIndices(slot),
});

/**
 * Root and siblings of the same leaves under the OLD (pre-G-14) encoding: empty slot =
 * Poseidon3(0,0,0), empty subtree at level k+1 = Poseidon2(e_k, e_k). Positive control only.
 */
function oldEncoding(leafHashes, slot) {
  const empty = [PoseidonHash.hash3(0n, 0n, 0n)];
  for (let k = 0; k < LEVELS; k++) empty.push(PoseidonHash.hash2(empty[k], empty[k]));
  let level = leafHashes;
  let idx = slot;
  const siblings = [];
  for (let k = 0; k < LEVELS; k++) {
    const s = idx % 2 === 0 ? idx + 1 : idx - 1;
    siblings.push(s < level.length ? level[s] : empty[k]);
    const next = [];
    for (let i = 0; i < Math.ceil(level.length / 2); i++) {
      next.push(PoseidonHash.hash2(level[2 * i] ?? empty[k], level[2 * i + 1] ?? empty[k]));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return { root: level[0], siblings, pathIndices: Array.from({ length: LEVELS }, (_, k) => (slot >> k) & 1) };
}

console.log('\n=== G-14 regression: non-membership through an empty tree slot ===');

const tree = new IndexedMerkleTree(LEVELS);
await quiet(() => tree.initialize());

// 5. Empty tree: the root is the all-zero-sibling root; DomainRegistry agrees.
let zeroSiblingRoot = PoseidonHash.hash3(0n, 0n, 0n); // the real head leaf (0, 0, 0) at index 0
for (let k = 0; k < LEVELS; k++) zeroSiblingRoot = PoseidonHash.hash2(zeroSiblingRoot, 0n);
assert.equal(tree.getRootBigInt(), zeroSiblingRoot, 'empty-tree root');
const reg = await quiet(() => DomainRegistry.open({ verifiers: [] }));
assert.equal(reg.root(toHex(domainHash)), toHex(zeroSiblingRoot), 'DomainRegistry root of a domain with no bans');
ok('empty tree: root = all-zero-sibling root (as e2e-halp.mjs computes it), also in DomainRegistry');

// Ban the victim and two other holders.
await quiet(async () => {
  await tree.addLeaf(toHex(victim.Nf));
  await tree.addLeaf(toHex(holder(FieldOperations.randomMasterSecret()).Nf));
  await tree.addLeaf(toHex(holder(FieldOperations.randomMasterSecret()).Nf));
});
const root = tree.getRootBigInt();
assert.equal(tree.hasNullifier(toHex(victim.Nf)), true);
const n = 4; // head + 3 bans
const empties = [n, n + 1, n + 7, (1 << LEVELS) - 1];
// slot n's neighbour (n + 1) is unused, so its level-0 sibling is the empty value
assert.equal(tree.getSiblings(n)[0], toHex(0n), 'an unused slot is 0');
// every sibling the last slot sees below the root's children is an empty subtree, i.e. 0
assert.deepEqual(tree.getSiblings((1 << LEVELS) - 1).slice(0, LEVELS - 1), Array(LEVELS - 1).fill(toHex(0n)), 'empty subtrees are 0');
ok('empty slots and empty subtrees are encoded as 0, not as a hash');

// 1. Control: the un-banned holder with the registry's honest witness.
{
  const w = await quiet(() => tree.getNonMembershipProof(toHex(other.Nf)));
  const input = circuitInput(other, {
    low: fromHex(w.lowNullifier), next: fromHex(w.lowNullifierNextValue), idx: BigInt(w.lowNullifierNextIdx),
    siblings: w.siblings.map(fromHex), pathIndices: w.pathIndices,
  }, root);
  assert.equal(await proveAndVerify(input), true, 'honest non-membership proof must verify');
  ok('control: un-banned holder, honest registry witness → Groth16 proof verifies against the current root');
}

// 2. The honest path refuses the banned nullifier.
await assert.rejects(() => quiet(() => tree.getNonMembershipProof(toHex(victim.Nf))), /exists/);
ok('after the ban the registry gives no witness for the banned nullifier');

// 3. The attack: leaf (0, 0, 0) at unused slots.
for (const slot of empties) {
  assert.equal(await circuitAccepts(circuitInput(victim, forgedAt(tree, slot), root)), false, `forged witness at slot ${slot} must be rejected`);
}
ok(`attack: leaf (0,0,0) at unused slots ${empties.join(', ')} → circuit REJECTS (path does not reach the root)`);

// 4. Positive control: the same forgery against the old encoding of the same leaves is accepted.
{
  const leafHashes = tree.leaves.map((l) => PoseidonHash.hash3(l.value, l.nextValue, BigInt(l.nextIdx)));
  const old = oldEncoding(leafHashes, n);
  const input = circuitInput(victim, { low: 0n, next: 0n, idx: 0n, siblings: old.siblings, pathIndices: old.pathIndices }, old.root);
  assert.equal(await proveAndVerify(input), true, 'old encoding: the forged proof verifies (the bug this test pins)');
  ok('positive control: with the OLD empty-slot hash Poseidon3(0,0,0) the same forged proof VERIFIES');
}

console.log(`\n${passed} passed\n`);
process.exit(0);
