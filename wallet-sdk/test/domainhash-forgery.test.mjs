/**
 * Regression test for G-11: ban bypass through a prover-chosen domainHash.
 *
 * Before the fix, halp-auth.circom took `domainHash` as a PRIVATE input, so a banned holder
 * could feed it d_fake ≠ d_real, get a nullifier that is not in the revocation tree, and
 * pass every check while Legs A + C carried d_real in their Fiat–Shamir transcript. The
 * original PoC (3/3 forged logins accepted) is preserved in this test's git history.
 *
 * Now `domainHash` is public input 6 and AuthOrchestrator.verifyLogin pins both it and the
 * transcript value to the verifier's own PoseidonHash.domainHash(domain).
 *
 * This test uses the REAL registry IndexedMerkleTree (through registry-service's ts-node)
 * and the verifier's copy of the verification key, and asserts:
 *   1. control: an un-banned holder's honest login, with a real registry witness, is ACCEPTED;
 *   2. after the ban, the honest path has no non-membership witness;
 *   3. forgery A (circuit d_fake, transcript d_real) is REJECTED  (reason domain-snark);
 *   4. forgery B (circuit d_fake, transcript d_fake) is REJECTED  (reason domain-transcript);
 *      in both, groth16.verify still returns true, so it is the domain check that stops them.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/domainhash-forgery.test.mjs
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
const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
const bi = require(resolve(SDK, 'dist/blind-issuance.js'));
const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));

// The registry's own tree, loaded through registry-service's ts-node (no copy).
const regRequire = createRequire(resolve(ROOT, 'registry-service/package.json'));
regRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const { IndexedMerkleTree } = regRequire(resolve(ROOT, 'registry-service/src/services/indexed-merkle-tree.ts'));

const WASM = resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm');
const ZKEY = resolve(ROOT, 'circuits/build/halp-auth_final.zkey');
const VK = resolve(ROOT, 'verifier-service/circuits/verification_key.json'); // the verifier's copy

const F_BN = FieldOperations.FIELD_MODULUS;
const hexToDec = (h) => BigInt('0x' + h).toString();
const toHex = (x) => x.toString(16).padStart(64, '0');
const quiet = async (fn) => { const l = console.log; console.log = () => {}; try { return await fn(); } finally { console.log = l; } };

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };

await PoseidonHash.init();
const DOMAIN = 'relying-party.example.com';
const d_real = PoseidonHash.domainHash(DOMAIN); // the verifier computes this from its own domain
const vKey = JSON.parse(readFileSync(VK, 'utf8'));
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(WASM)) };
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(ZKEY)) };
assert.equal(vKey.nPublic, 8, 'circuit has 8 public inputs');

// ── holder + credential ──────────────────────────────────────────────────────
const ms = FieldOperations.randomMasterSecret();
const { skHex, pkHex } = bi.issuerKeyGen();
const cred = {
  '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:poc',
  type: ['VerifiableCredential', 'IdentityCredential'], issuer: { id: 'did:example:issuer' },
  validFrom: '2026-06-11T00:00:00Z', credentialSubject: { id: 'nym:x', name: 'Mallory', age: 30, country: 'BD' },
};
const { msg, sPrimeHex } = bi.holderCommit(ms);
const { partial } = bi.issuerBlindSign(skHex, msg, cred);
const sig = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
const pinnedPk = bbs.ser.g2FromHex(pkHex); // verifier's trust store

const tree = new IndexedMerkleTree(20);
await quiet(async () => {
  await tree.initialize();
  for (let i = 0; i < 3; i++) await tree.addLeaf(toHex(bbs.randScalar() & ((1n << 252n) - 1n))); // other banned users
});

/** A verifier challenge record (G-5) against the CURRENT registry root. */
let nCtx = 0;
function newCtx() {
  let x; do { x = bbs.randScalar() & ((1n << 254n) - 1n); } while (x >= F_BN);
  return { challengeId: `ch_forgery_${++nCtx}`, challenge: x.toString(16).padStart(64, '0'), registryRoot: tree.getRoot(), purpose: 'login' };
}

/** One login: Legs A + C with `transcriptDomain`, Groth16 with `circuitDomain`. */
async function login(circuitDomain, transcriptDomain) {
  const sessionNonce = bbs.randScalar() % F_BN;
  const P = PoseidonHash.hash3(ms, sessionNonce, circuitDomain);
  const Nf = PoseidonHash.deriveNullifier(ms, circuitDomain);
  const ctx = newCtx();
  const pkg = ao.proveAuth({
    context: ctx, issuerPk: pinnedPk,
    sig: bi.deserializeSig(sig), ms, scalars: bi.fullScalars(ms, cred), revealedIdx: [1],
    pseudonym: P, nullifier: Nf, domainHash: transcriptDomain, sessionNonce,
  });
  const w = await quiet(() => tree.getNonMembershipProof(toHex(Nf)));
  const legB = ao.snarkLegBInputs(pkg);
  const input = {
    pseudonym: hexToDec(legB.pseudonym), nullifier: hexToDec(legB.nullifier),
    commitmentX: hexToDec(legB.commitmentX), commitmentY: hexToDec(legB.commitmentY),
    registryRoot: hexToDec(legB.registryRoot), challenge: hexToDec(legB.challenge),
    domainHash: circuitDomain.toString(),                                  // public since G-11
    sessionNonce: hexToDec(legB.sessionNonce), masterSecret: ms.toString(),
    blindingFactor: hexToDec(legB.blindingFactor),
    lowNullifier: hexToDec(w.lowNullifier), lowNullifierNextValue: hexToDec(w.lowNullifierNextValue),
    lowNullifierNextIdx: String(w.lowNullifierNextIdx),
    merkleSiblings: w.siblings.map(hexToDec), merklePathIndices: w.pathIndices,
  };
  const wtns = { type: 'mem' };
  await snarkjs.wtns.calculate(input, wasm, wtns);
  const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);

  const groth16 = await snarkjs.groth16.verify(vKey, publicSignals, proof);
  const vl = ao.verifyLogin(pinnedPk, pkg, publicSignals, { ...ctx, domainHash: d_real }); // d_real: verifier's own domain
  const rootIsCurrent = BigInt(publicSignals[ao.PUBLIC_SIGNAL_ORDER.indexOf('registryRoot')]) === BigInt('0x' + tree.getRoot());
  const notRevoked = !tree.hasNullifier(toHex(BigInt(publicSignals[ao.PUBLIC_SIGNAL_ORDER.indexOf('nullifier')])));
  return { groth16, vl, accepted: groth16 && vl.ok && rootIsCurrent && notRevoked };
}

console.log('\n=== G-11 regression: prover-chosen domainHash ===');

// 1. control: before the ban the honest login (real registry witness) is accepted.
{
  const r = await login(d_real, d_real);
  assert.equal(r.groth16, true, 'honest groth16');
  assert.equal(r.vl.ok, true, `honest verifyLogin: ${r.vl.reason}`);
  assert.equal(r.accepted, true);
  ok('control: honest login with a real registry non-membership witness is ACCEPTED');
}

// 2. ban.
const Nf_real = PoseidonHash.deriveNullifier(ms, d_real);
await quiet(() => tree.addLeaf(toHex(Nf_real)));
await assert.rejects(quiet(() => tree.getNonMembershipProof(toHex(Nf_real))));
ok('after the ban the honest path has no non-membership witness');

// 3 + 4. forgeries.
for (let i = 1; i <= 3; i++) {
  const d_fake = (d_real + BigInt(i)) % F_BN;
  const a = await login(d_fake, d_real);
  assert.equal(a.groth16, true, 'forged proof is a valid Groth16 proof (the circuit cannot know the domain)');
  assert.equal(a.accepted, false, `forgery A #${i} must be rejected`);
  assert.equal(a.vl.reason, 'domain-snark');
  const b = await login(d_fake, d_fake);
  assert.equal(b.groth16, true);
  assert.equal(b.accepted, false, `forgery B #${i} must be rejected`);
  assert.equal(b.vl.reason, 'domain-transcript');
}
ok('3/3 forgeries with circuit d_fake, transcript d_real → REJECTED (domain-snark)');
ok('3/3 forgeries with circuit d_fake, transcript d_fake → REJECTED (domain-transcript)');

console.log(`\n${passed} passed`);
process.exit(0);
