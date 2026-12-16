// Timing-only comparison of HALP's Leg B (Groth16) on BN254 vs BLS12-381.
// Same circuit (circuits/halp-auth.circom) compiled for both primes: identical R1CS shape
// (19,879 constraints, 19,898 wires). The BLS12-381 run reuses a REAL BN254 witness (same
// value distribution: bits, small values, ~254-bit values) with the prime swapped in the
// header, so its proof is invalid but prover/verifier work is the same as for a real one.
// The BLS12-381 setup is a throwaway single-party ptau (power 15) + zkey_0: timing only.
import { createRequire } from 'module';
import { readFileSync, writeFileSync, existsSync, statSync } from 'fs';
import { randomBytes } from 'crypto';
import { cpus } from 'os';

const REPO = '/home/zunaed/Desktop/research/Halp_system/';
const SDK = REPO + 'wallet-sdk/';
const S = process.env.OUT_DIR || new URL('./', import.meta.url).pathname; // holds halp-auth.r1cs (bls12381), outputs
const require = createRequire(SDK + 'package.json');
const snarkjs = require('snarkjs');
const { buildPoseidon } = require('circomlibjs');
const ao = require(SDK + 'dist/auth-orchestrator.js');
const bi = require(SDK + 'dist/blind-issuance.js');
const cgb = require(SDK + 'dist/crossgroup-bounded.js');
const bbs = require(SDK + 'dist/bbs-noble.js');
const { PoseidonHash } = require(SDK + 'dist/poseidon-hash.js');
const { loginDomain } = require(SDK + 'dist/domain.js');

const RUNS = Number(process.env.RUNS || 5);
const F_BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const R_BLS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const NULLIFIER_MASK = (1n << 252n) - 1n;
const hexToDec = (h) => BigInt('0x' + h).toString();
const LEGC = { kind: 'bounded', params: cgb.PARAMS_DEFAULT };
const t = () => performance.now();
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const quiet = { info: () => {}, debug: () => {}, warn: (m) => console.log('WARN', m), error: (m) => console.log('ERR', m) };

async function realInputs() {
  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  let rootF = poseidon([F.e(0n), F.e(0n), F.e(0n)]);
  for (let i = 0; i < 20; i++) rootF = poseidon([rootF, F.e(0n)]);
  const registryRoot = F.toObject(rootF);
  const domainHash = await PoseidonHash.domainHashAsync(loginDomain('https://relying-party.example.com'));
  const ms = bbs.randScalar() % (1n << BigInt(LEGC.params.t));
  const { skHex, pkHex } = bi.issuerKeyGen();
  const cred = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:halp-eval', type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-08-12T00:00:00Z',
    credentialSubject: { id: 'nym:eval', name: 'Alice', age: 30, country: 'BD' },
  };
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
  const sessionNonce = bbs.randScalar() % F_BN;
  const pseudonym = F.toObject(poseidon([F.e(ms), F.e(sessionNonce), F.e(domainHash)]));
  const nullifier = F.toObject(poseidon([F.e(ms), F.e(domainHash)])) & NULLIFIER_MASK;
  let x;
  do { const b = randomBytes(32); b[0] &= 0x3f; x = BigInt('0x' + b.toString('hex')); } while (x >= F_BN);
  const ctx = { challengeId: 'ch_bench_1', challenge: x.toString(16).padStart(64, '0'),
    registryRoot: registryRoot.toString(16).padStart(64, '0'), purpose: 'login' };
  const pk = bbs.ser.g2FromHex(pkHex);
  const pkg = ao.proveAuth({ context: ctx, issuerPk: pk, sig: bi.deserializeSig(sigStored), ms,
    scalars: bi.fullScalars(ms, cred), revealedIdx: [1], pseudonym, nullifier, domainHash, sessionNonce, legC: LEGC });
  const legB = ao.snarkLegBInputs(pkg, LEGC);
  return {
    pseudonym: hexToDec(legB.pseudonym), nullifier: hexToDec(legB.nullifier),
    commitmentX: hexToDec(legB.commitmentX), commitmentY: hexToDec(legB.commitmentY),
    registryRoot: hexToDec(legB.registryRoot), challenge: hexToDec(legB.challenge),
    domainHash: hexToDec(legB.domainHash), sessionNonce: hexToDec(legB.sessionNonce),
    masterSecret: ms.toString(), blindingFactor: hexToDec(legB.blindingFactor),
    lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
    merkleSiblings: Array(20).fill('0'), merklePathIndices: Array(20).fill(0),
  };
}

/** Copy a .wtns, replacing the prime in section 1 (values < p_BN254 < r_BLS stay valid). */
function swapPrime(src, dst, prime) {
  const b = Buffer.from(readFileSync(src));
  if (b.toString('latin1', 0, 4) !== 'wtns') throw new Error('not a wtns file');
  const nSections = b.readUInt32LE(8);
  let off = 12;
  for (let i = 0; i < nSections; i++) {
    const id = b.readUInt32LE(off);
    const size = Number(b.readBigUInt64LE(off + 4));
    if (id === 1) {
      const n8 = b.readUInt32LE(off + 12);
      if (n8 !== 32) throw new Error(`unexpected n8 ${n8}`);
      let p = prime;
      for (let k = 0; k < n8; k++) { b[off + 16 + k] = Number(p & 0xffn); p >>= 8n; }
    }
    off += 12 + size;
  }
  writeFileSync(dst, b);
}

const stats = (a) => {
  const m = a.reduce((p, c) => p + c, 0) / a.length;
  const sd = Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1));
  const s = [...a].sort((x, y) => x - y);
  return { n: a.length, mean: +m.toFixed(1), std: +sd.toFixed(1), p50: +s[Math.floor(s.length / 2)].toFixed(1), raw: a.map((v) => +v.toFixed(1)) };
};

async function main() {
  log(`node ${process.version} · ${cpus()[0].model.trim()} · ${cpus().length} threads · RUNS=${RUNS}`);
  const BN = { wasm: REPO + 'circuits/build/halp-auth_js/halp-auth.wasm', zkey: REPO + 'circuits/build/halp-auth_final.zkey',
    vk: JSON.parse(readFileSync(REPO + 'circuits/build/verification_key.json', 'utf8')) };
  const out = { setup: {} };

  log('building a real HALP input (Legs A + C, then Leg B inputs)...');
  const inputs = await realInputs();
  let t0 = t();
  await snarkjs.wtns.calculate(inputs, BN.wasm, S + 'bn.wtns');
  out.bnWitnessMs = +(t() - t0).toFixed(1);
  swapPrime(S + 'bn.wtns', S + 'bls.wtns', R_BLS);
  log(`BN254 witness ok (${out.bnWitnessMs} ms); BLS12-381 witness written`);

  if (!existsSync(S + 'bls_0.zkey')) {
    const curve = await snarkjs.curves.getCurveFromName('bls12381');
    t0 = t(); await snarkjs.powersOfTau.newAccumulator(curve, 15, S + 'pot_0.ptau', quiet); out.setup.ptauNew = +(t() - t0).toFixed(0);
    log(`ptau new: ${out.setup.ptauNew} ms`);
    t0 = t(); await snarkjs.powersOfTau.contribute(S + 'pot_0.ptau', S + 'pot_1.ptau', 'bench', randomBytes(32).toString('hex'), quiet); out.setup.ptauContribute = +(t() - t0).toFixed(0);
    log(`ptau contribute: ${out.setup.ptauContribute} ms`);
    t0 = t(); await snarkjs.powersOfTau.preparePhase2(S + 'pot_1.ptau', S + 'pot_final.ptau', quiet); out.setup.preparePhase2 = +(t() - t0).toFixed(0);
    log(`prepare phase2: ${out.setup.preparePhase2} ms`);
    t0 = t(); await snarkjs.zKey.newZKey(S + 'halp-auth.r1cs', S + 'pot_final.ptau', S + 'bls_0.zkey', quiet); out.setup.zkeyNew = +(t() - t0).toFixed(0);
    log(`zkey new: ${out.setup.zkeyNew} ms`);
  }
  const BLS = { zkey: S + 'bls_0.zkey', vk: await snarkjs.zKey.exportVerificationKey(S + 'bls_0.zkey') };
  out.zkeyBytes = { bn254: statSync(BN.zkey).size, bls12381: statSync(BLS.zkey).size };

  const prove = { bn254: [], bls12381: [] };
  const verify = { bn254: [], bls12381: [] };
  let bnProof, blsProof;
  // warm-up (thread pools, wasm compilation), not counted
  await snarkjs.groth16.prove(BN.zkey, S + 'bn.wtns');
  await snarkjs.groth16.prove(BLS.zkey, S + 'bls.wtns');
  for (let i = 0; i < RUNS; i++) {
    t0 = t(); bnProof = await snarkjs.groth16.prove(BN.zkey, S + 'bn.wtns'); prove.bn254.push(t() - t0);
    t0 = t(); blsProof = await snarkjs.groth16.prove(BLS.zkey, S + 'bls.wtns'); prove.bls12381.push(t() - t0);
    log(`run ${i + 1}: prove bn254 ${prove.bn254[i].toFixed(0)} ms, bls12381 ${prove.bls12381[i].toFixed(0)} ms`);
  }
  let bnOk, blsOk;
  await snarkjs.groth16.verify(BN.vk, bnProof.publicSignals, bnProof.proof);
  await snarkjs.groth16.verify(BLS.vk, blsProof.publicSignals, blsProof.proof);
  for (let i = 0; i < RUNS; i++) {
    t0 = t(); bnOk = await snarkjs.groth16.verify(BN.vk, bnProof.publicSignals, bnProof.proof); verify.bn254.push(t() - t0);
    t0 = t(); blsOk = await snarkjs.groth16.verify(BLS.vk, blsProof.publicSignals, blsProof.proof); verify.bls12381.push(t() - t0);
  }
  out.bnProofVerifies = bnOk;            // must be true (real witness)
  out.blsProofVerifies = blsOk;          // false is expected (BN254 witness values); timing only
  out.prove = { bn254: stats(prove.bn254), bls12381: stats(prove.bls12381) };
  out.verify = { bn254: stats(verify.bn254), bls12381: stats(verify.bls12381) };
  out.proofJsonBytes = {
    bn254: Buffer.byteLength(JSON.stringify(bnProof)),
    bls12381: Buffer.byteLength(JSON.stringify(blsProof)),
  };
  writeFileSync(S + 'results.json', JSON.stringify(out, null, 2));
  log('RESULTS ' + JSON.stringify({ prove: { bn: out.prove.bn254.mean, bls: out.prove.bls12381.mean },
    verify: { bn: out.verify.bn254.mean, bls: out.verify.bls12381.mean }, json: out.proofJsonBytes, bnOk, blsOk }));
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
