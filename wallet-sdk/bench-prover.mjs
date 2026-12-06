/**
 * REAL prover benchmark, v2 — zkey/wasm loaded ONCE into memory (warm-wallet model).
 * Separates witness generation from Groth16 proving so the table can report both.
 */
import { readFileSync } from 'fs';
import { resolve } from 'path';
import * as snarkjs from 'snarkjs';
import { buildPoseidon, buildBabyjub } from 'circomlibjs';
import { blsCreateProof, blsSign, generateBls12381G2KeyPair } from '@mattrglobal/bbs-signatures';

const ROOT = '/home/zunaed/Desktop/research/Halp_system';
const WASM = resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm');
const ZKEY = resolve(ROOT, 'circuits/build/halp-auth_final.zkey');
const VK   = resolve(ROOT, 'verifier-service/circuits/verification_key.json');

const RUNS = Number(process.env.RUNS || 10);
const WARMUP = Number(process.env.WARMUP || 2);
const NATTR = Number(process.env.NATTR || 5);

const stats = a => {
  const s = [...a].sort((x, y) => x - y);
  const m = a.reduce((p, c) => p + c, 0) / a.length;
  const sd = Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1));
  return { mean: m, std: sd, p50: s[Math.floor(s.length * .5)], p95: s[Math.min(s.length - 1, Math.floor(s.length * .95))] };
};
const show = (l, a) => { const r = stats(a); console.log(`  ${l.padEnd(34)} mean=${r.mean.toFixed(1).padStart(9)} ms  std=${r.std.toFixed(1).padStart(7)}  p50=${r.p50.toFixed(1).padStart(9)}  p95=${r.p95.toFixed(1).padStart(9)}`); return r; };

const F_BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const L_BJ = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;

async function circuitInputs() {
  const poseidon = await buildPoseidon(), F = poseidon.F;
  const babyjub = await buildBabyjub(), BF = babyjub.F;
  const G = [BF.e(5299619240641551281634865583518297030282874472190772894086521144482721001553n),
             BF.e(16950150798460657717958625567821834550301663161624707787222815936182638968203n)];
  const H = [BF.e(17777552123799933955779906779655732241715742912184938656739573121738514868268n),
             BF.e(2626589144620713026669568689430873010625803728049924121243784502389097019475n)];
  const db = Buffer.from('test.example.com', 'utf8');
  const parts = []; for (let i = 0; i < db.length; i += 31) { const p = Buffer.alloc(32); db.copy(p, 0, i, Math.min(i + 31, db.length)); parts.push(BigInt('0x' + p.toString('hex')) % F_BN); }
  const dh = F.toObject(poseidon(parts.map(e => F.e(e))));

  // ms < 2^128, as FieldOperations.randomMasterSecret() now guarantees. Required by the
  // circuit's Num2Bits(129) and by Leg C's bounded-response parameter t.
  const ms = 12345678901234567890123456789012345678901234567890n & ((1n << 128n) - 1n);

  // The circuit constrains the public nullifier to the low 252 bits of the Poseidon output
  // (Num2Bits_strict mask in halp-auth.circom), so that circomlib's LessThan(252) is total.
  // Before that fix this benchmark had to reject ~2 of every 3 candidate master secrets.
  const NULLIFIER_MASK = (1n << 252n) - 1n;
  const nf = F.toObject(poseidon([F.e(ms), F.e(dh)])) & NULLIFIER_MASK;

  const bf = 98765432109876543210987654321098765432109876543210n % F_BN;
  const sn = 11111111111111111111111111111111111111111111111111n % F_BN;
  const C = babyjub.addPoint(babyjub.mulPointEscalar(G, ms % L_BJ), babyjub.mulPointEscalar(H, bf % L_BJ));
  let root = poseidon([F.e(0n), F.e(0n), F.e(0n)]);
  for (let i = 0; i < 20; i++) root = poseidon([root, F.e(0n)]);
  return {
    pseudonym: F.toObject(poseidon([F.e(ms), F.e(sn), F.e(dh)])).toString(),
    nullifier: nf.toString(),
    commitmentX: BF.toObject(C[0]).toString(), commitmentY: BF.toObject(C[1]).toString(),
    registryRoot: F.toObject(root).toString(),
    challenge: (9999999999999999999n % F_BN).toString(), bbsFingerprint: '0',
    sessionNonce: sn.toString(), masterSecret: ms.toString(), domainHash: dh.toString(),
    blindingFactor: (bf % L_BJ).toString(),
    lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
    merkleSiblings: Array(20).fill('0'), merklePathIndices: Array(20).fill(0),
  };
}

async function main() {
  console.log('='.repeat(100));
  console.log(` HALP PROVER BENCHMARK v2 (real, warm) — node ${process.version} — runs=${RUNS} warmup=${WARMUP} BBS+attrs=${NATTR}`);
  console.log(' zkey + wasm loaded ONCE into memory (models a warm wallet), as the paper\'s "warm-path" claim requires');
  console.log('='.repeat(100) + '\n');

  const inputs = await circuitInputs();

  // Load artifacts once
  let t0 = performance.now();
  const zkeyBuf = new Uint8Array(readFileSync(ZKEY));
  const wasmBuf = new Uint8Array(readFileSync(WASM));
  const vKey = JSON.parse(readFileSync(VK, 'utf8'));
  const loadMs = performance.now() - t0;
  console.log(`  [one-time] zkey (${(zkeyBuf.length / 1048576).toFixed(1)} MB) + wasm (${(wasmBuf.length / 1048576).toFixed(1)} MB) read: ${loadMs.toFixed(0)} ms\n`);

  const zkey = { type: 'mem', data: zkeyBuf };
  const wasm = { type: 'mem', data: wasmBuf };

  const kp = await generateBls12381G2KeyPair();
  const msgs = Array.from({ length: NATTR }, (_, i) => Uint8Array.from(Buffer.from(`attribute-${i}-value`, 'utf8')));
  const sig = await blsSign({ keyPair: kp, messages: msgs });
  const nonce = Uint8Array.from(Buffer.from('nonce', 'utf8'));
  const revealed = [0, 1];

  const tW = [], tP = [], tS = [], tB = [], tH = [], tV = [];
  let snarkBytes = 0, bbsBytes = 0;

  for (let i = 0; i < RUNS + WARMUP; i++) {
    // --- witness generation ---
    let t = performance.now();
    const wtns = { type: 'mem' };
    await snarkjs.wtns.calculate(inputs, wasm, wtns);
    const dW = performance.now() - t;

    // --- Groth16 prove ---
    t = performance.now();
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
    const dP = performance.now() - t;

    // --- BBS+ selective disclosure ---
    t = performance.now();
    const bp = await blsCreateProof({ signature: sig, publicKey: kp.publicKey, messages: msgs, nonce, revealed });
    const dB = performance.now() - t;

    // --- Groth16 verify ---
    t = performance.now();
    const ok = await snarkjs.groth16.verify(vKey, publicSignals, proof);
    const dV = performance.now() - t;
    if (!ok) throw new Error('groth16 verify failed');

    if (i >= WARMUP) {
      tW.push(dW); tP.push(dP); tS.push(dW + dP); tB.push(dB); tH.push(dW + dP + dB); tV.push(dV);
      snarkBytes = Buffer.byteLength(JSON.stringify({ proof, publicSignals }));
      bbsBytes = bp.length;
    }
    if (i === WARMUP - 1) console.log('  (warm-up complete)\n');
  }

  console.log(' PROVER');
  show('witness generation (wasm)', tW);
  show('Groth16 prove (zkey in mem)', tP);
  const rS = show('A. SNARK-only  = wtns + prove', tS);
  const rB = show('B. BBS+-only   (disclosure)', tB);
  const rH = show('D. Hybrid A+B  (pi_C EXCLUDED)', tH);

  console.log('\n VERIFIER');
  show('Groth16 verify', tV);

  console.log('\n PROOF SIZE');
  console.log(`   Groth16 proof + publicSignals (JSON) : ${snarkBytes} B`);
  console.log(`   BBS+ proof (binary)                  : ${bbsBytes} B`);
  console.log(`   A+B total (pi_C EXCLUDED)            : ${snarkBytes + bbsBytes} B`);

  console.log('\n  >>> pi_C (Leg C) is NOT in any number above — this script measures Legs A and B only.');
  console.log('      For pi_C alone run  node bench-pic.js ; for the complete path run  node e2e-halp.mjs .');
  console.log('='.repeat(100));
}
main().then(() => { console.log('[done]'); process.exit(0); }).catch(e => { console.error(e); process.exit(1); });
