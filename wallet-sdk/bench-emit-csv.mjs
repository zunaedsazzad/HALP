/**
 * bench-emit-csv.mjs — produce the REAL measurement CSVs that eval_figures consumes.
 *
 * eval_figures/halp_eval_figures.py used to synthesise its own data with
 * np.random.default_rng(seed=20260504) and gamma_samples() calibrated to the numbers the
 * paper already reported. This script replaces that synthesis with measurement; the Python
 * is now plotting-only and fails if these files are absent.
 *
 * Emits into eval_figures/data/:
 *   snark_latency.csv    latency_ms              per-run Groth16 (witness + prove)
 *   bbs_latency.csv      latency_ms              per-run BBS+ selective disclosure (Leg A, bbs-noble)
 *   hybrid_latency.csv   latency_ms              per-run COMPLETE hybrid, pi_C INCLUDED
 *   pic_latency.csv      prove_ms,verify_ms      per-run Leg C (bounded), on its own
 *   pic_latency_bits.csv prove_ms,verify_ms      per-run Leg C (bit-decomposition baseline)
 *   scale_attrs.csv      n,mean_ms,std_ms,p95_ms BBS+ disclosure vs disclosed attributes
 *   verifier_breakdown.csv component,mean_ms,std_ms  verifier cost by component
 *
 * Run:  cd wallet-sdk && node bench-emit-csv.mjs
 *
 * The Leg C baseline sweep is the slow part (~28 s per sample at nbits=250); tune with
 * N_PIC_BITS, or set it to 0 to skip and keep the existing pic_latency_bits.csv.
 */
import { createRequire } from 'module';
import { readFileSync, writeFileSync, mkdirSync } from 'fs';
import { resolve } from 'path';
import { cpus } from 'os';
import * as snarkjs from 'snarkjs';
import { buildPoseidon, buildBabyjub } from 'circomlibjs';
import { sha256 } from '@noble/hashes/sha2.js';

const require = createRequire(import.meta.url);
const ao = require('./dist/auth-orchestrator.js');
const bi = require('./dist/blind-issuance.js');
const cgb = require('./dist/crossgroup-bounded.js');
const cgBits = require('./dist/crossgroup-eq-bits.js');
const bbs = require('./dist/bbs-noble.js');
const { PoseidonHash } = require('./dist/poseidon-hash.js');

const ROOT = resolve('..');
// BENCH_OUT_DIR=<dir> writes the CSVs to <dir>/data instead of eval_figures/data (scratch reruns).
const DATA = process.env.BENCH_OUT_DIR ? resolve(process.env.BENCH_OUT_DIR, 'data') : resolve(ROOT, 'eval_figures/data');
const WASM_P = resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm');
const ZKEY_P = resolve(ROOT, 'circuits/build/halp-auth_final.zkey');
const VK_P = resolve(ROOT, 'verifier-service/circuits/verification_key.json');

const N_SNARK = Number(process.env.N_SNARK || 50);
const N_BBS = Number(process.env.N_BBS || 50);
const N_HYBRID = Number(process.env.N_HYBRID || 10);
const N_PIC = Number(process.env.N_PIC || 20);
const N_PIC_BITS = Number(process.env.N_PIC_BITS || 4);
// Which arithmetic backend(s) to measure the bits baseline under. 'noble' is the
// controlled comparison (same arithmetic as the bounded candidate) and feeds
// pic_latency_bits.csv; 'circomlibjs' is the as-shipped cost and feeds a separate file.
const BITS_BACKENDS = (process.env.BITS_BACKEND || 'both') === 'both'
  ? ['noble', 'circomlibjs']
  : [process.env.BITS_BACKEND];
const BITS_CSV = { noble: 'pic_latency_bits.csv', circomlibjs: 'pic_latency_bits_circomlibjs.csv' };
const N_ATTR = Number(process.env.N_ATTR || 20);
const NBITS = Number(process.env.NBITS || 250);   // baseline width only
const LEVELS = 20;

// Leg C is now the bounded construction at PARAMS_DEFAULT. The bit-decomposition
// baseline is measured separately into pic_latency_bits.csv — it cannot run through the
// circuit at nbits=250 (Num2Bits(129)), so only the standalone leg is comparable there.
const CG_PARAMS = cgb.PARAMS_DEFAULT;
const MS_BITS = CG_PARAMS.t;
const LEGC = { kind: 'bounded', params: CG_PARAMS };

const F_BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const L_BJ = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
const MASK = (1n << 252n) - 1n;
const hexToDec = (h) => BigInt('0x' + h).toString();

const mean = (a) => a.reduce((p, c) => p + c, 0) / a.length;
const std = (a) => { const m = mean(a); return Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1)); };
const p95 = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor(s.length * 0.95))]; };

function writeCsv(name, header, rows) {
  writeFileSync(resolve(DATA, name), header + '\n' + rows.join('\n') + '\n');
  console.log(`  → eval_figures/data/${name}  (${rows.length} rows)`);
}

async function main() {
  mkdirSync(DATA, { recursive: true });
  console.log('='.repeat(96));
  console.log(' HALP — emitting REAL measurement CSVs for eval_figures');
  console.log(` ${cpus()[0].model.trim()} · ${cpus().length} cores · node ${process.version}`);
  console.log(`  N_SNARK=${N_SNARK} N_BBS=${N_BBS} N_HYBRID=${N_HYBRID} N_PIC=${N_PIC}`);
  console.log('='.repeat(96) + '\n');

  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const babyjub = await buildBabyjub();
  const BF = babyjub.F;
  const G = [BF.e(5299619240641551281634865583518297030282874472190772894086521144482721001553n),
             BF.e(16950150798460657717958625567821834550301663161624707787222815936182638968203n)];
  const H = [BF.e(17777552123799933955779906779655732241715742912184938656739573121738514868268n),
             BF.e(2626589144620713026669568689430873010625803728049924121243784502389097019475n)];

  let rootF = poseidon([F.e(0n), F.e(0n), F.e(0n)]);
  for (let i = 0; i < LEVELS; i++) rootF = poseidon([rootF, F.e(0n)]);
  const registryRoot = F.toObject(rootF).toString();

  const domainHash = await PoseidonHash.domainHashAsync('relying-party.example.com');

  const zkey = { type: 'mem', data: new Uint8Array(readFileSync(ZKEY_P)) };
  const wasm = { type: 'mem', data: new Uint8Array(readFileSync(WASM_P)) };
  const vKey = JSON.parse(readFileSync(VK_P, 'utf8'));

  const sampleVC = () => ({
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:halp-eval', type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-08-12T00:00:00Z',
    credentialSubject: { id: 'nym:eval', name: 'Alice', age: 30, country: 'BD' },
  });

  // ── 1. SNARK-only (Leg B): witness + prove ─────────────────────────────────
  console.log('[1/5] Groth16 (Leg B) ...');
  {
    const ms = 12345678901234567890123456789012345678901234567890n & ((1n << BigInt(MS_BITS)) - 1n);
    const sn = 11111111111111111111111111111111111111111111111111n % F_BN;
    const bf = 98765432109876543210987654321098765432109876543210n % L_BJ;
    const C = babyjub.addPoint(babyjub.mulPointEscalar(G, ms % L_BJ), babyjub.mulPointEscalar(H, bf));
    const inputs = {
      pseudonym: F.toObject(poseidon([F.e(ms), F.e(sn), F.e(domainHash)])).toString(),
      nullifier: (F.toObject(poseidon([F.e(ms), F.e(domainHash)])) & MASK).toString(),
      commitmentX: BF.toObject(C[0]).toString(), commitmentY: BF.toObject(C[1]).toString(),
      registryRoot, challenge: '12345', sessionNonce: sn.toString(),
      masterSecret: ms.toString(), domainHash: domainHash.toString(), blindingFactor: bf.toString(),
      lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
      merkleSiblings: Array(LEVELS).fill('0'), merklePathIndices: Array(LEVELS).fill(0),
    };
    const lat = [], vlat = [];
    for (let i = 0; i < N_SNARK + 2; i++) {
      const t0 = performance.now();
      const w = { type: 'mem' };
      await snarkjs.wtns.calculate(inputs, wasm, w);
      const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, w);
      const d = performance.now() - t0;
      const v0 = performance.now();
      await snarkjs.groth16.verify(vKey, publicSignals, proof);
      const dv = performance.now() - v0;
      if (i >= 2) { lat.push(d); vlat.push(dv); }
    }
    writeCsv('snark_latency.csv', 'latency_ms', lat.map((x) => x.toFixed(4)));
    global.__snarkVerify = vlat;
  }

  // ── 2. BBS+ selective disclosure (Leg A), and the attribute sweep ────────
  // Measured with bbs-noble, the BBS+ the system actually uses: ms is message 0 and
  // always hidden, exactly as in proveAuth; the disclosed attributes are indices 1..n.
  // Timed: first-round commitments + Fiat-Shamir challenge + responses (prover side).
  console.log('[2/5] BBS+ selective disclosure (Leg A, bbs-noble) ...');
  {
    const kp = bbs.keyGen();
    const nonce = Buffer.from('halp-eval-nonce', 'utf8');
    const fsChallenge = (commitments) => {
      const parts = [nonce, ...commitments.map((p) => Buffer.from(p.toHex(true), 'hex'))];
      return BigInt('0x' + Buffer.from(sha256(Buffer.concat(parts))).toString('hex')) % bbs.ORDER;
    };

    const measure = async (nAttrs, nRevealed, reps) => {
      const ms = bbs.randScalar() % (1n << BigInt(MS_BITS));
      const attrs = Array.from({ length: nAttrs }, (_, i) =>
        bbs.messageToScalar(Uint8Array.from(Buffer.from(`attribute-${i}-value`, 'utf8'))));
      const scalars = [ms, ...attrs];
      const sig = bbs.sign(kp.sk, scalars);
      const revealed = Array.from({ length: nRevealed }, (_, i) => i + 1);

      // Correctness check (untimed): the proof must verify under the same challenge.
      {
        const { commitments, state } = bbs.proveHiddenCommit(sig, scalars, revealed);
        const c = fsChallenge(commitments);
        const { proof } = bbs.proveHiddenFinish(state, c);
        const rs = Object.fromEntries(revealed.map((i) => [i, scalars[i]]));
        if (!bbs.verifyHidden(kp.pk, proof, rs, c).ok) throw new Error(`Leg A self-check failed (n=${nRevealed})`);
      }

      const lat = [];
      for (let i = 0; i < reps + 2; i++) {
        const t0 = performance.now();
        const { commitments, state } = bbs.proveHiddenCommit(sig, scalars, revealed);
        bbs.proveHiddenFinish(state, fsChallenge(commitments));
        const d = performance.now() - t0;
        if (i >= 2) lat.push(d);
      }
      return lat;
    };

    writeCsv('bbs_latency.csv', 'latency_ms', (await measure(5, 2, N_BBS)).map((x) => x.toFixed(4)));

    // Sweep: hold the credential at 32 attributes (plus hidden ms), vary how many are disclosed.
    const ATTRS = [1, 2, 4, 8, 12, 16, 24, 32];
    const rows = [];
    for (const n of ATTRS) {
      const lat = await measure(32, n, N_ATTR);
      rows.push(`${n},${mean(lat).toFixed(3)},${std(lat).toFixed(3)},${p95(lat).toFixed(3)}`);
      console.log(`      disclosed=${String(n).padStart(2)}  mean=${mean(lat).toFixed(2)} ms`);
    }
    writeCsv('scale_attrs.csv', 'n,mean_ms,std_ms,p95_ms', rows);
  }

  // ── 3. Leg C on its own: shipped construction, then the baseline ───────────
  console.log(`[3/5] Leg C bounded (t=${CG_PARAMS.t} lc=${CG_PARAMS.lc} ls=${CG_PARAMS.ls} R=${CG_PARAMS.R}), ${N_PIC} samples ...`);
  {
    const rows = [];
    // Discard warm-up. @noble/curves builds its wNAF tables lazily on first use, so the
    // very first proof pays for tables that every later one reuses -- ~95 ms against
    // ~10 ms here. Charging that to the mean of a 20-sample run would overstate the
    // steady-state cost by 40%. The bit-decomposition baseline needs no such handling:
    // its per-sample cost is three orders larger than the table build.
    for (let w = 0; w < 3; w++) {
      const ms = bbs.randScalar() % (1n << BigInt(MS_BITS));
      const rhoMs = bbs.randScalar();
      const { state, commitBytes } = cgb.proveCommit(ms, rhoMs, CG_PARAMS);
      const c = cgb.challengeFromTranscript(commitBytes);
      const sMs = bbs.curve.fAdd(rhoMs, bbs.curve.fMul(c, ms));
      cgb.verifyCrossGroup(cgb.proveFinish(state, c, sMs), c, sMs, CG_PARAMS);
    }
    for (let i = 0; i < N_PIC; i++) {
      const ms = bbs.randScalar() % (1n << BigInt(MS_BITS));
      const rhoMs = bbs.randScalar();
      const t0 = performance.now();
      const { state, commitBytes } = cgb.proveCommit(ms, rhoMs, CG_PARAMS);
      const c = cgb.challengeFromTranscript(commitBytes);
      const sMs = bbs.curve.fAdd(rhoMs, bbs.curve.fMul(c, ms));
      const proof = cgb.proveFinish(state, c, sMs);
      const dp = performance.now() - t0;
      const t1 = performance.now();
      const ok = cgb.verifyCrossGroup(proof, c, sMs, CG_PARAMS);
      const dv = performance.now() - t1;
      if (!ok) throw new Error('Leg C verify failed');
      rows.push(`${dp.toFixed(4)},${dv.toFixed(4)}`);
    }
    writeCsv('pic_latency.csv', 'prove_ms,verify_ms', rows);
    console.log(`      wire size: ${cgb.proofSize(CG_PARAMS)} B`);
  }

  if (N_PIC_BITS > 0) {
    for (const be of BITS_BACKENDS) {
      await cgBits.init(be);
      console.log(`[3b/5] Leg C bit-decomposition baseline (nbits=${NBITS}, ${be}), ${N_PIC_BITS} samples ...`);
      const rows = [];
      // Warm up: under the noble backend the lazy wNAF table build is no longer
      // negligible against the per-sample cost. Both backends treated alike.
      for (let w = 0; w < 2; w++) {
        const ms = bbs.randScalar() % (1n << BigInt(NBITS));
        const rhoMs = bbs.randScalar();
        const { state, commitBytes } = cgBits.proveCommit(ms, rhoMs, NBITS);
        const c = cgBits.challengeFromTranscript(commitBytes);
        const sMs = bbs.curve.fAdd(rhoMs, bbs.curve.fMul(c, ms));
        cgBits.verifyCrossGroup(cgBits.proveFinish(state, c, sMs), c, sMs);
      }
      for (let i = 0; i < N_PIC_BITS; i++) {
        const ms = bbs.randScalar() % (1n << BigInt(NBITS));
        const rhoMs = bbs.randScalar();
        const t0 = performance.now();
        const { state, commitBytes } = cgBits.proveCommit(ms, rhoMs, NBITS);
        const c = cgBits.challengeFromTranscript(commitBytes);
        const sMs = bbs.curve.fAdd(rhoMs, bbs.curve.fMul(c, ms));
        const proof = cgBits.proveFinish(state, c, sMs);
        const dp = performance.now() - t0;
        const t1 = performance.now();
        const ok = cgBits.verifyCrossGroup(proof, c, sMs);
        const dv = performance.now() - t1;
        if (!ok) throw new Error(`Leg C baseline verify failed (${be})`);
        rows.push(`${dp.toFixed(4)},${dv.toFixed(4)}`);
        console.log(`      ${i + 1}/${N_PIC_BITS}  prove=${dp.toFixed(0)} ms  verify=${dv.toFixed(0)} ms`);
      }
      writeCsv(BITS_CSV[be], 'prove_ms,verify_ms', rows);
    }
  } else {
    console.log('[3b/5] Leg C baseline SKIPPED (N_PIC_BITS=0) — existing CSVs left as-is');
  }

  // ── 4. Complete hybrid, pi_C INCLUDED ──────────────────────────────────────
  console.log(`[4/5] complete hybrid (Legs A+B+C), ${N_HYBRID} samples ...`);
  const verifierParts = { groth16: [], authAC: [] };
  {
    const lat = [];
    for (let i = 0; i < N_HYBRID; i++) {
      const ms = bbs.randScalar() % (1n << BigInt(MS_BITS));
      const cred = sampleVC();
      const { skHex, pkHex } = bi.issuerKeyGen();
      const { msg, sPrimeHex } = bi.holderCommit(ms);
      const { partial } = bi.issuerBlindSign(skHex, msg, cred);
      const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
      const sn = bbs.randScalar() % F_BN;
      const pseudonym = F.toObject(poseidon([F.e(ms), F.e(sn), F.e(domainHash)]));
      const nullifier = F.toObject(poseidon([F.e(ms), F.e(domainHash)])) & MASK;

      const pk = bbs.ser.g2FromHex(pkHex);
      // The verifier's challenge record (G-5): a challenge below p_BN254 and the registry root.
      let chal; do { chal = bbs.randScalar() & ((1n << 254n) - 1n); } while (chal >= F_BN);
      const ctx = { challengeId: `ch_bench_${i}`, challenge: chal.toString(16).padStart(64, '0'),
        registryRoot: BigInt(registryRoot).toString(16).padStart(64, '0'), purpose: 'login' };

      const t0 = performance.now();
      const pkg = ao.proveAuth({
        context: ctx, issuerPk: pk,
        sig: bi.deserializeSig(sigStored), ms, scalars: bi.fullScalars(ms, cred),
        revealedIdx: [1], pseudonym, nullifier, domainHash, sessionNonce: sn, legC: LEGC,
      });
      const legB = ao.snarkLegBInputs(pkg, LEGC);
      const w = { type: 'mem' };
      await snarkjs.wtns.calculate({
        pseudonym: hexToDec(legB.pseudonym), nullifier: hexToDec(legB.nullifier),
        commitmentX: hexToDec(legB.commitmentX), commitmentY: hexToDec(legB.commitmentY),
        registryRoot: hexToDec(legB.registryRoot),
        challenge: hexToDec(legB.challenge), domainHash: hexToDec(legB.domainHash),
        sessionNonce: hexToDec(legB.sessionNonce), masterSecret: ms.toString(),
        blindingFactor: hexToDec(legB.blindingFactor),
        lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
        merkleSiblings: Array(LEVELS).fill('0'), merklePathIndices: Array(LEVELS).fill(0),
      }, wasm, w);
      const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, w);
      const d = performance.now() - t0;
      lat.push(d);

      const v0 = performance.now();
      const vr = ao.verifyLogin(pk, pkg, publicSignals, { ...ctx, domainHash }, LEGC); // A + C + G-5/G-11 checks
      verifierParts.authAC.push(performance.now() - v0);
      if (!vr.ok) throw new Error('verifyLogin failed: ' + vr.reason);
      const g0 = performance.now();
      const gok = await snarkjs.groth16.verify(vKey, publicSignals, proof);
      verifierParts.groth16.push(performance.now() - g0);
      if (!gok) throw new Error('groth16.verify failed');

      console.log(`      ${i + 1}/${N_HYBRID}  prove=${d.toFixed(0)} ms`);
    }
    writeCsv('hybrid_latency.csv', 'latency_ms', lat.map((x) => x.toFixed(4)));
  }

  // ── 5. Verifier breakdown ──────────────────────────────────────────────────
  console.log('[5/5] verifier breakdown ...');
  {
    const rows = [
      `groth16_verify,${mean(verifierParts.groth16).toFixed(4)},${std(verifierParts.groth16).toFixed(4)}`,
      `legs_A_C_verify,${mean(verifierParts.authAC).toFixed(4)},${std(verifierParts.authAC).toFixed(4)}`,
    ];
    writeCsv('verifier_breakdown.csv', 'component,mean_ms,std_ms', rows);
  }

  console.log('\n' + '='.repeat(96));
  console.log(' Done. eval_figures/halp_eval_figures.py will now plot measurements.');
  console.log('='.repeat(96));
}

main().then(() => process.exit(0)).catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
