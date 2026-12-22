/**
 * Benchmark pi_C (Leg C, cross-group equality) — REAL measurement.
 * Times prove (commit+finish), verify, and wire size, for both constructions.
 *
 *   BOUNDED  crossgroup-bounded.ts   one range-checked sigma protocol (shipped)
 *   BITS     crossgroup-eq-bits.ts   the Chase-Ganesh-Mohassel bit decomposition
 *                                    (baseline — this is what the general construction
 *                                    costs when ms is not bounded)
 *
 * The bits baseline runs on the same arithmetic as the candidate (@noble/curves), so the
 * ratio is protocol only:
 *
 *   bits/<n>/noble        the controlled comparison — THIS is the baseline the headline
 *                         ratio must use.
 *
 * Since the 2026-12 port the embedded curve is Jubjub (BLS12-381 scalar field). Until then a
 * second row, bits/<n>/circomlibjs, measured what HALP originally shipped (circomlibjs Baby
 * JubJub over BN254); circomlibjs has no Jubjub, so that row is gone. Its last measurement is
 * in scratch/bench-bn254-baseline-2026-12-17/bench-pic.json.
 *
 * Run:  cd wallet-sdk && node bench-pic.js
 *       REPS=10 node bench-pic.js
 *       BITS_LIST=128,250 node bench-pic.js        # baseline widths to sweep
 *       BITS_LIST= node bench-pic.js               # bounded points only (fast)
 */
const path = require('path');
const DIST = path.resolve(__dirname, 'dist');
const cgb = require(path.join(DIST, 'crossgroup-bounded.js'));
const cgBits = require(path.join(DIST, 'crossgroup-eq-bits.js'));
const { curve } = require(path.join(DIST, 'bbs-noble.js'));

function stats(a) {
  const s = [...a].sort((x, y) => x - y);
  const m = a.reduce((p, c) => p + c, 0) / a.length;
  const sd = Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1));
  return { mean: m, std: sd, p50: s[Math.floor(s.length * 0.5)], p95: s[Math.min(s.length - 1, Math.floor(s.length * 0.95))] };
}

const G1 = 48, BJ_UNCOMP = 64, BJ_COMP = 32, SC = 32; // BJ_*: Jubjub points (32 B compressed)

/** Wire size of a bits-baseline proof (the module has no serializer of its own). */
function sizeOfBits(proof) {
  const n = proof.bits.length;
  // per bit: Ai(G1), Bi(BJ), TA0(G1), TB0(BJ), TA1(G1), TB1(BJ), c0, zA0, zB0, zA1, zB1
  const perBitUncomp = 3 * G1 + 3 * BJ_UNCOMP + 5 * SC;
  const perBitComp = 3 * G1 + 3 * BJ_COMP + 5 * SC;
  return {
    total: (G1 + BJ_COMP + G1 + SC) + n * perBitComp,
    totalUncomp: (G1 + BJ_UNCOMP + G1 + SC) + n * perBitUncomp,
    perBitUncomp, perBitComp,
  };
}

const rand = (n) => BigInt('0x' + require('crypto').randomBytes(n).toString('hex'));
const pad = (s, n) => String(s).padEnd(n);

async function main() {
  const { fc, fAdd, fMul } = curve;
  const REPS = Number(process.env.REPS || 5);

  const BOUNDED_SETS = [
    ['default', cgb.PARAMS_DEFAULT],
    ['balanced', cgb.PARAMS_BALANCED],
    ['conservative', cgb.PARAMS_CONSERVATIVE],
  ];
  const BITS_LIST = (process.env.BITS_LIST === undefined ? '128,250' : process.env.BITS_LIST)
    .split(',').map((x) => x.trim()).filter(Boolean).map(Number);
  // One backend since the Jubjub port; BITS_BACKEND=circomlibjs is refused by cgBits.init.
  const BITS_BACKENDS = [process.env.BITS_BACKEND || 'noble'];

  console.log('='.repeat(96));
  console.log(' Leg C (cross-group equality) REAL benchmark — node ' + process.version);
  console.log(' reps per point: ' + REPS);
  console.log('='.repeat(96));

  const rows = [];

  // ── bounded construction ────────────────────────────────────────────────────
  for (const [name, p] of BOUNDED_SETS) {
    cgb.assertParams(p);
    const ms = rand(48) % (1n << BigInt(p.t));
    const rhoMs = fc(rand(48));

    // Discard warm-up: @noble/curves builds its wNAF tables lazily, so the first proof
    // pays for tables every later one reuses (~95 ms against ~10 ms). The bits baseline
    // needs no such handling -- its per-sample cost is three orders larger.
    for (let w = 0; w < 3; w++) {
      const { state, commitBytes } = cgb.proveCommit(ms, rhoMs, p);
      const c = cgb.challengeFromTranscript(commitBytes);
      cgb.verifyCrossGroup(cgb.proveFinish(state, c, fAdd(rhoMs, fMul(c, ms))), c, fAdd(rhoMs, fMul(c, ms)), p);
    }

    const proveT = [], verifyT = [];
    for (let i = 0; i < REPS; i++) {
      const t0 = performance.now();
      const { state, commitBytes } = cgb.proveCommit(ms, rhoMs, p);
      const c = cgb.challengeFromTranscript(commitBytes);
      // link(1): sMs = rhoMs + c*ms — what bbs-noble's proveHiddenFinish emits
      const sMs = fAdd(rhoMs, fMul(c, ms));
      const proof = cgb.proveFinish(state, c, sMs);
      proveT.push(performance.now() - t0);

      const t1 = performance.now();
      const ok = cgb.verifyCrossGroup(proof, c, sMs, p);
      verifyT.push(performance.now() - t1);
      if (!ok) throw new Error(`verify FAILED for bounded/${name}`);
    }

    const P = stats(proveT), V = stats(verifyT);
    const size = cgb.proofSize(p);
    rows.push({ label: `bounded/${name}`, P, V, size, params: { ...p } });

    console.log(`\n--- bounded, ${name}: t=${p.t} lc=${p.lc} ls=${p.ls} R=${p.R} ---`);
    // Not "soundness 2^-R·lc": Leg C alone is only 2^-R sound (rational-witness forgery);
    // the system bound needs the circuit's Num2Bits(129) on the opening of C_bj (plan 1d).
    console.log(`  challenge space 2^${p.R * p.lc}  ·  standalone soundness 2^-${p.R}, system soundness via circuit range check  ·  statistical ZK 2^-${p.ls}/rep  ·  z_ms < 2^${cgb.zBits(p)}`);
    console.log(`  prove  : mean=${P.mean.toFixed(2)} ms  std=${P.std.toFixed(2)}  p50=${P.p50.toFixed(2)}  p95=${P.p95.toFixed(2)}`);
    console.log(`  verify : mean=${V.mean.toFixed(2)} ms  std=${V.std.toFixed(2)}  p50=${V.p50.toFixed(2)}  p95=${V.p95.toFixed(2)}`);
    console.log(`  size   : ${size} B (${(size / 1024).toFixed(2)} KiB)  = 160 B header + ${p.R} x ${48 + 32 + cgb.zBytes(p) + 64} B`);
    console.log(`  ops    : prove  ${4 * p.R + 6} fixed-base muls (2/rep per curve, +6 for Pbls/Cbj/Tlink)`);
    console.log(`           verify ${6 * p.R + 4} muls (2 fixed-base + 1 variable per curve per rep) + 4 link`);
  }

  // ── bit-decomposition baseline, under each arithmetic backend ───────────────
  for (const be of BITS_LIST.length ? BITS_BACKENDS : []) {
    for (const nbits of BITS_LIST) {
      await cgBits.init(be);
      const ms = rand(48) % (1n << BigInt(nbits));
      const rhoMs = fc(rand(48));

      // Warm-up matters here now. It was skipped when the baseline took 13 s and a
      // ~95 ms lazy wNAF table build was noise; under the noble backend prove drops far
      // enough that it no longer is. Kept for both backends so they are treated alike.
      for (let w = 0; w < 2; w++) {
        const { state, commitBytes } = cgBits.proveCommit(ms, rhoMs, nbits);
        const c = cgBits.challengeFromTranscript(commitBytes);
        const sMs = fAdd(rhoMs, fMul(c, ms));
        cgBits.verifyCrossGroup(cgBits.proveFinish(state, c, sMs), c, sMs);
      }

      const proveT = [], verifyT = [];
      let last = null;
      for (let i = 0; i < REPS; i++) {
        const t0 = performance.now();
        const { state, commitBytes } = cgBits.proveCommit(ms, rhoMs, nbits);
        const c = cgBits.challengeFromTranscript(commitBytes);
        const sMs = fAdd(rhoMs, fMul(c, ms));
        const proof = cgBits.proveFinish(state, c, sMs);
        proveT.push(performance.now() - t0);

        const t1 = performance.now();
        const ok = cgBits.verifyCrossGroup(proof, c, sMs);
        verifyT.push(performance.now() - t1);
        if (!ok) throw new Error(`verify FAILED at nbits=${nbits} backend=${be}`);
        last = proof;
      }

      const P = stats(proveT), V = stats(verifyT), S = sizeOfBits(last);
      rows.push({ label: `bits/${nbits}/${be}`, P, V, size: S.total, params: { nbits, backend: be } });

      console.log(`\n--- bits baseline, nbits = ${nbits}, backend = ${be} ---`);
      console.log(`  prove  : mean=${P.mean.toFixed(1)} ms  std=${P.std.toFixed(1)}  p50=${P.p50.toFixed(1)}  p95=${P.p95.toFixed(1)}`);
      console.log(`  verify : mean=${V.mean.toFixed(1)} ms  std=${V.std.toFixed(1)}  p50=${V.p50.toFixed(1)}  p95=${V.p95.toFixed(1)}`);
      console.log(`  size   : compressed-BJ=${S.total} B (${(S.total / 1024).toFixed(1)} KiB)  ` +
                  `uncompressed=${S.totalUncomp} B (${(S.totalUncomp / 1024).toFixed(1)} KiB)`);
      console.log(`           per-bit: ${S.perBitComp} B (comp) / ${S.perBitUncomp} B (uncomp)`);
      // Per curve, per bit: prove 4 fixed-base + 1 variable-base; verify 2 fixed-base
      // + 3 variable-base (2 OR clauses + 1 recomposition). Only the fixed-base share
      // benefits from precomputation, which is why the noble port helps prove much
      // more than verify.
      console.log(`  ops    : prove  ~${5 * nbits} muls/curve (${4 * nbits} fixed-base, ${nbits} variable-base) + 6 header`);
      console.log(`           verify ~${5 * nbits} muls/curve (${2 * nbits} fixed-base, ${3 * nbits} variable-base) + 3 link`);
    }
  }

  // ── comparison ──────────────────────────────────────────────────────────────
  // The headline is measured against the noble baseline, so the ratio is protocol only.
  // (A circomlibjs row, when an old build still produced one, was a library-choice effect.)
  const widest = BITS_LIST.length ? Math.max(...BITS_LIST) : null;
  const base = rows.find((r) => r.label === `bits/${widest}/noble`);
  const shipped = rows.find((r) => r.label === `bits/${widest}/circomlibjs`);

  console.log('\n' + '='.repeat(100));
  console.log(` ${pad('configuration', 26)} ${pad('prove (ms)', 14)} ${pad('verify (ms)', 14)} ${pad('size (B)', 12)} ` +
              `vs ${base ? base.label : 'n/a'}`);
  console.log('-'.repeat(100));
  for (const r of rows) {
    // Only the bounded rows get a ratio. The other baseline backend is slower than
    // the reference, and printing "0x" for it reads as a measurement error.
    const sp = base === r ? '(baseline: protocol-only reference)'
      : base && r.label.startsWith('bounded/')
        ? `${(base.P.mean / r.P.mean).toFixed(0)}x / ${(base.V.mean / r.V.mean).toFixed(0)}x / ${(base.size / r.size).toFixed(0)}x`
        : base ? `(${(r.P.mean / base.P.mean).toFixed(1)}x slower, same protocol)` : '';
    console.log(` ${pad(r.label, 26)} ${pad(r.P.mean.toFixed(2), 14)} ${pad(r.V.mean.toFixed(2), 14)} ${pad(r.size, 12)} ${sp}`);
  }
  if (base && shipped) {
    console.log('-'.repeat(100));
    console.log(` library effect alone (same protocol, circomlibjs -> noble): ` +
                `${(shipped.P.mean / base.P.mean).toFixed(1)}x prove, ${(shipped.V.mean / base.V.mean).toFixed(1)}x verify, ` +
                `1.0x size`);
    const bd = rows.find((r) => r.label === 'bounded/default');
    if (bd) {
      console.log(` protocol effect alone (ported baseline -> bounded):        ` +
                  `${(base.P.mean / bd.P.mean).toFixed(0)}x prove, ${(base.V.mean / bd.V.mean).toFixed(0)}x verify, ` +
                  `${(base.size / bd.size).toFixed(0)}x size`);
    }
  }
  console.log('='.repeat(100));

  require('fs').writeFileSync(
    path.join(process.env.BENCH_OUT_DIR || __dirname, 'bench-pic.json'),
    JSON.stringify({
      generatedAt: new Date().toISOString(),
      platform: { node: process.version, cpu: require('os').cpus()[0].model, cores: require('os').cpus().length },
      reps: REPS,
      rows: rows.map((r) => ({
        label: r.label,
        proveMs: r.P.mean, proveStd: r.P.std,
        verifyMs: r.V.mean, verifyStd: r.V.std,
        sizeBytes: r.size,
        params: r.params,
      })),
    }, null, 2),
  );
  console.log(' → wallet-sdk/bench-pic.json written');
}

main().catch((e) => { console.error(e); process.exit(1); });
