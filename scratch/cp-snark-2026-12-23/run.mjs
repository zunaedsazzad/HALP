/**
 * How fast would HALP prove with a smaller circuit?
 *
 * NOTE: this measured the circuit of commit 3f5a8db (with the ban tree), which "current" below means.
 * Option A has since been built (docs/implementation-record.md §17). Running this against a later
 * checkout does not reproduce RESULTS.md; check out 3f5a8db first.
 *
 *   current      circuits/halp-auth.circom and its committed dev key
 *   no-tree      option A: no in-circuit non-membership proof (still plain Groth16 + Leg C)
 *   hashes-only  option A + commit-and-prove: only the two Poseidon hashes in the circuit
 *
 * Measured for each: constraints, witness, Groth16 prove, self-check, verify; on one core (pinned,
 * single-threaded snarkjs) and on all cores. Also the BBS proof (Leg A) alone, and the G1 operations
 * a commitment link would add. hashes-only is NOT an implementation of commit-and-prove: its login
 * figures are sums of measured parts.
 *
 * Keys made here are throwaway, single-contributor, DEV-ONLY.
 * Run (after `npm run build` in wallet-sdk):  node run.mjs
 */
import { createRequire } from 'module';
import { execFileSync, spawnSync } from 'child_process';
import { readFileSync, writeFileSync, mkdirSync } from 'fs';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { performance } from 'perf_hooks';
import { randomBytes } from 'crypto';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../..');
const SDK = join(ROOT, 'wallet-sdk');
const BUILD = join(HERE, 'build');
const require = createRequire(join(SDK, 'package.json'));
const snarkjs = require('snarkjs');

const REPS = Number(process.env.REPS ?? 15);
const CORE = process.env.CORE ?? '0';
const VARIANTS = ['current', 'no-tree', 'hashes-only'];

const median = (a) => { const s = [...a].sort((x, y) => x - y); const n = s.length; return n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2; };
const time = async (fn) => { const t0 = performance.now(); const value = await fn(); return [value, performance.now() - t0]; };

const files = (v) => v === 'current'
  ? { r1cs: join(ROOT, 'circuits/build/halp-auth.r1cs'), zkey: join(ROOT, 'circuits/build/halp-auth_final.zkey'), wasm: join(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm') }
  : { r1cs: join(BUILD, `${v}.r1cs`), zkey: join(BUILD, `${v}.zkey`), wasm: join(BUILD, `${v}_js/${v}.wasm`) };

// ── build ────────────────────────────────────────────────────────────────────
async function build() {
  mkdirSync(BUILD, { recursive: true });
  const src = readFileSync(join(ROOT, 'circuits/halp-auth.circom'), 'utf8');
  const lib = src.replace(/^component main .*$/m, '');
  if (lib === src) throw new Error('no main component found in halp-auth.circom');
  writeFileSync(join(HERE, 'lib.circom'), lib);
  const ptau = join(ROOT, 'circuits/build/pot_bls12381_dev-only.ptau');
  for (const v of VARIANTS.slice(1)) {
    execFileSync('circom', [`${v}.circom`, '--r1cs', '--wasm', '--prime', 'bls12381', '-l', join(ROOT, 'circuits'), '-o', BUILD], { cwd: HERE, stdio: 'pipe' });
    const z0 = join(BUILD, `${v}_0.zkey`);
    await snarkjs.zKey.newZKey(files(v).r1cs, ptau, z0);
    await snarkjs.zKey.contribute(z0, files(v).zkey, 'cp-snark measurement, DEV-ONLY', randomBytes(32).toString('hex'));
    console.log(`  built ${v}`);
  }
}

// ── measure ──────────────────────────────────────────────────────────────────
function inputs(v, { PoseidonHash, jj, bbs }) {
  const s = (x) => x.toString();
  // Leg C needs ms below 2^128; without Leg C the secret can be a full scalar.
  const ms = v === 'hashes-only' ? bbs.randScalar() : bbs.randScalar() % (1n << 128n);
  const dh = PoseidonHash.domainHash('relying-party.example.com');
  const nonce = bbs.randScalar();
  const common = {
    pseudonym: s(PoseidonHash.hash3(ms, nonce, dh)), challenge: s(bbs.randScalar()),
    domainHash: s(dh), sessionNonce: s(nonce), masterSecret: s(ms),
  };
  if (v === 'hashes-only') return { ...common, nullifier: s(PoseidonHash.hash2(ms, dh)) };
  const r = bbs.randScalar() % jj.L_J;
  const C = jj.toPt(jj.commit(ms, r));
  const withC = { ...common, commitmentX: s(C.x), commitmentY: s(C.y), blindingFactor: s(r) };
  if (v === 'no-tree') return { ...withC, nullifier: s(PoseidonHash.hash2(ms, dh)) };
  let root = PoseidonHash.hash3(0n, 0n, 0n); // the registry's empty tree (G-14)
  for (let i = 0; i < 20; i++) root = PoseidonHash.hash2(root, 0n);
  return {
    ...withC, nullifier: s(PoseidonHash.deriveNullifier(ms, dh)), registryRoot: s(root),
    lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
    merkleSiblings: Array(20).fill('0'), merklePathIndices: Array(20).fill(0),
  };
}

async function measure(config) {
  const lib = {
    PoseidonHash: require(join(SDK, 'dist/poseidon-hash.js')).PoseidonHash,
    jj: require(join(SDK, 'dist/jubjub-noble.js')),
    bbs: require(join(SDK, 'dist/bbs-noble.js')),
  };
  const { openPinnedProver, vkHash } = require(join(SDK, 'dist/vk-pin.js'));
  const out = { variants: {} };

  for (const v of VARIANTS) {
    const f = files(v);
    const zkey = { type: 'mem', data: new Uint8Array(readFileSync(f.zkey)) };
    const wasm = { type: 'mem', data: new Uint8Array(readFileSync(f.wasm)) };
    const vk = await snarkjs.zKey.exportVerificationKey(zkey);
    const prover = await openPinnedProver(zkey, vkHash(vk));
    const t = { witness: [], prove: [], selfCheck: [], verify: [] };
    for (let i = 0; i <= REPS; i++) { // run 0 is warm-up
      const input = inputs(v, lib);
      const wtns = { type: 'mem' };
      const [, wMs] = await time(() => snarkjs.wtns.calculate(input, wasm, wtns));
      const r = await prover.prove(wtns);
      const [ok, vMs] = await time(() => snarkjs.groth16.verify(vk, r.publicSignals, r.proof));
      if (ok !== true) throw new Error(`${v}: proof did not verify`);
      if (i > 0) { t.witness.push(wMs); t.prove.push(r.proveMs); t.selfCheck.push(r.selfVerifyMs); t.verify.push(vMs); }
    }
    // a wrong pseudonym must not have a witness
    const bad = inputs(v, lib);
    bad.pseudonym = (BigInt(bad.pseudonym) ^ 1n).toString();
    const log = console.log, err = console.error;
    console.log = console.error = () => {};
    let refused = false;
    try { await snarkjs.wtns.calculate(bad, wasm, { type: 'mem' }); } catch { refused = true; }
    console.log = log; console.error = err;
    if (!refused) throw new Error(`${v}: the circuit accepted a wrong pseudonym`);

    const info = await snarkjs.r1cs.info(f.r1cs);
    out.variants[v] = { constraints: info.nConstraints, publicInputs: info.nPubInputs, ms: Object.fromEntries(Object.entries(t).map(([k, a]) => [k, median(a)])), raw: t };
  }

  // Leg A alone, on the e2e credential's shape: ms + 9 attributes, one revealed.
  const { bbs } = lib;
  const { sk, pk } = bbs.keyGen();
  const scalars = Array.from({ length: 10 }, () => bbs.randScalar());
  const sig = bbs.sign(sk, scalars);
  const { mulG1 } = bbs.curve;
  const [G, H] = bbs.getGenerators(2);
  const t = { legAProve: [], legAVerify: [], linkProve: [], linkVerify: [] };
  for (let i = 0; i <= REPS; i++) {
    const c = bbs.randScalar();
    const [{ proof }, p] = await time(() => bbs.proveHidden(sig, scalars, [1], c));
    const [res, q] = await time(() => bbs.verifyHidden(pk, proof, { 1: scalars[1] }, c));
    if (!res.ok) throw new Error('Leg A did not verify');
    const [a, b, d, e] = Array.from({ length: 4 }, () => bbs.randScalar());
    // prover: D = ms·G + v·H and T = ms~·G + v~·H;  verifier: z·G + z_v·H − c·D
    const [D, lp] = await time(() => { mulG1(G, d).add(mulG1(H, e)); return mulG1(G, a).add(mulG1(H, b)); });
    const [, lv] = await time(() => mulG1(G, d).add(mulG1(H, e)).subtract(mulG1(D, c)));
    if (i > 0) { t.legAProve.push(p); t.legAVerify.push(q); t.linkProve.push(lp); t.linkVerify.push(lv); }
  }
  out.other = Object.fromEntries(Object.entries(t).map(([k, a]) => [k, median(a)]));
  out.snarkThreads = globalThis.curve_bls12381?.tm?.concurrency ?? null;
  writeFileSync(join(HERE, `measure-${config}.json`), JSON.stringify(out, null, 2));
}

// ── report ───────────────────────────────────────────────────────────────────
function report() {
  const bench = JSON.parse(readFileSync(join(ROOT, 'scratch/bench-nym-2026-12-23/bench-nym.json'), 'utf8'));
  const res = {};
  for (const config of ['one-core', 'all-cores']) {
    const m = JSON.parse(readFileSync(join(HERE, `measure-${config}.json`), 'utf8'));
    const h = bench.halp[config], v = m.variants, o = m.other;
    const snark = (k) => v[k].ms.witness + v[k].ms.prove + v[k].ms.selfCheck;
    res[config] = {
      threads: m.snarkThreads, variants: v, other: o,
      login: {
        // current: the end-to-end measurement of bench-nym; the others: sums of measured parts
        'current': { prove: h.prove.median, verify: h.verify.median },
        'no-tree': { prove: h.parts.proveAC + snark('no-tree'), verify: h.parts.verifyAC + v['no-tree'].ms.verify },
        'hashes-only': {
          prove: o.legAProve + o.linkProve + snark('hashes-only'),
          verify: o.legAVerify + o.linkVerify + v['hashes-only'].ms.verify,
        },
      },
    };
  }
  // bytes with a compressed Groth16 proof (192 B) and every public input (32 B each)
  const bytes = {
    'current': 656 + 192 + 8 * 32 + 1568,
    'no-tree': 656 + 192 + 7 * 32 + 1568,
    'hashes-only': 656 + 192 + (48 + 48 + 32) + 5 * 32, // link: commitment, its T, one response
  };
  // at which N does CFRG (faster variant) become slower than this HALP login?
  const Ns = bench.config.NS;
  const cross = (value, target) => {
    if (value(Ns[0]) >= target) return 'every N';
    for (let i = 1; i < Ns.length; i++) {
      const [n0, n1] = [Ns[i - 1], Ns[i]], y0 = value(n0), y1 = value(n1);
      if (y1 >= target) return `N ≳ ${Math.round(Math.exp(Math.log(n0) + (Math.log(target / y0) / Math.log(y1 / y0)) * Math.log(n1 / n0)))}`;
    }
    return `never up to ${Ns.at(-1)}`;
  };
  const cf = bench.cfrg.msm;
  const ms = (x) => (x >= 1000 ? `${(x / 1000).toFixed(2)} s` : `${x.toFixed(x < 100 ? 1 : 0)} ms`);
  const one = res['one-core'], all = res['all-cores'];
  const names = { 'current': 'today', 'no-tree': 'option A (no tree)', 'hashes-only': 'option A + commit-and-prove*' };
  const lines = [
    '# Smaller circuits: how fast would HALP prove?',
    '',
    `Medians of ${REPS} runs, ${bench.platform.cpu}, Node ${process.version}. Script: run.mjs.`,
    '',
    '## The SNARK alone',
    '',
    '| Circuit | Constraints | Witness, 1 core | Groth16 prove, 1 core | Groth16 prove, all cores | Verify |',
    '|---|---|---|---|---|---|',
    ...VARIANTS.map((v) => `| ${v} | ${one.variants[v].constraints.toLocaleString('en-US')} | ${ms(one.variants[v].ms.witness)} | ` +
      `${ms(one.variants[v].ms.prove)} | ${ms(all.variants[v].ms.prove)} | ${ms(one.variants[v].ms.verify)} |`),
    '',
    '## A whole login',
    '',
    '| Design | Prove, 1 core | Prove, all cores | Verify, 1 core | Bytes (binary) |',
    '|---|---|---|---|---|',
    ...VARIANTS.map((v) => `| ${names[v]} | ${ms(one.login[v].prove)} | ${ms(all.login[v].prove)} | ${ms(one.login[v].verify)} | ${bytes[v].toLocaleString('en-US')} |`),
    '',
    `\\* Not implemented: the sum of Leg A (${ms(one.other.legAProve)}), the commitment link (${ms(one.other.linkProve)}), and the ` +
      'small circuit\'s witness, Groth16 proof and self-check, all measured here. A real LegoGroth16 is a different',
    'library (Rust), so its own speed will differ.',
    '',
    `"today" is the end-to-end measurement of the earlier bench-nym run. Summed from parts like the other two rows it is ` +
      `${ms(bench.halp['one-core'].parts.proveAC + one.variants.current.ms.witness + one.variants.current.ms.prove + one.variants.current.ms.selfCheck)} on one core.`,
    '',
    '## Against CFRG pseudonyms (faster MSM variant, one core): from which N is HALP cheaper?',
    '',
    '| Design | Prove | Verify | Bytes |',
    '|---|---|---|---|',
    ...VARIANTS.map((v) => `| ${names[v]} | ${cross((n) => cf[n].prove.median, one.login[v].prove)} | ` +
      `${cross((n) => cf[n].verify.median, one.login[v].verify)} | ${cross((n) => cf[n].loginBytes, bytes[v])} |`),
    '',
  ];
  writeFileSync(join(HERE, 'results.json'), JSON.stringify({ REPS, res, bytes }, null, 2));
  writeFileSync(join(HERE, 'RESULTS.md'), lines.join('\n'));
  console.log(lines.join('\n'));
}

if (process.argv[2] === '--measure') {
  await measure(process.argv[3]);
  process.exit(0);
} else {
  if (process.argv[2] !== '--report') {
    await build();
    const self = fileURLToPath(import.meta.url);
    for (const config of ['one-core', 'all-cores']) {
      const node = [...(config === 'one-core' ? ['--import', join(SDK, 'bench-single-thread.mjs')] : []), self, '--measure', config];
      const [cmd, args] = config === 'one-core' ? ['taskset', ['-c', CORE, process.execPath, ...node]] : [process.execPath, node];
      const r = spawnSync(cmd, args, { encoding: 'utf8', env: process.env, maxBuffer: 1 << 26 });
      if (r.status !== 0) throw new Error(`${config} failed:\n${(r.stdout + r.stderr).slice(-3000)}`);
      console.log(`  measured ${config}`);
    }
  }
  report();
  process.exit(0);
}
