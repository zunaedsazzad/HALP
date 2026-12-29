/**
 * Crossover benchmark (docs/pq-migration-plan.md Phase 4): CFRG BBS per-verifier pseudonyms vs HALP.
 *
 * A CFRG credential (draft-irtf-cfrg-bbs-per-verifier-linkability-05) fixes N, the number of nym
 * secrets, at issuance. Its quantum unlinkability holds for at most N verifiers, and every login pays
 * for all N. HALP has no such number. This script measures both on the same machine in one run.
 *
 *   CFRG "repo"   src/bbs-pseudonym.ts as it is (matches the draft's test vectors); multiplies one
 *                 point at a time.
 *   CFRG "msm"    the same code with its two multi-exponentiation functions replaced by noble's
 *                 Pippenger MSM, in a temporary copy of dist/. Faster; variable time, so it flatters
 *                 CFRG. Checked byte for byte against "repo" before timing.
 *   HALP          e2e-halp.mjs (A1 since 2026-12-26: Leg A + D-link + committed-input Groth16, no
 *                 Leg C), run once pinned to one core with single-threaded snarkjs, and once on all
 *                 cores (snarkjs' default). prove = proveAuth, verify = verifyLogin (wall clock, as
 *                 before A1); the website's parseAuthPackage is reported next to it.
 *
 * CFRG runs on one core (noble is single-threaded). Both credentials sign the same 9 attributes and
 * reveal one of them.
 *
 * Run:  npm run build && node bench-nym.mjs
 *       NS=1,10,100 REPS=5 node bench-nym.mjs          # quick look
 *       BENCH_OUT_DIR=<dir> node bench-nym.mjs         # default: ../evaluation/results/bench-nym
 *       BENCH_NYM_WORKER=cfrg VARIANTS=msm CFRG_MAX_MESSAGES=8192 NS=3000,5000 BENCH_OUT_DIR=<dir> \
 *         taskset -c 2 node bench-nym.mjs                # CFRG only, large N (writes <dir>/cfrg.json)
 * Plot: python3 ../evaluation/plot_figures.py <results dir> (reads bench-nym/bench-nym.json and the other runs)
 * Rebuild RESULTS.md from a finished run: node bench-nym.mjs --report <dir>
 */
import { createRequire } from 'module';
import { spawnSync, execFileSync } from 'child_process';
import {
  mkdtempSync, mkdirSync, readFileSync, writeFileSync, appendFileSync, copyFileSync,
  readdirSync, symlinkSync, rmSync, existsSync,
} from 'fs';
import { tmpdir, cpus, loadavg, totalmem } from 'os';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { performance } from 'perf_hooks';
import { randomBytes, createHash } from 'crypto';

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, 'dist');
const require = createRequire(import.meta.url);

const NS = (process.env.NS ?? '1,10,50,100,200,500,1000').split(',').map(Number);
let NS_ = NS; // the N of the results being reported
const REPS = Number(process.env.REPS ?? 15);              // timed logins per N (and HALP runs)
const ISSUE_REPS = Number(process.env.ISSUE_REPS ?? 5);   // timed issuances per N (one-time cost)
const CORE = process.env.CORE ?? '0';                     // logical CPU for the one-core runs
const OUT = resolve(process.env.BENCH_OUT_DIR ?? join(HERE, '../evaluation/results/bench-nym'));

const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => Buffer.from(b).toString('hex');

function stats(a) {
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.ceil(p * s.length) - 1)];
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  return { n: a.length, median, p05: q(0.05), p95: q(0.95), mean: a.reduce((p, c) => p + c, 0) / a.length, raw: a };
}
const time = (fn) => { const t0 = performance.now(); const value = fn(); return [value, performance.now() - t0]; };

// ─────────────────────────────────────────────────────────────────────────────
// CFRG worker
// ─────────────────────────────────────────────────────────────────────────────

const load = (dir) => ({
  bbs: require(join(dir, 'bbs-cfrg.js')),
  blind: require(join(dir, 'bbs-cfrg-blind.js')),
  nym: require(join(dir, 'bbs-pseudonym.js')),
});

/** A copy of dist/ whose bbs-cfrg.js does multi-exponentiation with Pippenger. */
function makeMsmCopy() {
  const dir = mkdtempSync(join(tmpdir(), 'bench-nym-'));
  for (const f of readdirSync(DIST)) if (f.endsWith('.js')) copyFileSync(join(DIST, f), join(dir, f));
  symlinkSync(join(HERE, 'node_modules'), join(dir, 'node_modules'));
  const target = join(dir, 'bbs-cfrg.js');
  let src = readFileSync(target, 'utf8');
  // CFRG_MAX_MESSAGES=<n> lifts our library's own message cap (1024, not the draft's) in this copy only, for N > 1023.
  if (process.env.CFRG_MAX_MESSAGES) {
    if (!src.includes('exports.MAX_MESSAGES = 1024;')) throw new Error('dist/bbs-cfrg.js: MAX_MESSAGES not found');
    src = src.replace('exports.MAX_MESSAGES = 1024;', `exports.MAX_MESSAGES = ${Number(process.env.CFRG_MAX_MESSAGES)};`);
    writeFileSync(target, src);
  }
  for (const fn of ['msmSecret', 'msmPublic']) {
    if (!src.includes(`function ${fn}(`)) throw new Error(`dist/bbs-cfrg.js has no function ${fn}`);
  }
  appendFileSync(target, `
;{
  const { pippenger } = require('@noble/curves/abstract/curve.js');
  const msm = (points, scalars) => {
    if (points.length !== scalars.length) invalid('multi_exponentiation_g1: length mismatch');
    return pippenger(exports.G1, [...points], [...scalars]);
  };
  msmSecret = msm; msmPublic = msm;
  exports.msmSecret = msm; exports.msmPublic = msm;
}
`);
  return dir;
}

/** The sample credential of e2e-halp.mjs, as its signed attribute octets (9 messages). */
function attributeOctets() {
  return require(join(DIST, 'bbs-proof-utils.js')).credentialToMessages({
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:halp-eval', type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-08-12T00:00:00Z',
    credentialSubject: { id: 'nym:eval', name: 'Alice', age: 30, country: 'BD' },
  });
}

const HEADER = utf8('HALP bench-nym');

function scenario({ bbs, blind, nym }, key) {
  const messages = attributeOctets().map(blind.hashed);
  const disclosures = messages.map((_, i) => (i === 1 ? 'DISCLOSE' : 'HIDE'));
  return {
    messages,
    issue(N, proverNyms = bbs.calculateRandomScalars(N), entropy = bbs.calculateRandomScalars(1)[0], opts = {}) {
      const [c, commitMs] = time(() => nym.commitWithNym([], proverNyms, opts));
      const [signature, signMs] = time(() =>
        nym.blindSignWithNym(key.SK, key.PK, c.commitmentWithProof, N, entropy, HEADER, messages));
      const [secrets, finalizeMs] = time(() =>
        nym.verifyFinalizeWithNym(key.PK, signature, HEADER, messages, [], proverNyms, entropy, c.secretProverBlind));
      return { commitment: c.commitmentWithProof, blind: c.secretProverBlind, signature, secrets, commitMs, signMs, finalizeMs };
    },
    login(cred, contextId, ph, opts = {}) {
      const [p, proveMs] = time(() => nym.proofGenWithNym(
        key.PK, cred.signature, HEADER, ph, cred.secrets, contextId, messages, [], disclosures, [], cred.blind, opts));
      const check = (ctx) => nym.proofVerifyWithNym(
        key.PK, p.proof, HEADER, ph, p.pseudonym, ctx, cred.secrets.length, messages.length, [messages[1]], disclosures);
      const [ok, verifyMs] = time(() => check(contextId));
      if (ok !== true) throw new Error('CFRG proof did not verify');
      return { proof: p.proof, pseudonym: p.pseudonym, proveMs, verifyMs, check };
    },
  };
}

/** Both variants must produce identical bytes from identical randomness. */
function assertSameBytes(repo, msm, key) {
  // fixed "random" scalars; the draft's seeded source stops at 170 of them
  const det = (bbs, label) => (count) => Array.from({ length: count }, (_, i) =>
    BigInt('0x' + createHash('sha384').update(`${label}/${i}`).digest('hex')) % bbs.R_ORDER);
  for (const N of [10, 200]) {
    const run = (mod) => {
      const s = scenario(mod, key);
      const nyms = det(mod.bbs, 'nyms')(N);
      const cred = s.issue(N, nyms, 7n, { randomScalars: det(mod.bbs, 'commit') });
      const l = s.login(cred, utf8('https://equal.example'), utf8('ph'), { randomScalars: det(mod.bbs, 'proof') });
      if (l.check(utf8('https://other.example')) !== false) throw new Error('proof verified for another context');
      return [cred.commitment, cred.signature, l.proof, l.pseudonym].map(hex).join('|');
    };
    if (run(repo) !== run(msm)) throw new Error(`the msm variant differs from the repo code at N=${N}`);
  }
}

function cfrgWorker() {
  const repo = load(DIST);
  const msmDir = makeMsmCopy();
  try {
    const msm = load(msmDir);
    const SK = repo.bbs.keyGen(randomBytes(32));
    const key = { SK, PK: repo.bbs.skToPk(SK) };
    assertSameBytes(repo, msm, key);
    console.log('  msm variant matches the repo code byte for byte (N = 10, 200)');

    const out = {};
    // VARIANTS=msm skips the slow repo variant (needed for N above the repo cap). Default: both.
    const variants = (process.env.VARIANTS ?? 'msm,repo').split(',');
    for (const [name, mod] of [['msm', msm], ['repo', repo]].filter(([n]) => variants.includes(n))) {
      out[name] = {};
      const s = scenario(mod, key);
      for (const N of NS) {
        // generators are fixed public points: created once, then cached by the library
        const [, generatorMs] = time(() => {
          mod.bbs.createGenerators(s.messages.length + 1, mod.nym.NYM_API_ID);
          mod.bbs.createGenerators(N + 1, mod.blind.blindGeneratorsApiId(mod.nym.NYM_API_ID));
        });
        let cred = s.issue(N); // warm-up, not recorded
        s.login(cred, utf8('https://warmup.example'), randomBytes(32));
        const issue = { commit: [], sign: [], finalize: [] };
        for (let i = 0; i < ISSUE_REPS; i++) {
          cred = s.issue(N);
          issue.commit.push(cred.commitMs); issue.sign.push(cred.signMs); issue.finalize.push(cred.finalizeMs);
        }
        const prove = [], verify = [];
        let proofBytes = 0;
        for (let i = 0; i < REPS; i++) {
          const l = s.login(cred, utf8(`https://site-${i}.example`), randomBytes(32)); // a new site each time
          prove.push(l.proveMs); verify.push(l.verifyMs);
          proofBytes = l.proof.length + l.pseudonym.length;
        }
        out[name][N] = {
          generatorMs,
          issue: stats(issue.commit.map((c, i) => c + issue.sign[i] + issue.finalize[i])),
          issueParts: { commit: stats(issue.commit), sign: stats(issue.sign), finalize: stats(issue.finalize) },
          prove: stats(prove), verify: stats(verify),
          loginBytes: proofBytes, commitmentBytes: cred.commitment.length, nymSecretBytes: 32 * N,
        };
        console.log(`  CFRG ${name.padEnd(4)} N=${String(N).padStart(4)}  prove ${out[name][N].prove.median.toFixed(1).padStart(8)} ms` +
          `  verify ${out[name][N].verify.median.toFixed(1).padStart(8)} ms  ${String(proofBytes).padStart(6)} B`);
      }
    }
    writeFileSync(join(OUT, 'cfrg.json'), JSON.stringify(out, null, 2));
  } finally {
    rmSync(msmDir, { recursive: true, force: true });
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Orchestrator
// ─────────────────────────────────────────────────────────────────────────────

function child(label, cmd, args, env) {
  console.log(`\n── ${label} ──`);
  const r = spawnSync(cmd, args, { cwd: HERE, env: { ...process.env, ...env }, encoding: 'utf8', maxBuffer: 1 << 26 });
  writeFileSync(join(OUT, `${label}.log`), (r.stdout ?? '') + (r.stderr ?? ''));
  if (r.status !== 0) throw new Error(`${label} failed (exit ${r.status}); see ${join(OUT, `${label}.log`)}`);
  return r.stdout;
}

function runHalp(config) {
  const dir = join(OUT, `halp-${config}`);
  mkdirSync(dir, { recursive: true });
  const env = { RUNS: String(REPS), BENCH_OUT_DIR: dir };
  if (config === 'one-core') {
    child(`halp-${config}`, 'taskset', ['-c', CORE, process.execPath, '--import', './bench-single-thread.mjs', 'e2e-halp.mjs'], env);
  } else {
    child(`halp-${config}`, process.execPath, ['e2e-halp.mjs'], env);
  }
  const r = JSON.parse(readFileSync(join(dir, 'bench-results.json'), 'utf8'));
  const t = Object.fromEntries(Object.entries(r.timings_ms).map(([k, v]) => [k, v.raw]));
  const sum = (...keys) => t[keys[0]].map((_, i) => keys.reduce((a, k) => a + t[k][i], 0));
  const { binaryTotal, wireJson } = r.sizes_bytes;
  return {
    snarkThreads: r.platform.snarkThreads,
    prove: stats(t.prove),
    verify: stats(t.verify),
    verifyWithParse: stats(sum('parse', 'verify')),
    issue: stats(t.issue),
    parts: Object.fromEntries(Object.entries(t).map(([k, v]) => [k, stats(v).median])),
    loginBytes: wireJson,            // the wire JSON as sent
    loginBytesBinary: binaryTotal,   // Leg A + A, B, C' + D, T_D, z_v + 5 public values (ao.binarySize)
  };
}

/**
 * Where CFRG's cost passes HALP's, read between the two neighbouring measured N (straight line in
 * log-log). No extrapolation: outside the measured range only "below" or "above" is reported.
 */
function crossover(byN, value, halpValue) {
  if (value(byN[NS_[0]]) >= halpValue) return NS_[0] === 1 ? 'every N' : `below ${NS_[0]}`;
  for (let i = 1; i < NS_.length; i++) {
    const [n0, n1] = [NS_[i - 1], NS_[i]], y0 = value(byN[n0]), y1 = value(byN[n1]);
    if (y1 >= halpValue) {
      const f = Math.log(halpValue / y0) / Math.log(y1 / y0);
      return `N ≳ ${Math.round(Math.exp(Math.log(n0) + f * Math.log(n1 / n0)))}`;
    }
  }
  return `never up to ${NS_.at(-1)}`;
}

const MEASURES = {
  'prove time': ['prove', (r) => r.prove.median],
  'verify time': ['verify', (r) => r.verify.median],
  'login size (HALP as measured)': ['loginBytes', (r) => r.loginBytes],
  'login size (HALP in binary)': ['loginBytesBinary', (r) => r.loginBytes],
  'issuance time': ['issue', (r) => r.issue.median],
};

function crossovers(cfrg, halp) {
  const target = (key) => (typeof halp[key] === 'number' ? halp[key] : halp[key].median);
  return Object.fromEntries(Object.entries(MEASURES).map(([name, [key, value]]) =>
    [name, { repo: crossover(cfrg.repo, value, target(key)), msm: crossover(cfrg.msm, value, target(key)) }]));
}

function report(res, reps = REPS) {
  const ms = (x) => (x >= 100 ? x.toFixed(0) : x.toFixed(1));
  const B = (x) => x.toLocaleString('en-US');
  const pr = (s) => (s.p05 === undefined ? ms(s.median) : `${ms(s.median)} [${ms(s.p05)}–${ms(s.p95)}]`);
  const h1 = res.halp['one-core'], hn = res.halp['all-cores'];
  const lines = [
    '# CFRG BBS per-verifier pseudonyms (draft -05) vs HALP',
    '',
    `Generated ${res.generatedAt} by \`wallet-sdk/bench-nym.mjs\`. ${res.platform.cpu}, Node ${res.platform.node}, ` +
      `governor ${res.platform.governor}, load ${res.platform.loadStart} → ${res.platform.loadEnd}. ` +
      `Medians of ${reps} logins after one warm-up; p05–p95 in brackets for HALP (raw values in bench-nym.json).`,
    '',
    '## HALP (does not depend on N)',
    '',
    '| | Prove (ms) | Verify (ms) | Verify incl. parse (ms) | Issue (ms) | Login bytes |',
    '|---|---|---|---|---|---|',
    `| one core | ${pr(h1.prove)} | ${pr(h1.verify)} | ${pr(h1.verifyWithParse)} | ${ms(h1.issue.median)} | ${B(h1.loginBytes)} (${B(h1.loginBytesBinary)} in binary) |`,
    `| all cores (${hn.snarkThreads} snarkjs threads) | ${pr(hn.prove)} | ${pr(hn.verify)} | ${pr(hn.verifyWithParse)} | ${ms(hn.issue.median)} | same |`,
    '',
    '## CFRG, one core',
    '',
    '| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue repo | Issue msm | Login bytes |',
    '|---|---|---|---|---|---|---|---|',
    ...NS_.map((N) => {
      const r = res.cfrg.repo[N], m = res.cfrg.msm[N];
      return `| ${N} | ${ms(r.prove.median)} | ${ms(m.prove.median)} | ${ms(r.verify.median)} | ${ms(m.verify.median)} | ` +
        `${ms(r.issue.median)} | ${ms(m.issue.median)} | ${B(r.loginBytes)} |`;
    }),
    '',
    '## Where HALP becomes cheaper than CFRG (one core)',
    '',
    `Read between neighbouring measured N (${NS_.join(', ')}); nothing is extrapolated. "every N": HALP is ` +
      `already cheaper at N = 1. "never up to ${NS_.at(-1)}": CFRG stayed cheaper at every measured N.`,
    '',
    '| Measure | against CFRG repo | against CFRG msm |',
    '|---|---|---|',
    ...Object.entries(res.crossover).map(([k, v]) => `| ${k} | ${v.repo} | ${v.msm} |`),
    '',
    'Times are library-bound: CFRG and HALP Leg A and D-link run on noble (JavaScript), HALP Groth16 on snarkjs',
    '(WebAssembly). A native library would change both sides by factors not measured here. Sizes are not',
    'library-bound.',
    '',
  ];
  return lines.join('\n');
}

function orchestrate() {
  if (!existsSync(join(DIST, 'bbs-pseudonym.js'))) throw new Error('run `npm run build` first');
  mkdirSync(OUT, { recursive: true });
  const loadStart = loadavg()[0].toFixed(2);
  let governor = 'unknown';
  try { governor = readFileSync(`/sys/devices/system/cpu/cpu${CORE}/cpufreq/scaling_governor`, 'utf8').trim(); } catch { /* not Linux */ }
  execFileSync('taskset', ['-c', CORE, 'true']); // fail early if pinning is not possible

  process.stdout.write(child('cfrg', 'taskset', ['-c', CORE, process.execPath, 'bench-nym.mjs'], { BENCH_NYM_WORKER: 'cfrg', BENCH_OUT_DIR: OUT }));
  const cfrg = JSON.parse(readFileSync(join(OUT, 'cfrg.json'), 'utf8'));
  const halp = { 'one-core': runHalp('one-core'), 'all-cores': runHalp('all-cores') };
  if (halp['one-core'].snarkThreads !== 1) throw new Error(`one-core run used ${halp['one-core'].snarkThreads} snarkjs threads`);

  const cross = crossovers(cfrg, halp['one-core']);

  const res = {
    generatedAt: new Date().toISOString(),
    platform: {
      node: process.version, cpu: cpus()[0].model.trim(), logicalCpus: cpus().length,
      memGiB: +(totalmem() / 2 ** 30).toFixed(1), governor, pinnedCore: CORE,
      loadStart, loadEnd: loadavg()[0].toFixed(2),
    },
    config: { NS, REPS, ISSUE_REPS, signedAttributes: attributeOctets().length, revealedAttributes: 1 },
    halp, cfrg, crossover: cross,
  };
  writeFileSync(join(OUT, 'bench-nym.json'), JSON.stringify(res, null, 2));
  const csv = ['scheme,N,measure,median,p05,p95,samples'];
  const row = (scheme, N, measure, s) => csv.push(`${scheme},${N},${measure},${s.median.toFixed(3)},${s.p05.toFixed(3)},${s.p95.toFixed(3)},${s.n}`);
  for (const v of ['repo', 'msm']) for (const N of NS) for (const m of ['prove', 'verify', 'issue']) row(`cfrg-${v}`, N, `${m}_ms`, cfrg[v][N][m]);
  for (const N of NS) csv.push(`cfrg,${N},login_bytes,${cfrg.repo[N].loginBytes},${cfrg.repo[N].loginBytes},${cfrg.repo[N].loginBytes},1`);
  for (const [c, s] of Object.entries(halp)) for (const m of ['prove', 'verify', 'verifyWithParse', 'issue']) row(`halp-${c}`, '', `${m}_ms`, s[m]);
  writeFileSync(join(OUT, 'bench-nym.csv'), csv.join('\n') + '\n');
  writeFileSync(join(OUT, 'RESULTS.md'), report(res));
  console.log('\n' + report(res));
  console.log(`→ ${OUT}/bench-nym.json, bench-nym.csv, RESULTS.md`);
}

/** `node bench-nym.mjs --report <dir>`: rebuild the crossovers and RESULTS.md from bench-nym.json. */
function rebuildReport(dir) {
  const file = join(resolve(dir), 'bench-nym.json');
  const res = JSON.parse(readFileSync(file, 'utf8'));
  NS_ = res.config.NS;
  res.crossover = crossovers(res.cfrg, res.halp['one-core']);
  writeFileSync(file, JSON.stringify(res, null, 2));
  writeFileSync(join(resolve(dir), 'RESULTS.md'), report(res, res.config.REPS));
  console.log(report(res, res.config.REPS));
}

if (process.argv[2] === '--report') rebuildReport(process.argv[3]);
else if (process.env.BENCH_NYM_WORKER === 'cfrg') cfrgWorker();
else orchestrate();
