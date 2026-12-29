/**
 * gen-paper-tables.mjs — the evaluation tables, generated from one results directory (A1).
 *
 * Reads (all written by evaluation/run-all.sh):
 *   bench-nym/bench-nym.json                 CFRG per-verifier pseudonyms (repo + msm, N ≤ 1000) and HALP
 *   bench-nym/halp-one-core/bench-results.json, bench-nym/halp-all-cores/bench-results.json
 *                                            e2e-halp.mjs: login parts, sizes, daily IDs, rejection cases
 *   verifier-1core/bench-verifier-results.json   the website's checks, 50 runs
 *   scale-1core/bench-scale.json             login cost against the credential (bench-scale.mjs)
 *   cfrg-large/cfrg.json                     CFRG msm above our library's 1024-message cap
 *   cfrg-daily/cfrg.json                     CFRG msm at N = sites × 31 and sites × 365 (3, 10, 12 sites)
 *   bench-fab/{native-1core,native-12threads}/*.json, bench-fab/circom.json   FAB (bench-fab.mjs)
 *   bench-zkpromises/*.json                  zk-promises (bench-zkpromises.mjs)
 *
 * Writes:  tables/halp-eval-tables.tex  (booktabs, siunitx-free), tables/RESULTS.md  and  tables/HALP_RESULTS.md (HALP only)
 *
 * Every number comes from those files; nothing is typed by hand. Medians, with p05–p95 where shown.
 *
 * Run:  cd wallet-sdk && node gen-paper-tables.mjs [results dir]     (default ../evaluation/results)
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'fs';
import { resolve, join, relative, dirname } from 'path';
import { fileURLToPath } from 'url';

const HERE = dirname(fileURLToPath(import.meta.url));

const RES = resolve(process.argv[2] || process.env.BENCH_OUT_DIR || '../evaluation/results');
const need = (rel) => {
  const p = join(RES, rel);
  if (!existsSync(p)) { console.error(`Missing ${p}. Run evaluation/run-all.sh first.`); process.exit(1); }
  return JSON.parse(readFileSync(p, 'utf8'));
};

const NYM = need('bench-nym/bench-nym.json');
const E1 = need('bench-nym/halp-one-core/bench-results.json');
const EN = need('bench-nym/halp-all-cores/bench-results.json');
const VER = need('verifier-1core/bench-verifier-results.json');
const SC = need('scale-1core/bench-scale.json');
const LARGE = need('cfrg-large/cfrg.json').msm;
const DAILY = need('cfrg-daily/cfrg.json').msm;
const FAB = { circom: need('bench-fab/circom.json') };
for (const v of ['published', 'tuned', 'corrected']) {
  FAB[v] = need(`bench-fab/native-1core/${v}.json`);
  FAB[`${v}All`] = need(`bench-fab/native-12threads/${v}.json`);
}
const ZK = { pub: need('bench-zkpromises/published.json'), tuned: need('bench-zkpromises/tuned.json'), halp: need('bench-zkpromises/halp-circuit.json'),
  js: need('bench-zkpromises/snarkjs-1core.json'), jsAll: need('bench-zkpromises/snarkjs-threads.json'), now: need('bench-zkpromises/halp-now/bench-results.json') };

// ─── formatting ────────────────────────────────────────────────────────────────
const f = (x) => (x >= 100 ? x.toFixed(0) : x >= 10 ? x.toFixed(1) : x.toFixed(2));
const grp = (x) => Math.round(x).toLocaleString('en-US');
const kb = (b) => (b >= 10000 ? `${(b / 1000).toFixed(1)} KB` : `${grp(b)} B`);
const rng = (s) => `${f(s.median)} [${f(s.p05)}–${f(s.p95)}]`;
const texEsc = (s) => String(s).replace(/%/g, '\\%').replace(/_/g, '\\_').replace(/–/g, '--').replace(/×/g, '$\\times$')
  .replace(/≈/g, '$\\approx$').replace(/≥/g, '$\\geq$').replace(/≤/g, '$\\leq$').replace(/·/g, '$\\cdot$');

/** A table rendered both as markdown and as LaTeX. */
const tables = [];
function table(id, caption, head, rows, note = '') { tables.push({ id, caption, head, rows, note }); }

// ─── Table 1: one login, by part ───────────────────────────────────────────────
const T1 = E1.timings_ms, TN = EN.timings_ms, threads = EN.platform.snarkThreads;
table('login-cost', `One login, by part (median [p05–p95] of ${E1.config.runs} logins after one warm-up; ms)`,
  ['Step', 'One core', `${threads} snarkjs threads`],
  [
    ['Wallet: Leg A + D-link', rng(T1.proveLegs), rng(TN.proveLegs)],
    ['Wallet: circuit witness', rng(T1.wtns), rng(TN.wtns)],
    ['Wallet: Groth16 prove', rng(T1.snarkProve), rng(TN.snarkProve)],
    ['Wallet: self-check of the proof (G-15)', rng(T1.snarkSelfVerify), rng(TN.snarkSelfVerify)],
    ['**Wallet total (proveAuth, wall clock)**', rng(T1.prove), rng(TN.prove)],
    ['Website: parse the package', rng(T1.parse), rng(TN.parse)],
    ['Website: context + Leg A + D-link', rng(T1.verifyLegs), rng(TN.verifyLegs)],
    ['Website: committed-input Groth16', rng(T1.verifySnark), rng(TN.verifySnark)],
    ['**Website total (verifyLogin, wall clock, without parse)**', rng(T1.verify), rng(TN.verify)],
    ['Issuance, wallet + issuer (once per credential)', rng(T1.issue), rng(TN.issue)],
  ],
  `Credential with ${E1.config.hiddenMessages + E1.config.revealedAttributes} signed messages, ${E1.config.revealedAttributes} shown. Network and the ban lookup are not included.`);

// ─── Table 2: daily vs permanent ───────────────────────────────────────────────
const D1 = E1.timings_daily_ms, DN = EN.timings_daily_ms;
table('daily', 'Daily ID against permanent ID (same runs, alternating; ms)',
  ['Step', 'Permanent, one core', 'Daily, one core', `Permanent, ${threads} threads`, `Daily, ${threads} threads`],
  [
    ['Wallet proveAuth', rng(T1.prove), rng(D1.prove), rng(TN.prove), rng(DN.prove)],
    ['Wallet prepare (loginTarget, P, Nf)', rng(T1.prepare), rng(D1.prepare), rng(TN.prepare), rng(DN.prepare)],
    ['Website verifyLogin', rng(T1.verify), rng(D1.verify), rng(TN.verify), rng(DN.verify)],
    ['Website expected hash', rng(T1.expected), rng(D1.expected), rng(TN.expected), rng(DN.expected)],
  ]);

// ─── Table 3: sizes ────────────────────────────────────────────────────────────
const S = E1.sizes_bytes, A = SC.artifacts_bytes;
table('sizes', 'Login size and the files each party holds (bytes)',
  ['Item', 'Bytes'],
  [
    ['Leg A (BBS+ proof, ms hidden)', grp(S.legA)],
    ["Groth16 proof A, B, C' (compressed)", grp(S.groth16)],
    ['D-link: D, T_D, z_v', grp(S.link)],
    ['Public values P, Nf, domainHash, sessionNonce, ch', grp(S.publics)],
    ['**Login, binary**', grp(S.binaryTotal)],
    ['Login as sent (JSON)', grp(S.wireJson)],
    ['Wallet: proving key (zkey)', grp(A.provingKey_zkey)],
    ['Wallet: witness generator (wasm)', grp(A.witnessWasm)],
    ['Website: verification key with δ1 (JSON)', grp(A.verificationKeyWithDelta1)],
  ],
  `Circuit: ${grp(E1.config.constraints)} constraints, ${E1.config.nPublic} public inputs, ${E1.config.curve}. Login size = 848 + 32·(hidden messages) B.`);

// ─── Table 4: website checks alone (50 runs) ───────────────────────────────────
const V = VER.results;
table('verifier', `The website's checks alone, one core (median [p05–p95] of ${V.verifyLogin.n} checks of one login; ms)`,
  ['Check', 'Time'],
  [
    ['parseAuthPackage', rng(V.parse)],
    ['context + Leg A + D-link', rng(V.legs)],
    ['committed-input Groth16', rng(V.groth16)],
    ['**verifyLogin (wall clock)**', rng(V.verifyLogin)],
  ]);

// ─── Table 5: scaling with the credential ──────────────────────────────────────
const sw = (rows) => rows.map((p) => [String(p.L), String(p.shown), rng(p.timings_ms.issue), rng(p.timings_ms.prove), rng(p.timings_ms.verify), grp(p.sizes_bytes.binaryTotal)]);
table('scale', `Login cost against the credential, one core (median [p05–p95] of ${SC.config.reps}; each with a new credential; ms)`,
  ['Signed messages L', 'Shown', 'Issue', 'Wallet prove', 'Website verify', 'Login B (binary)'],
  [...sw(SC.sweeps.messages), ...sw(SC.sweeps.shown)],
  `First rows: L grows, 1 shown. Last rows: L = ${SC.config.shownL}, more shown. The Groth16 part does not depend on the credential.`);

// ─── Table 6: CFRG per-verifier pseudonyms against HALP, by N ──────────────────
const H1 = NYM.halp['one-core'];
const cfrgMsm = { ...NYM.cfrg.msm, ...LARGE };
const Ns = Object.keys(cfrgMsm).map(Number).sort((a, b) => a - b);
table('cfrg', `CFRG BBS per-verifier pseudonyms (draft -05) against HALP, one core (median; ms, bytes)`,
  ['N', 'Prove repo', 'Prove msm', 'Verify repo', 'Verify msm', 'Issue msm', 'Login (B)'],
  [
    ...Ns.map((N) => {
      const r = NYM.cfrg.repo[N], m = cfrgMsm[N];
      return [String(N), r ? f(r.prove.median) : '—', f(m.prove.median), r ? f(r.verify.median) : '—', f(m.verify.median), f(m.issue.median), grp(m.loginBytes)];
    }),
    ['**HALP, any N**', f(H1.prove.median), '', f(H1.verify.median), '', f(H1.issue.median), `${grp(H1.loginBytesBinary)} (JSON ${grp(H1.loginBytes)})`],
  ],
  `"repo" = wallet-sdk/src/bbs-pseudonym.ts as it is (one point at a time); "msm" = the same code with Pippenger multi-exponentiation (faster for CFRG). N above ${Math.max(...Object.keys(NYM.cfrg.repo).map(Number))}: msm only (repo cap).`);

// Crossovers over the msm curve (straight line between neighbouring measured N in log-log; no extrapolation).
function crossover(byN, value, target) {
  const ns = Object.keys(byN).map(Number).sort((a, b) => a - b);
  if (value(byN[ns[0]]) >= target) return `every N ≥ ${ns[0]}`;
  for (let i = 1; i < ns.length; i++) {
    const [n0, n1] = [ns[i - 1], ns[i]], y0 = value(byN[n0]), y1 = value(byN[n1]);
    if (y1 >= target) return `N ≈ ${grp(Math.exp(Math.log(n0) + (Math.log(target / y0) / Math.log(y1 / y0)) * Math.log(n1 / n0)))}`;
  }
  return `not up to N = ${ns.at(-1)}`;
}
const CROSS = [
  ['Wallet prove time', (r) => r.prove.median, H1.prove.median],
  ['Website verify time', (r) => r.verify.median, H1.verify.median],
  ['Login size, HALP binary', (r) => r.loginBytes, H1.loginBytesBinary],
  ['Login size, HALP JSON', (r) => r.loginBytes, H1.loginBytes],
  ['Issuance time', (r) => r.issue.median, H1.issue.median],
];
table('crossover', 'Where HALP becomes cheaper than CFRG (one core)',
  ['Measure', 'against CFRG repo', 'against CFRG msm'],
  CROSS.map(([k, v, t]) => [k, crossover(NYM.cfrg.repo, v, t), crossover(cfrgMsm, v, t)]));

// ─── Table 7: IDs per site and day ─────────────────────────────────────────────
const D = (N) => DAILY[N] || cfrgMsm[N];
const sites = [3, 10, 12];
table('daily-cfrg', 'IDs per site and day: HALP against CFRG msm, one core (median)',
  ['Scheme', 'N', 'Prove (ms)', 'Verify (ms)', 'Login', 'Issuances a year'],
  [
    ['HALP, daily IDs, any number of sites', '—', f(E1.timings_daily_ms.prove.median), f(E1.timings_daily_ms.verify.median), `${grp(S.binaryTotal)} B`, '1'],
    ...sites.map((s) => { const N = s * 365, r = D(N); return [`CFRG, one credential a year, ${s} sites`, grp(N), f(r.prove.median), f(r.verify.median), kb(r.loginBytes), '1']; }),
    ...sites.map((s) => { const N = s * 31, r = D(N); return [`CFRG, new credential every month, ${s} sites`, grp(N), f(r.prove.median), f(r.verify.median), kb(r.loginBytes), '12']; }),
  ],
  'N counts sites × days a credential must cover (365 or 31 days).');

// ─── Tables 8–12: FAB (Soler et al. 2026). R = trusted realms, d = depth of the blocklist tree ────────────────
const FAB_D = FAB.circom.depth, HV = H1.verifyWithParse;
const FC = FAB.corrected.circuits, FT = FAB.tuned.circuits, FS = FAB.circom.circuits;
const mb = (b) => `${(b / 1e6).toFixed(2)} MB`;
const NO_FED = 'HALP does not check bans at other sites: for R ≥ 1 FAB does more than HALP.';
const r0 = (v) => v.byRealms[0];
table('fab-login', 'One login for the same job: HALP, CFRG and FAB without trusted realms (R = 0), one core (median; ms, bytes)',
  ['System', 'Code', 'Prove', 'Verify incl. parse', 'Issue', 'Login (B)', 'Constraints', 'Proving key'],
  [
    ['**HALP**', 'JS + WASM', f(H1.prove.median), f(HV.median), f(H1.issue.median), grp(H1.loginBytesBinary), grp(E1.config.constraints), mb(A.provingKey_zkey)],
    ['FAB same-stack', 'JS + WASM', f(r0(FAB.circom).prove.median), f(r0(FAB.circom).verifyWithParse.median), '—', grp(r0(FAB.circom).loginBytes), grp(FS['fab-auth'].constraints), mb(FS['fab-auth'].zkeyBytes)],
    ...[1, 100, 1000].map((N) => [`CFRG msm, N = ${grp(N)}`, 'JS', f(cfrgMsm[N].prove.median), f(cfrgMsm[N].verify.median), f(cfrgMsm[N].issue.median), grp(cfrgMsm[N].loginBytes), '—', '—']),
    ...[['published', FT], ['tuned', FT], ['corrected', FC]].map(([v, c]) => [`FAB ${v}`, 'Rust', f(r0(FAB[v]).prove.median), f(r0(FAB[v]).verifyWithParse.median), f(FAB[v].issue.total.median),
      grp(r0(FAB[v]).loginBytes), grp(c.auth.constraints), mb(FAB[v].authKeyBytes.proving)]),
  ],
  'Compare FAB same-stack with HALP and CFRG; the Rust rows also contain the difference between Rust and JavaScript. CFRG decodes the proof inside its verify. HALP shows one attribute and binds a challenge; FAB does neither. FAB issuance is one hash and one Schnorr signature. "published" sends uncompressed proofs.');

const Rs = Object.keys(FAB.corrected.byRealms).map(Number);
table('fab-realms', `FAB by number of trusted realms R, lists of up to 2^${FAB_D} entries, one core (median; ms, bytes)`,
  ['R', 'Prove same-stack', 'Prove Rust published', 'Prove Rust corrected', 'Verify same-stack', 'Verify Rust published', 'Verify Rust corrected', 'Login (B)'],
  [
    ...Rs.map((R) => {
      const c = FAB.circom.byRealms[R], p = FAB.published.byRealms[R], k = FAB.corrected.byRealms[R];
      return [String(R), c ? f(c.prove.median) : '—', f(p.prove.median), f(k.prove.median), c ? f(c.verifyWithParse.median) : '—', f(p.verifyWithParse.median), f(k.verifyWithParse.median), grp(k.loginBytes)];
    }),
    ['**HALP (no trusted realms)**', f(H1.prove.median), '', '', f(HV.median), '', '', grp(H1.loginBytesBinary)],
  ],
  `${NO_FED} Verify includes parsing; same-stack and corrected check all proofs in one batch. ${FAB.corrected.reps} logins per point, ${FAB.corrected.byRealms[10]?.prove.n ?? '—'} for R = 10 and 20, ${FAB.corrected.byRealms[100]?.prove.n ?? '—'} for R = 100. Same-stack: measured up to R = ${Math.max(...Object.keys(FAB.circom.byRealms).map(Number))}.`);

// first whole R at which FAB costs more than HALP; straight line between neighbouring measured R, no extrapolation
function passes(byR, value, target) {
  const rs = Object.keys(byR).map(Number).sort((a, b) => a - b);
  if (value(byR[rs[0]]) > target) return 'every R';
  for (let i = 1; i < rs.length; i++) {
    const [a, b] = [rs[i - 1], rs[i]], y0 = value(byR[a]), y1 = value(byR[b]);
    if (y1 > target) return `R ≥ ${Math.floor(a + ((target - y0) / (y1 - y0)) * (b - a)) + 1}`;
  }
  return `not up to R = ${rs.at(-1)}`;
}
table('fab-crossover', 'Number of trusted realms from which a FAB login costs more than a HALP login (one core)',
  ['Measure', 'FAB same-stack', 'FAB Rust published', 'FAB Rust corrected'],
  [['Wallet prove time', (r) => r.prove.median, H1.prove.median], ['Website verify time, incl. parse', (r) => r.verifyWithParse.median, HV.median], ['Login size, binary', (r) => r.loginBytes, H1.loginBytesBinary]]
    .map(([k, v, t]) => [k, ...[FAB.circom, FAB.published, FAB.corrected].map((x) => passes(x.byRealms, v, t))]),
  `${NO_FED} HALP is JavaScript and WebAssembly in all columns. "published" sends uncompressed proofs.`);

table('fab-depth', 'FAB: one proof for one trusted realm, by list capacity 2^d, one core (median; ms)',
  ['d', 'Constraints Rust published', 'Constraints Rust corrected', 'Constraints same-stack', 'Prove Rust published', 'Prove Rust corrected', 'Prove same-stack'],
  Object.keys(FAB.corrected.byDepth).map((d) => [d, grp(FT.block[d].constraints), grp(FC.block[d].constraints), grp(FS[`fab-block-${d}`].constraints),
    f(FAB.published.byDepth[d].proveBlocks.median), f(FAB.corrected.byDepth[d].proveBlocks.median), f(FAB.circom.byDepth[d].prove.median - r0(FAB.circom).prove.median)]),
  'Same-stack: login with R = 1 minus login with R = 0. The published circuit does not enforce its range check, so it is smaller than a working one.');

table('fab-list', `FAB corrected: a trusted realm whose list has entries (R = 1, d = ${FAB_D}), one core`,
  ['Entries', 'Realm state the user downloads', 'Find path (ms)', 'Prove (ms)'],
  Object.entries(FAB.corrected.byEntries).map(([n, v]) => [grp(Number(n)), kb(v.realmStateBytes), f(v.path.median), f(v.prove.median)]),
  'In the published code the user fetches the whole state of every trusted realm. A HALP wallet fetches nothing; the website looks the ID up.');

table('fab-threads', `FAB Rust and HALP on one core and on ${threads} threads (median prove time; ms)`,
  ['System', 'One core', `${threads} threads`],
  [
    ['HALP', f(H1.prove.median), f(NYM.halp['all-cores'].prove.median)],
    ...['published', 'tuned', 'corrected'].flatMap((v) => [0, 5].filter((R) => FAB[v].byRealms[R]).map((R) => [`FAB ${v}, R = ${R}`, f(FAB[v].byRealms[R].prove.median), f(FAB[`${v}All`].byRealms[R].prove.median)])),
  ]);

// ─── zk-promises (Shih et al. 2025). show = ShowAuthMakeCB, scan = ScanInc; sig = centralised, tree h = decentralised ──
const zs = (v, k) => v.steps[k], one = (v, k, m = 'prove') => zs(v, k).oneCore[m].median, all = (v, k, m = 'prove') => zs(v, k).allThreads[m].median;
const HC = 'halp-auth', NOT_SAME_JOB = 'The two systems do different jobs: a zk-promises step is unlinkable even at the same website and carries reputation and rate-limit state; a HALP login shows a stable ID and attributes of an issuer credential.';
const JS_PART = 'Same-stack counts only Groth16 for zk-promises (no witness, no hashing), its best case; HALP is the whole login.';
const zkName = { 'show-only-sig': 'show without callbacks, central', 'show-sig': 'show, central', 'show-tree32': 'show, tree 2^32', 'scan-sig': 'scan one callback, central', 'scan-tree32': 'scan one callback, tree 2^32' };
table('zkp-login', 'HALP login against the steps of zk-promises, one core (median; ms, bytes)',
  ['Step', 'Constraints', 'Prove same-stack', 'Prove Rust published', 'Prove Rust tuned', 'Verify same-stack', 'Verify Rust', 'Message (B)', 'Proving key'],
  [
    ['**HALP, whole login**', grp(E1.config.constraints), f(H1.prove.median), '—', '—', f(HV.median), '—', grp(H1.loginBytesBinary), mb(A.provingKey_zkey)],
    ...Object.entries(zkName).map(([k, n]) => [`zk-promises, ${n}`, grp(ZK.js.circuits[k].constraints), f(ZK.js.steps[k].groth16.median), f(one(ZK.pub, k)), f(one(ZK.tuned, k)),
      f(ZK.js.steps[k].verifyWithParse.median), f(one(ZK.tuned, k, 'verifyWithParse')), grp(ZK.js.steps[k].messageBytes), mb(zs(ZK.tuned, k).provingKeyBytes)]),
  ],
  `${NOT_SAME_JOB} ${JS_PART} Verify includes parsing. Message = proof and all public values at 32 B each. ${ZK.tuned.reps} runs in Rust, ${ZK.js.steps['show-sig'].groth16.n} (show) and ${ZK.js.steps['scan-sig'].groth16.n} (scan) on snarkjs. HALP measured again in the same session: prove ${f(ZK.now.timings_ms.prove.median)} ms, verify ${f(ZK.now.timings_ms.verify.median)} ms.`);

table('zkp-snark', `The SNARK alone, both systems on both provers (median Groth16 proving time; ms)`,
  ['Circuit', 'Constraints', 'snarkjs, one core', `snarkjs, ${ZK.jsAll.threads} threads`, 'Rust, one core', `Rust, ${ZK.tuned.threads} threads`],
  [
    ['**HALP**', grp(zs(ZK.halp, HC).constraints), f(ZK.js.steps[HC].groth16.median), f(ZK.jsAll.steps[HC].groth16.median), f(one(ZK.halp, HC)), f(all(ZK.halp, HC))],
    ...Object.entries(zkName).map(([k, n]) => [`zk-promises, ${n}`, grp(ZK.js.circuits[k].constraints), f(ZK.js.steps[k].groth16.median), f(ZK.jsAll.steps[k].groth16.median), f(one(ZK.tuned, k)), f(all(ZK.tuned, k))]),
  ],
  'HALP outside the SNARK: Leg A and the D-link, JavaScript only (first table). Rust (tuned) includes building the constraint system.');

const boards = [['sig', 'central (signatures)'], ['tree16', 'tree 2^16'], ['tree32', 'tree 2^32'], ['tree64', 'tree 2^64']];
table('zkp-boards', 'zk-promises in Rust by bulletin board (median proving time; ms)',
  ['Board', 'Show: constraints', 'published, one core', 'tuned, one core', `published, ${ZK.pub.threads} threads`, `tuned, ${ZK.tuned.threads} threads`, 'Scan: constraints', 'published, one core', 'tuned, one core', `published, ${ZK.pub.threads} threads`, `tuned, ${ZK.tuned.threads} threads`],
  boards.map(([b, n]) => [n, ...['show', 'scan'].flatMap((k) => [grp(zs(ZK.tuned, `${k}-${b}`).constraints), f(one(ZK.pub, `${k}-${b}`)), f(one(ZK.tuned, `${k}-${b}`)), f(all(ZK.pub, `${k}-${b}`)), f(all(ZK.tuned, `${k}-${b}`))])]),
  `"tuned" computes the Poseidon constants once instead of for every hash; the constraints are the same. Verify, one core: ${f(one(ZK.pub, 'show-sig', 'verifyAsPublished'))} ms as in the authors' benchmark, ${f(one(ZK.tuned, 'show-sig', 'verify'))} ms with a prepared key. The central server also signs each new object: ${f(ZK.tuned.server.serverSign.median)} ms.`);

const batches = Object.keys(ZK.tuned.steps).map((k) => /^scan(\d+)-sig$/.exec(k)?.[1]).filter(Boolean).map(Number).sort((a, b) => a - b);
const scanN = (n) => (n === 1 ? 'scan-sig' : `scan${n}-sig`);
table('zkp-batch', 'zk-promises: scanning n open callbacks in one proof, central board, Rust tuned (median; ms)',
  ['n', 'Constraints', 'Prove, one core', 'per callback', `Prove, ${ZK.tuned.threads} threads`, 'per callback', 'Proving key'],
  [1, ...batches].map((n) => { const k = scanN(n); return [String(n), grp(zs(ZK.tuned, k).constraints), f(one(ZK.tuned, k)), f(one(ZK.tuned, k) / n), f(all(ZK.tuned, k)), f(all(ZK.tuned, k) / n), mb(zs(ZK.tuned, k).provingKeyBytes)]; }),
  `${zs(ZK.tuned, scanN(batches.at(-1))).oneCore.prove.n} runs for n ≥ 8.`);

// a day with p actions at one website: every action makes two callbacks (ban, reputation), each scanned once
const nb = batches.at(-1), perCb = one(ZK.tuned, scanN(nb)) / nb;
const day = (p) => ({ show: p * one(ZK.tuned, 'show-sig'), scan1: 2 * p * one(ZK.tuned, 'scan-sig'), scanB: 2 * p * perCb });
const sec = (x) => `${(x / 1000).toFixed(1)} s`;
table('zkp-day', 'Wallet proving time for a day with p actions at one website, one core (computed from the medians above)',
  ['p', 'HALP, one login a day', 'HALP, one login per action', 'zk-promises, scans one by one', `zk-promises, scans in batches of ${nb}`],
  [1, 5, 10, 50].map((p) => { const d = day(p); return [String(p), sec(H1.prove.median), sec(p * H1.prove.median), sec(d.show + d.scan1), sec(d.show + d.scanB)]; }),
  `HALP in JavaScript, zk-promises in Rust (tuned, central board). zk-promises: p shows, and 2p callbacks scanned once each (the code makes a ban and a reputation callback per action). Batch column: average cost per callback at n = ${nb}; a batch that is not full costs as much as a full one. ${NOT_SAME_JOB}`);

// ─── write ─────────────────────────────────────────────────────────────────────
const P = NYM.platform;
const machine = `${P.cpu}, ${P.logicalCpus} logical CPUs, ${P.memGiB} GiB, Node ${P.node}, governor ${P.governor}; one-core runs pinned to CPU ${P.pinnedCore} with single-threaded snarkjs.`;
const checks = {
  rejectionCases: Object.values(E1.negativeTests).filter(Boolean).length + '/' + Object.keys(E1.negativeTests).length,
  dailyCases: Object.values(E1.dailyCases).filter(Boolean).length + '/' + Object.keys(E1.dailyCases).length,
};
let suite = '';
if (existsSync(join(RES, 'suite/summary.txt'))) suite = readFileSync(join(RES, 'suite/summary.txt'), 'utf8').trim().replace(/\n/g, '; ');

const md = [
  '# HALP evaluation results',
  '',
  `Generated ${new Date().toISOString()} by \`wallet-sdk/gen-paper-tables.mjs\` from \`${relative(resolve(HERE, '..'), RES) || '.'}\`.`,
  `Machine: ${machine}`,
  `Correctness gate: test suite — ${suite || 'not recorded'}; e2e rejection cases ${checks.rejectionCases} rejected, daily-ID cases ${checks.dailyCases} passed.`,
  'Times are library-bound: Leg A, the D-link and CFRG run on noble (JavaScript), Groth16 on snarkjs (WebAssembly), FAB and zk-promises in Rust (arkworks) or, as "same-stack", on snarkjs. Sizes are not library-bound.',
  '',
  ...tables.flatMap((t) => [
    `## ${t.caption}`, '',
    `| ${t.head.join(' | ')} |`, `|${t.head.map(() => '---').join('|')}|`,
    ...t.rows.map((r) => `| ${r.join(' | ')} |`), '',
    ...(t.note ? [t.note, ''] : []),
  ]),
].join('\n');

// ─── HALP only: the same measurements without any comparison ─────────────────
const HALP_IDS = ['login-cost', 'daily', 'sizes', 'verifier', 'scale'];
const ms = SC.sweeps.messages, lo = ms[0], hi = ms.at(-1), dL = hi.L - lo.L;
const slope = (k) => (hi.timings_ms[k].median - lo.timings_ms[k].median) / dL;
const nMsg = E1.config.hiddenMessages + E1.config.revealedAttributes;
const headline = [
  '| Measure | One core | ' + threads + ' snarkjs threads |', '|---|---|---|',
  `| Wallet proves a login (proveAuth) | ${f(T1.prove.median)} ms | ${f(TN.prove.median)} ms |`,
  `| Website checks a login (verifyLogin, without parse) | ${f(T1.verify.median)} ms | ${f(TN.verify.median)} ms |`,
  `| Website checks alone, ${V.verifyLogin.n} runs | ${f(V.verifyLogin.median)} ms | — |`,
  `| Issuance, once per credential (${nMsg} signed messages, ms included) | ${f(T1.issue.median)} ms | ${f(TN.issue.median)} ms |`,
  `| Daily ID: prove / verify | ${f(D1.prove.median)} / ${f(D1.verify.median)} ms | ${f(DN.prove.median)} / ${f(DN.verify.median)} ms |`,
  `| Login size | ${grp(S.binaryTotal)} B binary, ${grp(S.wireJson)} B JSON | same |`,
  `| Circuit | ${grp(E1.config.constraints)} constraints, ${E1.config.nPublic} public inputs, ${E1.config.curve} | same |`,
  '',
  `Cost does not depend on the number of websites or days. Each extra signed message adds about ${f(slope('issue'))} ms to issuance, ${f(slope('prove'))} ms to proving, ${f(slope('verify'))} ms to checking and 32 B to the login if it stays hidden (straight line from L = ${lo.L} to ${hi.L}); all of it is in Leg A (BBS+).`,
];
const mdHalp = [
  '# HALP results only',
  '',
  `HALP's own measurements, with no comparison to other systems (those are in \`RESULTS.md\`). Generated ${new Date().toISOString()} by \`wallet-sdk/gen-paper-tables.mjs\` from \`${relative(resolve(HERE, '..'), RES) || '.'}\`.`,
  `Machine: ${machine}`,
  `Correctness gate: test suite — ${suite || 'not recorded'}; e2e rejection cases ${checks.rejectionCases} rejected, daily-ID cases ${checks.dailyCases} passed.`,
  'Times are library-bound: Leg A and the D-link run on noble (JavaScript), Groth16 on snarkjs (WebAssembly). Sizes are not library-bound.',
  '',
  '## Headline (median)', '',
  ...headline, '',
  ...tables.filter((t) => HALP_IDS.includes(t.id)).flatMap((t) => [
    `## ${t.caption}`, '',
    `| ${t.head.join(' | ')} |`, `|${t.head.map(() => '---').join('|')}|`,
    ...t.rows.map((r) => `| ${r.join(' | ')} |`), '',
    ...(t.note ? [t.note, ''] : []),
  ]),
].join('\n');

const tex = [
  '%% HALP evaluation tables. GENERATED by wallet-sdk/gen-paper-tables.mjs; do not edit by hand.',
  `%% ${machine}`,
  '%% Needs \\usepackage{booktabs}.',
  '',
  ...tables.flatMap((t) => [
    '\\begin{table}[t]', '\\centering\\small', `\\caption{${texEsc(t.caption)}}`, `\\label{tab:${t.id}}`,
    `\\begin{tabular}{l${'r'.repeat(t.head.length - 1)}}`, '\\toprule',
    t.head.map(texEsc).join(' & ') + ' \\\\', '\\midrule',
    ...t.rows.map((r) => r.map((c) => texEsc(c).replace(/\*\*(.*?)\*\*/g, '\\textbf{$1}')).join(' & ') + ' \\\\'),
    '\\bottomrule', '\\end{tabular}',
    ...(t.note ? [`\\par\\smallskip\\footnotesize ${texEsc(t.note)}`] : []),
    '\\end{table}', '',
  ]),
].join('\n');

mkdirSync(join(RES, 'tables'), { recursive: true });
writeFileSync(join(RES, 'tables/RESULTS.md'), md);
writeFileSync(join(RES, 'tables/halp-eval-tables.tex'), tex);
writeFileSync(join(RES, 'tables/HALP_RESULTS.md'), mdHalp);
console.log(md);
console.log(`\n→ ${join(RES, 'tables/RESULTS.md')}, HALP_RESULTS.md, halp-eval-tables.tex`);
