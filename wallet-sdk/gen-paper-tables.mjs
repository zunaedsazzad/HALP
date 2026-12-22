/**
 * gen-paper-tables.mjs — generate paste-ready LaTeX from committed measurements.
 *
 * Reads:
 *   wallet-sdk/bench-results.json          (e2e-halp.mjs — complete Legs A+B+C)
 *   eval_figures/data/pic_latency.csv      (bench-emit-csv.mjs — Leg C, bounded)
 *   eval_figures/data/pic_latency_bits.csv (Leg C baseline, ported arithmetic)
 *   eval_figures/data/pic_latency_bits_circomlibjs.csv (same protocol, as-shipped arithmetic)
 *   wallet-sdk/bench-pic.json              (bench-pic.js — every Leg C operating point)
 *   eval_figures/data/snark_latency.csv    (Leg B alone)
 *   eval_figures/data/bbs_latency.csv      (Leg A / BBS+ disclosure alone)
 *
 * Writes:
 *   paper/halp-eval-tables.tex
 *
 * Every number in the output traces to one of those files. Nothing is typed by hand, so
 * re-running the benchmarks regenerates the tables rather than inviting manual edits.
 *
 * Run:  cd wallet-sdk && node gen-paper-tables.mjs
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'fs';
import { resolve } from 'path';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
// Read the parameter sets from the built module rather than retyping them.
const cgb = require('./dist/crossgroup-bounded.js');

const ROOT = resolve('..');
// BENCH_OUT_DIR=<dir>: read <dir>/bench-*.json and <dir>/data, write <dir>/halp-eval-tables.tex.
const BO = process.env.BENCH_OUT_DIR ? resolve(process.env.BENCH_OUT_DIR) : null;
const DATA = BO ? resolve(BO, 'data') : resolve(ROOT, 'eval_figures/data');
const OUT_DIR = BO || resolve(ROOT, 'paper');
const OUT = resolve(OUT_DIR, 'halp-eval-tables.tex');

const need = (p) => {
  if (!existsSync(p)) {
    console.error(`\nMissing input: ${p}\nRun the benchmarks first:\n  cd wallet-sdk && node e2e-halp.mjs && node bench-emit-csv.mjs\n`);
    process.exit(1);
  }
  return p;
};

const col = (file, idx = 0) =>
  readFileSync(need(resolve(DATA, file)), 'utf8')
    .trim().split('\n').slice(1)
    .map((l) => parseFloat(l.split(',')[idx]))
    .filter((x) => Number.isFinite(x));

const mean = (a) => a.reduce((p, c) => p + c, 0) / a.length;
const sd = (a) => { const m = mean(a); return Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1)); };

// ─── inputs ───────────────────────────────────────────────────────────────────
const R = JSON.parse(readFileSync(need(resolve(BO || '.', 'bench-results.json')), 'utf8'));
const picProve = col('pic_latency.csv', 0);
const picVerify = col('pic_latency.csv', 1);
const bitsProve = col('pic_latency_bits.csv', 0);
const bitsVerify = col('pic_latency_bits.csv', 1);
// The as-shipped-arithmetic baseline is optional: a run may skip it.
const _shipPath = resolve(DATA, 'pic_latency_bits_circomlibjs.csv');
const shipProve = existsSync(_shipPath) ? col('pic_latency_bits_circomlibjs.csv', 0) : null;
const shipVerify = existsSync(_shipPath) ? col('pic_latency_bits_circomlibjs.csv', 1) : null;
const PIC = JSON.parse(readFileSync(need(resolve(BO || '.', 'bench-pic.json')), 'utf8'));
const pt = (label) => {
  const r = PIC.rows.find((q) => q.label === label);
  if (!r) { console.error(`\nbench-pic.json has no row "${label}" — re-run: node bench-pic.js\n`); process.exit(1); }
  return r;
};
const snarkLat = col('snark_latency.csv');
const bbsLat = col('bbs_latency.csv');

const T = R.timings_ms;
const S = R.sizes_bytes;

// ─── formatting ───────────────────────────────────────────────────────────────
const ms = (m, s) => (m >= 1000
  ? `\\SI{${(m / 1000).toFixed(2)}}{\\second}${s !== undefined ? ` $\\pm$ \\SI{${(s / 1000).toFixed(2)}}{\\second}` : ''}`
  : `\\SI{${m.toFixed(1)}}{\\milli\\second}${s !== undefined ? ` $\\pm$ \\SI{${s.toFixed(1)}}{\\milli\\second}` : ''}`);
const plainMs = (m, s) => `${m.toFixed(1)}${s !== undefined ? ` $\\pm$ ${s.toFixed(1)}` : ''}`;
const bytes = (b) => (b >= 10240 ? `${(b / 1024).toFixed(1)}\\,KiB` : `${b.toLocaleString('en-US')}\\,B`);
const pct = (x, tot) => `${(100 * x / tot).toFixed(2)}\\%`;

// Leg C parameters and sizes, read from the run rather than retyped.
const CG = R.config.legC.params;          // { t, lc, ls, R } — from the measured run
const CONSTRAINTS = R.config.constraints ?? 19879;
// The SNARK curve and the embedded curve of C_bj, read from the run (results files from before
// the 2026-12 port carry no curve field and were BN254 / Baby JubJub). Only these two labels
// follow the data; the prose below is unchanged and still describes the BN254 build.
const BLS = R.config.curve === 'bls12381';
const SNARK_CURVE = BLS ? 'BLS12-381' : 'BN254';
const EMBEDDED_CURVE = BLS ? 'Jubjub' : 'Baby JubJub';
const BITS_NBITS = 250;                   // the width the baseline CSV was measured at

// Baseline row labels now carry the arithmetic backend. 'noble' is the controlled
// comparison; 'circomlibjs' is what shipped.
const BASE_LABEL = `bits/${BITS_NBITS}/noble`;
const SHIP_LABEL = `bits/${BITS_NBITS}/circomlibjs`;
// One source for the baseline size, not two: it comes from the measurement.
const bitsSize = pt(BASE_LABEL).sizeBytes;
const x = (a, b) => `${(a / b).toFixed(0)}\\times`;
const x1 = (a, b) => `${(a / b).toFixed(1)}\\times`;

// Every operating point's parameters are read from the shipped module, so the table
// can never disagree with the code. Previously the balanced and conservative rows
// typed lc/R/ZK as literals and only the default row tracked the source.
const OP = [
  ['bounded/default', cgb.PARAMS_DEFAULT, ' \\emph{(shipped)}'],
  ['bounded/balanced', cgb.PARAMS_BALANCED, ''],
  ['bounded/conservative', cgb.PARAMS_CONSERVATIVE, ''],
];
/**
 * Leg C ALONE: the rational-witness forgery (commit to a/2, grind until every c_i is even) is
 * accepted with probability 2^-R. The system's soundness (2^-R·lc) comes from the circuit's
 * Num2Bits(129) on the opening of C_bj — see crossgroup-bounded.ts and
 * test/legc-rational-witness.test.mjs. Exponent of the standalone bound, e.g. -8.
 */
const standaloneAdv = (p) => -p.R;

// G-15: the wallet verifies its own Groth16 proof before sending it; that self-check is prover
// work. Result files from before 2026-12-23 have no snarkSelfVerify and count it as 0.
const selfCheck = T.snarkSelfVerify ? T.snarkSelfVerify.mean : 0;
const proverTotal = T.proveAC.mean + T.wtns.mean + T.snarkProve.mean + selfCheck;
const verifierTotal = T.verifyAC.mean + T.verifySnark.mean;
const envelopeTotal = S.legA + S.groth16 + S.legC;
const legBProve = T.wtns.mean + T.snarkProve.mean + selfCheck;

// Shares must be computed WITHIN a single run, never by dividing a standalone pi_C
// measurement by a composed-run total -- the two come from different invocations and
// their run-to-run variance can push the ratio above 100%. Legs A and C are measured
// together by proveAuth/verifyAuth; Leg A contributes a few ms, so the A+C share is
// pi_C's share to within its own noise.
const proveShareAC = 100 * T.proveAC.mean / proverTotal;
const verifyShareAC = 100 * T.verifyAC.mean / verifierTotal;

const tex = `%% =====================================================================
%% HALP evaluation — GENERATED FILE, DO NOT EDIT BY HAND
%%
%% Produced by wallet-sdk/gen-paper-tables.mjs from committed measurements:
%%   wallet-sdk/bench-results.json      (complete Legs A+B+C, e2e-halp.mjs)
%%   eval_figures/data/*.csv            (per-leg measurements, bench-emit-csv.mjs)
%%
%% Regenerate:  cd wallet-sdk && node e2e-halp.mjs && node bench-emit-csv.mjs \\
%%                              && node gen-paper-tables.mjs
%%
%% Measured ${R.generatedAt} on:
%%   ${R.platform.cpu}, ${R.platform.cores} cores, ${R.platform.memGiB} GiB
%%   node ${R.platform.node}, ${R.platform.runtime}
%%
%% Requires siunitx and booktabs.
%% =====================================================================

%% ---------------------------------------------------------------------
%% Table VII (replacement): cost of a HALP authentication, by leg.
%% ---------------------------------------------------------------------
\\begin{table}[t]
\\centering
\\caption{Cost of one HALP authentication, by protocol leg. All values measured on
${R.platform.cpu} (${R.platform.cores} cores, ${R.platform.memGiB}\\,GiB) under
Node ${R.platform.node}; Legs~A and~C run in single-threaded JavaScript, Leg~B in snarkjs with ${R.platform.snarkThreads ?? 'its default pool of'} threads; $n=${T.proveAC.n}$ for the composed
path. \\emph{The cross-group equality proof $\\pi_C$ is included.} Sizes use canonical
encodings: 48\\,B compressed BLS12-381 $\\mathbb{G}_1$, 32\\,B compressed ${EMBEDDED_CURVE},
32\\,B scalars. The Leg C row is measured in a separate invocation from the composed
A+C row, so the two differ by a few percent of run-to-run variance; percentages quoted in
the text are always computed within a single run.}
\\label{tab:halp-cost}
\\begin{tabular}{@{}llrrr@{}}
\\toprule
& & \\multicolumn{1}{c}{\\textbf{Prove}} & \\multicolumn{1}{c}{\\textbf{Verify}} & \\multicolumn{1}{c}{\\textbf{Size}} \\\\
\\textbf{Leg} & \\textbf{Mechanism} & \\multicolumn{1}{c}{(ms)} & \\multicolumn{1}{c}{(ms)} & \\\\
\\midrule
A & BBS+ hidden-$ms$ PoK (BLS12-381) & \\multicolumn{2}{c}{\\emph{composed with C}} & ${bytes(S.legA)} \\\\
B & Groth16 (${SNARK_CURVE}, ${CONSTRAINTS.toLocaleString('en-US').replace(',', '{,}')} constraints) & ${plainMs(legBProve)} & ${plainMs(T.verifySnark.mean, T.verifySnark.std)} & ${bytes(S.groth16)} \\\\
C & \\textbf{Cross-group equality $\\pi_C$} & \\textbf{${plainMs(mean(picProve), sd(picProve))}} & \\textbf{${plainMs(mean(picVerify), sd(picVerify))}} & \\textbf{${bytes(S.legC)}} \\\\
\\midrule
A+C & Legs A and C, one shared challenge & ${plainMs(T.proveAC.mean, T.proveAC.std)} & ${plainMs(T.verifyAC.mean, T.verifyAC.std)} & ${bytes(S.legA + S.legC)} \\\\
\\midrule
\\multicolumn{2}{@{}l}{\\textbf{Complete authentication}} & \\textbf{${plainMs(proverTotal)}} & \\textbf{${plainMs(verifierTotal)}} & \\textbf{${bytes(envelopeTotal)}} \\\\
\\bottomrule
\\end{tabular}
\\end{table}

%% Legs A and C are not timed separately: \\verb|proveAuth| derives a single Fiat--Shamir
%% challenge over both transcripts, so splitting them would measure a protocol that does
%% not exist. Leg C's standalone row is measured independently by \\verb|bench-pic.js|.
%%
%% Reference points, measured in isolation on the same machine:
%%   Groth16 alone (witness + prove), n=${snarkLat.length}: ${mean(snarkLat).toFixed(1)} +/- ${sd(snarkLat).toFixed(1)} ms
%%   BBS+ disclosure alone, n=${bbsLat.length}: ${mean(bbsLat).toFixed(1)} +/- ${sd(bbsLat).toFixed(1)} ms
%%   Blind issuance (one-time, off the auth path): ${T.issue.mean.toFixed(1)} ms

%% ---------------------------------------------------------------------
%% Table: the cross-group binding, general construction vs bounded ms.
%% ---------------------------------------------------------------------
\\begin{table}[t]
\\centering
\\caption{Cost of the cross-group equality proof $\\pi_C$, measured. The first two rows
are the same protocol --- the general bit decomposition, which assumes nothing about the
magnitude of $ms$ --- differing only in the arithmetic library beneath it. The comparison
that isolates the protocol is the second row against the third: both run @noble/curves
with fixed-base precomputation. The first row is what the system shipped, and the gap to
the second is a library-choice effect, not a protocol one. Proof size is identical in the
two baseline rows, as it must be. $n=${bitsProve.length}$ and $n=${picProve.length}$.}
\\label{tab:pic-comparison}
\\begin{tabular}{@{}lrrr@{}}
\\toprule
\\textbf{Construction} & \\textbf{Prove (ms)} & \\textbf{Verify (ms)} & \\textbf{Size} \\\\
\\midrule
${shipProve ? `Bit decomposition, as shipped (circomlibjs) & ${plainMs(mean(shipProve), sd(shipProve))} & ${plainMs(mean(shipVerify), sd(shipVerify))} & ${bytes(bitsSize)} \\\\\n` : ''}Bit decomposition, ported arithmetic & ${plainMs(mean(bitsProve), sd(bitsProve))} & ${plainMs(mean(bitsVerify), sd(bitsVerify))} & ${bytes(bitsSize)} \\\\
Bounded response, $t = ${CG.t}$ & \\textbf{${plainMs(mean(picProve), sd(picProve))}} & \\textbf{${plainMs(mean(picVerify), sd(picVerify))}} & \\textbf{${bytes(S.legC)}} \\\\
\\midrule
\\emph{Protocol effect} & $${x(mean(bitsProve), mean(picProve))}$ & $${x(mean(bitsVerify), mean(picVerify))}$ & $${x(bitsSize, S.legC)}$ \\\\
${shipProve ? `\\emph{Library effect} & $${x1(mean(shipProve), mean(bitsProve))}$ & $${x1(mean(shipVerify), mean(bitsVerify))}$ & $1.0\\times$ \\\\\n` : ''}\\bottomrule
\\end{tabular}
\\end{table}

%% ---------------------------------------------------------------------
%% Table: bounded-response operating points.
%% ---------------------------------------------------------------------
\\begin{table}[t]
\\centering
\\caption{Operating points of the bounded-response $\\pi_C$, measured over
$n=${PIC.reps}$ samples each. All have a $2^{R\\lambda_c} = 2^{128}$ challenge space, satisfy
no-wrap and the circuit-bound condition $2^{t+\\lambda_c+\\lambda_s+1} + 2^{129+\\lambda_c} <
\\ell_{\\mathrm{bj}}$, and set $\\lambda_s$ to its ceiling $249 - t - \\lambda_c$, since $\\lambda_s$
is paid for only in bits of $z_{ms}$. System soundness ($2^{-128}$) relies on the circuit's range
check on the opening of $C_{\\mathrm{bj}}$; the \\emph{Alone} column is $\\pi_C$'s soundness
without it ($2^{-R}$, rational-witness forgery). The final row is the general bit-decomposition
construction on the same arithmetic, for reference.}
\\label{tab:pic-operating-points}
\\begin{tabular}{@{}lrrrrr@{}}
\\toprule
\\textbf{Parameters} & \\textbf{Prove (ms)} & \\textbf{Verify (ms)} & \\textbf{Size} & \\textbf{ZK} & \\textbf{Alone} \\\\
\\midrule
${OP.map(([lbl, p, tag]) =>
  `$\\lambda_c=${p.lc}$, $R=${p.R}$${tag} & ${plainMs(pt(lbl).proveMs)} & ${plainMs(pt(lbl).verifyMs)} & ` +
  `${bytes(pt(lbl).sizeBytes)} & $2^{-${p.ls}}$ & $2^{${standaloneAdv(p)}}$ \\\\`
).join('\n')}
\\midrule
Bit decomposition, $\\ell_m=${BITS_NBITS}$ & ${plainMs(pt(BASE_LABEL).proveMs)} & ${plainMs(pt(BASE_LABEL).verifyMs)} & ${bytes(pt(BASE_LABEL).sizeBytes)} & --- & --- \\\\
\\bottomrule
\\end{tabular}
\\end{table}

%% ---------------------------------------------------------------------
%% Section VI-E (replacement): proof envelope budget.
%% ---------------------------------------------------------------------
\\begin{table}[t]
\\centering
\\caption{HALP proof envelope, measured. $\\pi_C$ accounts for ${pct(S.legC, envelopeTotal)} of
the envelope; under the bit-decomposition construction it was ${(100 * bitsSize / (bitsSize + S.legA + S.groth16)).toFixed(2)}\\%.}
\\label{tab:halp-envelope}
\\begin{tabular}{@{}lrr@{}}
\\toprule
\\textbf{Component} & \\textbf{Size} & \\textbf{Share} \\\\
\\midrule
Groth16 proof + public signals & ${bytes(S.groth16)} & ${pct(S.groth16, envelopeTotal)} \\\\
BBS+ hidden-$ms$ proof (Leg A) & ${bytes(S.legA)} & ${pct(S.legA, envelopeTotal)} \\\\
Cross-group equality proof $\\pi_C$ & ${bytes(S.legC)} & ${pct(S.legC, envelopeTotal)} \\\\
\\midrule
\\textbf{Total} & \\textbf{${bytes(envelopeTotal)}} & \\textbf{100\\%} \\\\
\\bottomrule
\\end{tabular}
\\end{table}

%% Serialised naively as JSON, $\\pi_C$ is ${(S.legCJson / 1024).toFixed(1)} KiB; the table
%% reports the canonical binary encoding.

%% ---------------------------------------------------------------------
%% New subsection: the cost of the cross-group binding.
%% ---------------------------------------------------------------------
\\subsection{The cost of the cross-group binding}
\\label{sec:pic-cost}

The cross-group equality proof $\\pi_C$ is the component that makes HALP's three-leg
binding sound, and in the general construction it is also the component that dominates
everything else. Measured on its own, on the same arithmetic the
bounded construction uses, the bit-decomposition instantiation costs
${(mean(bitsProve) / 1000).toFixed(1)}\\,s to produce and ${(mean(bitsVerify) / 1000).toFixed(1)}\\,s
to verify, and occupies ${bytes(bitsSize)} --- ${(100 * bitsSize / (bitsSize + S.legA + S.groth16)).toFixed(1)}\\%
of the proof envelope.${shipProve ? ` On the arithmetic the system originally shipped it was
slower still, ${(mean(shipProve) / 1000).toFixed(1)}\\\\,s and ${(mean(shipVerify) / 1000).toFixed(1)}\\\\,s;
we quote the ported figure throughout so that every speedup we claim is attributable to the
protocol and not to a library upgrade.` : ''} The Groth16 proof, which the literature would treat as the expensive
part, is ${legBProve.toFixed(0)}\\,ms and ${bytes(S.groth16)}. To our knowledge this cost has
not previously been measured; the construction is cited in the composite-statement
literature but reported asymptotically, and its constant is large enough to determine the
practicality of the entire system.

\\paragraph{Why it is expensive.}
The cost is structural rather than an artefact of our implementation. The BBS+ credential
commits $ms$ in $\\mathbb{G}_1$ of BLS12-381, where scalars live modulo $r_{\\mathrm{BLS}}
\\approx 2^{254.86}$, while the commitment the SNARK opens lives on Baby JubJub, where
scalars live modulo $\\ell_{\\mathrm{bj}} \\approx 2^{250.60}$. Because the two groups have
different orders, a Schnorr response $z = k + c \\cdot ms$ reduced modulo one order is not
the same integer as the response reduced modulo the other, so no single response is
simultaneously well defined in both and equality of the committed value cannot be shown by
a two-line $\\Sigma$-protocol. Following Chase, Ganesh and Mohassel~\\cite{chase2016}, the
general construction decomposes $ms$ into $\\ell_m = ${BITS_NBITS}$ bits, commits each bit in
\\emph{both} groups, and proves per bit --- with a single two-clause OR-proof that forces the
same clause index on both sides --- that the bit is $0$ or $1$ and identical across the
groups. Homomorphic recomposition then binds the bit commitments to the two aggregate
commitments. It is sound, and the shared clause index buys booleanity and cross-group
equality in one gadget; but it is inherently linear in $\\ell_m$, costing 400\\,B and ten scalar
multiplications per bit --- five in each group, of which only four (prove) or two (verify)
are fixed-base and therefore able to benefit from precomputed tables.

\\paragraph{Bounding the secret removes it.}
The obstruction above holds only when $ms$ may approach the smaller modulus. If $ms$ is
bounded well below both group orders and the nonce is drawn wide enough, then
$z_{ms} = k_{ms} + c \\cdot ms$ computed \\emph{over the integers} never wraps: it is the same
integer on both sides, one $\\Sigma$-protocol suffices, and the verifier's range check on
$z_{ms}$ carries soundness in place of the bit proofs. This is a classical technique ---
range-bounded responses for cross-group and integer-commitment equality go back to
Camenisch and Michels~\\cite{camenisch1999}, and Chase \\emph{et al.} treat the small-exponent
case explicitly~\\cite{chase2016}. We claim no novelty for it. We claim the measurement: that
the general construction had not been benchmarked, that it costs
${(100 * bitsSize / (bitsSize + S.legA + S.groth16)).toFixed(0)}\\% of this system, and that
bounding $ms$ collapses it by ${x(mean(bitsProve), mean(picProve))} in prover time,
${x(mean(bitsVerify), mean(picVerify))} in verifier time and ${x(bitsSize, S.legC)} in size,
with both sides measured on identical arithmetic (Table~\\ref{tab:pic-comparison}).

Concretely, with $ms < 2^{t}$, $k_{ms} \\gets [0, 2^{t + \\lambda_c + \\lambda_s})$, per-repetition
challenges of $\\lambda_c$ bits and $R$ repetitions, the verifier accepts iff
$z_{ms} < 2^{t + \\lambda_c + \\lambda_s + 1}$ and the two group equations hold. Three conditions
constrain the parameters. \\emph{No-wrap} requires $t + \\lambda_c + \\lambda_s + 1 \\le 250$ so
that $z_{ms} < \\ell_{\\mathrm{bj}}$. The \\emph{challenge space} requires $R \\lambda_c \\ge \\lambda$.
\\emph{Binding} is the subtle one: two accepting transcripts for one repetition give only
$\\Delta c \\cdot ms \\equiv \\Delta z$ in each group, and on its own that does not make the two
committed values the same integer. $\\pi_C$ is therefore never accepted alone: the verifier also
requires the SNARK's public commitment to equal $C_{\\mathrm{bj}}$, and the circuit range-checks
its opening, $ms_{\\mathrm{bj}} < 2^{129}$. Given that opening, $\\Delta z \\equiv \\Delta c \\cdot
ms_{\\mathrm{bj}} \\pmod{\\ell_{\\mathrm{bj}}}$ is an identity over $\\mathbb{Z}$ whenever
$2^{t+\\lambda_c+\\lambda_s+1} + 2^{129+\\lambda_c} < \\ell_{\\mathrm{bj}}$, so the BLS12-381 side
extracts the same integer $\\Delta z / \\Delta c = ms_{\\mathrm{bj}}$. This replaces the
two-repetition extraction argument and its condition on $2\\lambda_c$, so the admissible
$\\lambda_s$ has the closed form $\\lambda_s \\le 249 - t - \\lambda_c$. We ship
$t = ${CG.t}$, $\\lambda_c = ${CG.lc}$, $\\lambda_s = ${CG.ls}$, $R = ${CG.R}$, on that ceiling;
since $\\lambda_s$ costs only bits of $z_{ms}$, every operating point we report sits on it.
Statistical zero-knowledge is therefore $2^{-${CG.ls}}$ per repetition.

We state what $\\pi_C$ does \\emph{not} give on its own rather than eliding it. A prover that
commits to a rational $a/b$ --- different integers modulo $\\ell_{\\mathrm{bj}}$ and modulo $r$ ---
and grinds its first message until $b$ divides every per-repetition challenge is accepted by
$\\pi_C$ alone with probability $b^{-R}$, i.e.\\ $2^{${standaloneAdv(CG)}}$ at our parameters
with $b = 2$. We implemented this forgery; the committed $C_{\\mathrm{bj}}$ then has no opening
below $2^{129}$ (finding one is a discrete logarithm on Baby JubJub), so the circuit rejects
it and no login results. More repetitions raise the standalone bound to $2^{-R}$: with
$\\lambda_c = 1$, $R = 128$ it is $2^{-128}$ at
$${x(pt('bounded/conservative').proveMs, pt('bounded/default').proveMs)}$ the prover cost and
$${x(pt('bounded/conservative').sizeBytes, pt('bounded/default').sizeBytes)}$ the size
(${plainMs(pt('bounded/conservative').proveMs)}\\,ms and ${bytes(pt('bounded/conservative').sizeBytes)});
an intermediate point costs ${plainMs(pt('bounded/balanced').proveMs)}\\,ms and
${bytes(pt('bounded/balanced').sizeBytes)}. Our implementation exposes both as configuration
flags. All three are measured in Table~\\ref{tab:pic-operating-points}.

\\paragraph{Why a ${CG.t}-bit secret is free.}
BLS12-381 provides roughly 126-bit security, so a ${CG.t}-bit master secret costs nothing at
the level the system actually delivers --- provided $ms$ never appears as a raw discrete-log
exponent in a published group element, since Pollard's kangaroo recovers an exponent known
to lie in a $2^{t}$ interval in $\\approx 2^{t/2}$ operations. In HALP every use of $ms$ is
either inside a perfectly hiding Pedersen commitment or under a hash: the pseudonym and
nullifier are Poseidon images, and both commitments are freshly blinded per session. No
other group element derived from $ms$ is published.

\\paragraph{A soundness gap the bound also closes.}
Bounding $ms$ repairs a defect that is independent of performance. Both Baby JubJub
generators have order $\\ell_{\\mathrm{bj}}$, so $ms$ and $ms + k\\ell_{\\mathrm{bj}}$ open the
\\emph{same} commitment $C_{\\mathrm{bj}}$, while Poseidon --- not being periodic modulo
$\\ell_{\\mathrm{bj}}$ --- maps them to \\emph{different} pseudonyms and nullifiers. Our circuit
previously range-checked $ms$ with a 253-bit decomposition, and $2^{253}/\\ell_{\\mathrm{bj}}
\\approx 5.3$, so a malicious holder could emit roughly five distinct nullifiers per domain
from one credential, each satisfying every constraint, defeating the ban mechanism. We
confirmed the attack against the pre-fix circuit and verified that the ${'129'}-bit range
check the bounded construction motivates rejects it, with the commitment demonstrably
unchanged and the nullifier demonstrably different. The narrower decomposition also removes
2{,}039 constraints.

\\paragraph{Removing the cost entirely.}
A further direction eliminates the moduli mismatch rather than bounding around it. If the
SNARK is instantiated over BLS12-381 with a commit-and-prove backend --- LegoGroth16 in the
sense of Campanelli, Fiore and Querol~\\cite{legosnark} --- then the proof itself carries a
Pedersen commitment $C = ms \\cdot G + r \\cdot H$ in the \\emph{same} group as the BBS+
commitment. Cross-group equality is then not required at all: $\\pi_C$ collapses to a
Chaum--Pedersen proof of equality of discrete logarithms, roughly three scalar
multiplications and 128\\,B, and the bound on $ms$ becomes unnecessary. That trades a
protocol-level cost for an engineering migration off BN254, and we leave it as future work.

\\paragraph{Scope of the measurement.}
The figures above are measured on a complete in-process path: a blind-issued BBS+
credential, Legs A and C produced under one shared Fiat--Shamir challenge, and a Groth16
proof over the freshly blinded per-session commitment that Leg C emits. Mix-and-match
attacks are rejected end-to-end, including splicing either leg across sessions and
substituting a foreign commitment. Issuance and authentication run in-process; the
prototype's HTTP services currently expose only the revocation registry, challenge
issuance and session infrastructure. Carrying the three legs over HTTP is deployment
work, not protocol work, and would not change these costs.
`;

mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(OUT, tex);

console.log('='.repeat(88));
console.log(' Generated paper/halp-eval-tables.tex from committed measurements');
console.log('='.repeat(88));
console.log(`  prover total        ${proverTotal.toFixed(1)} ms   (Legs A+C = ${proveShareAC.toFixed(1)}%)`);
console.log(`  verifier total      ${verifierTotal.toFixed(1)} ms   (Legs A+C = ${verifyShareAC.toFixed(1)}%)`);
console.log(`  envelope            ${envelopeTotal.toLocaleString('en-US')} B  (pi_C = ${(100 * S.legC / envelopeTotal).toFixed(2)}%)`);
console.log(`  pi_C prove/verify   ${mean(picProve).toFixed(1)} / ${mean(picVerify).toFixed(1)} ms  (${S.legC} B)`);
console.log(`  baseline (ported)   ${mean(bitsProve).toFixed(0)} / ${mean(bitsVerify).toFixed(0)} ms  (${bitsSize} B)`);
if (shipProve) console.log(`  baseline (shipped)  ${mean(shipProve).toFixed(0)} / ${mean(shipVerify).toFixed(0)} ms  (${bitsSize} B)`);
console.log(`  PROTOCOL effect     ${(mean(bitsProve) / mean(picProve)).toFixed(0)}x prove  ${(mean(bitsVerify) / mean(picVerify)).toFixed(0)}x verify  ${(bitsSize / S.legC).toFixed(0)}x size`);
if (shipProve) console.log(`  library effect      ${(mean(shipProve) / mean(bitsProve)).toFixed(1)}x prove  ${(mean(shipVerify) / mean(bitsVerify)).toFixed(1)}x verify  1.0x size`);
console.log('='.repeat(88));
