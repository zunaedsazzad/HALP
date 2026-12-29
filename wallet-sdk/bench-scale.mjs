/**
 * bench-scale.mjs — how one HALP login scales with the credential (A1, since 2026-12-26).
 *
 * e2e-halp.mjs measures one fixed credential (10 signed messages, 1 shown). This script varies the
 * credential and measures the complete login each time, with the real wallet and website code:
 *
 *   sweep "messages"   L signed messages (ms included), 1 shown:  L = 8, 10, 16, 32, 64, 128
 *   sweep "shown"      L = 32, r messages shown:                   r = 1, 2, 4, 8, 16, 24, 31
 *
 * Per point: blind issuance (issue), proveAuth (prove, wall clock, with its parts), parseAuthPackage
 * (parse), verifyLogin (verify, wall clock, with its parts), binary and JSON login size. Plus the
 * sizes of the files a wallet and a website must hold (proving key, wasm, verification key).
 *
 * Run:  cd wallet-sdk && npm run build && node bench-scale.mjs
 *       taskset -c 2 node --import ./bench-single-thread.mjs bench-scale.mjs    # one core
 *       REPS=5 node bench-scale.mjs                                            # quick look
 * Out:  bench-scale.json in BENCH_OUT_DIR (default: wallet-sdk/)
 *
 * Nothing here prints a secret.
 */
import { writeFileSync, statSync } from 'fs';
import { resolve } from 'path';
import { cpus, totalmem, loadavg } from 'os';
import {
  ao, bi, bbs, PoseidonHash, FieldOperations, PATHS, PIN_D1, readJson, sampleVC, loginInput, expectation, openWallet, verifierKey,
} from './test/lib/a1-fixtures.mjs';

const REPS = Number(process.env.REPS || 10);
const WARMUP = 1;
const OUT_FILE = resolve(process.env.BENCH_OUT_DIR || '.', 'bench-scale.json');
// credentialToMessages: @context, id, type, issuer, validFrom, subject id = 6 messages, then one per claim; plus ms.
const FIXED = 7;
const MESSAGES = (process.env.MESSAGES || '8,10,16,32,64,128').split(',').map(Number);
const SHOWN_L = Number(process.env.SHOWN_L || 32);
const SHOWN = (process.env.SHOWN || '1,2,4,8,16,24,31').split(',').map(Number);

function stats(a) {
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.max(0, Math.ceil(p * s.length) - 1))];
  const median = s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
  const mean = a.reduce((p, c) => p + c, 0) / a.length;
  const std = Math.sqrt(a.reduce((p, c) => p + (c - mean) ** 2, 0) / Math.max(1, a.length - 1));
  return { n: a.length, median, p05: q(0.05), p95: q(0.95), mean, std, raw: a };
}

/** A blind-issued credential with L signed messages (ms included). Returns the issuance time too. */
function issueL(L, issuer) {
  if (L < FIXED + 1) throw new Error(`L must be at least ${FIXED + 1}`);
  const subject = { id: 'nym:x' };
  for (let i = 0; i < L - FIXED; i++) subject[`claim${String(i).padStart(3, '0')}`] = `value-${i}`;
  const cred = sampleVC(subject);
  const ms = FieldOperations.randomMasterSecret();
  const t0 = performance.now();
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(issuer.skHex, msg, cred);
  const sigStored = bi.holderUnblind(issuer.pkHex, partial, sPrimeHex, ms, cred);
  const tIssue = performance.now() - t0;
  if (!bi.verifyCredentialSig(issuer.pkHex, sigStored, ms, cred)) throw new Error('issuance failed');
  const scalars = bi.fullScalars(ms, cred);
  if (scalars.length !== L) throw new Error(`expected ${L} messages, got ${scalars.length}`);
  return { X: { ms, issuerPk: bbs.ser.g2FromHex(issuer.pkHex), sig: bi.deserializeSig(sigStored), scalars }, tIssue };
}

async function point(L, shown, wallet, key, dh) {
  const issuer = bi.issuerKeyGen();
  const revealedIdx = Array.from({ length: shown }, (_, i) => i + 1);
  const acc = { issue: [], prove: [], proveLegs: [], wtns: [], snarkProve: [], snarkSelfVerify: [], parse: [], verify: [], verifyLegs: [], verifySnark: [] };
  let sizes;
  for (let i = 0; i < REPS + WARMUP; i++) {
    const { X, tIssue } = issueL(L, issuer);
    const input = loginInput(X, dh, { revealedIdx });
    const pt = {};
    let t0 = performance.now();
    const pkg = await ao.proveAuth(input, wallet, pt);
    const tProve = performance.now() - t0;
    const wireJson = JSON.stringify(ao.toWire(pkg));
    t0 = performance.now();
    const parsed = ao.parseAuthPackage(JSON.parse(wireJson));
    const tParse = performance.now() - t0;
    const vt = {};
    t0 = performance.now();
    const vr = await ao.verifyLogin(X.issuerPk, parsed, expectation(input), key, vt);
    const tVerify = performance.now() - t0;
    if (!vr.ok) throw new Error(`verifyLogin failed at L=${L}, shown=${shown}: ${vr.reason}`);
    const b = ao.binarySize(JSON.parse(wireJson));
    sizes = { legA: b.legA, groth16: b.groth16, link: b.link, publics: b.publics, binaryTotal: b.total, wireJson: Buffer.byteLength(wireJson) };
    if (i < WARMUP) continue;
    acc.issue.push(tIssue); acc.prove.push(tProve); acc.proveLegs.push(pt.legs); acc.wtns.push(pt.witness);
    acc.snarkProve.push(pt.groth16); acc.snarkSelfVerify.push(pt.selfCheck); acc.parse.push(tParse);
    acc.verify.push(tVerify); acc.verifyLegs.push(vt.legs); acc.verifySnark.push(vt.groth16);
  }
  const S = Object.fromEntries(Object.entries(acc).map(([k, v]) => [k, stats(v)]));
  console.log(`  L=${String(L).padStart(3)} shown=${String(shown).padStart(2)}  issue ${S.issue.median.toFixed(1).padStart(6)} ms  prove ${S.prove.median.toFixed(1).padStart(7)} ms  verify ${S.verify.median.toFixed(1).padStart(6)} ms  ${String(sizes.binaryTotal).padStart(5)} B`);
  return { L, shown, hidden: L - shown, timings_ms: S, sizes_bytes: sizes };
}

async function main() {
  console.log('='.repeat(100));
  console.log(' HALP (A1) — SCALING WITH THE CREDENTIAL');
  console.log(` node ${process.version} · ${cpus()[0].model.trim()} · ${cpus().length} cores · REPS=${REPS} after ${WARMUP} warm-up`);
  console.log('='.repeat(100));
  await PoseidonHash.init();
  const dh = await PoseidonHash.domainHashAsync('relying-party.example.com');
  const wallet = await openWallet();
  const key = verifierKey();

  console.log('\n sweep "messages" (1 shown)');
  const messages = [];
  for (const L of MESSAGES) messages.push(await point(L, 1, wallet, key, dh));
  console.log(`\n sweep "shown" (L = ${SHOWN_L})`);
  const shown = [];
  for (const r of SHOWN) shown.push(await point(SHOWN_L, r, wallet, key, dh));

  const fileBytes = (p) => statSync(p).size;
  const artifacts = {
    provingKey_zkey: fileBytes(PATHS.zkey), witnessWasm: fileBytes(PATHS.wasm), r1cs: fileBytes(PATHS.r1cs),
    verificationKey: fileBytes(PATHS.vk), verificationKeyWithDelta1: fileBytes(PATHS.vkD1),
  };
  const vk = readJson(PATHS.vk);
  const snarkThreads = globalThis.curve_bls12381?.tm?.concurrency ?? null;
  writeFileSync(OUT_FILE, JSON.stringify({
    generatedAt: new Date().toISOString(),
    platform: { node: process.version, cpu: cpus()[0].model.trim(), cores: cpus().length, memGiB: +(totalmem() / 2 ** 30).toFixed(1), loadavgAtEnd: loadavg(), snarkThreads, peakRssMiB: +(process.resourceUsage().maxRSS / 1024).toFixed(1) },
    config: { design: 'A1', reps: REPS, warmup: WARMUP, messages: MESSAGES, shownL: SHOWN_L, shown: SHOWN, nPublic: vk.nPublic, curve: vk.curve, vkSha256D1: PIN_D1 },
    artifacts_bytes: artifacts,
    sweeps: { messages, shown },
    note: 'Each repetition uses a new blind-issued credential and a new full-size ms. prove and verify are wall clock of proveAuth / verifyLogin; parse is separate. peakRssMiB is the whole process.',
  }, null, 2));
  console.log(`\n  artifacts: zkey ${artifacts.provingKey_zkey} B, wasm ${artifacts.witnessWasm} B, vk+δ1 ${artifacts.verificationKeyWithDelta1} B`);
  console.log(`  → ${OUT_FILE} written`);
}

main().then(() => process.exit(0)).catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
