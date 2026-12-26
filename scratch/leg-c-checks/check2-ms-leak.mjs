// Check 2: does ms stay in the wallet? snarkjs puts ms into publicSignals (it is a public input of
// the A1 circuit). This test searches everything that leaves the wallet or is written anywhere for ms
// in hex, decimal, base64 and raw bytes, big- and little-endian (lib/search.mjs), and shows that the
// search fails (finds ms) when ms is put in on purpose, one encoding at a time.
// Prints only names, counts and booleans. Run from wallet-sdk/:
//   node ../scratch/leg-c-checks/check2-ms-leak.mjs
import { writeFileSync } from 'fs';
import { resolve } from 'path';
import { HERE, snarkjs, bbs, vkpin, PoseidonHash, Q, issue, initPoseidon, newContext, mem } from './lib/common.mjs';
import { openA1Prover, proveA1, verifyA1, encodeLoginBinary, loginRequestBody, mul } from './lib/a1.mjs';
import { searchMs, msPatterns } from './lib/search.mjs';
import { capture } from './lib/capture.mjs';

const { domainHash } = await initPoseidon();
const env = await openA1Prover();
const curve = await snarkjs.curves.getCurveFromName('bls12381');
const results = [];
const rec = (name, pass, detail = '') => { results.push({ name, pass, detail }); console.log(`  ${pass ? '✓' : '✗'} ${name}${detail ? '  — ' + detail : ''}`); };
const tags = (c) => [['ms·IC_ms (D without its blinding)', mul(env.key.ICms, c.ms).toHex(true)]];

function inputFor(c0, dh) {
  const sessionNonce = bbs.randScalar() % Q, ctx = newContext();
  return { ctx, pk: c0.pk, sig: c0.sig, ms: c0.ms, scalars: c0.scalars, revealedIdx: [1], domainHash: dh, sessionNonce,
    pseudonym: PoseidonHash.hash3(c0.ms, sessionNonce, dh), nullifier: PoseidonHash.deriveNullifier(c0.ms, dh) };
}

/** One login, wallet + verifier, with all console/stdout/stderr output captured. */
async function login(c0, domain) {
  const dh = await PoseidonHash.domainHashAsync(domain);
  const i = inputFor(c0, dh);
  const cap = await capture(async () => {
    const out = await proveA1(env, i);
    const r = await verifyA1(c0.pk, out.wire, { ...i.ctx, domainHash: dh }, env.key, curve);
    return { out, r };
  });
  if (cap.error || !cap.result.r.ok) throw new Error('honest login failed');
  const { out } = cap.result;
  return { wire: out.wire, out, logs: cap.text, body: loginRequestBody(out.wire), bin: encodeLoginBinary(out.wire) };
}

console.log('\n=== what leaves the wallet in honest logins ===');
const X = issue(), Y = issue(), W = issue(255); // W: full-width ms (A1 allows it)
const lx1 = await login(X, 'bank.example'), lx2 = await login(X, 'shop.example'), ly = await login(Y, 'bank.example'), lw = await login(W, 'bank.example');
const hay = (l, tag) => [
  [`${tag} HTTP body (JSON text and its UTF-8 bytes)`, l.body],
  [`${tag} binary encoding`, l.bin],
  [`${tag} everything printed by wallet+verifier`, l.logs],
  [`${tag} object proveA1 returns`, l.out],
];
const P = msPatterns(X.ms, tags(X));
rec(`search covers ${P.text.length} text and ${P.bytes.length} byte encodings of ms (dec, hex, base64/url, BE+LE at 32 B, 16 B and minimal length; ms·G1, ms·h1, ms·G_J, ms·IC_ms)`, P.text.length >= 20 && P.bytes.length >= 8);
for (const [c, ls, tag] of [[X, [lx1, lx2], 'X'], [Y, [ly], 'Y'], [W, [lw], 'W (255-bit ms)']]) {
  const hits = searchMs(ls.flatMap((l, k) => hay(l, `${tag} login ${k + 1}`)), c.ms, tags(c));
  rec(`no encoding of ${tag}'s ms in its logins' body, bytes, output or return value`, hits.length === 0, hits.join('; ') || `${ls.length * 4} haystacks clean`);
}
{
  const hits = searchMs([...hay(lx1, 'X1'), ...hay(lx2, 'X2'), ...hay(lw, 'W')], Y.ms, tags(Y));
  rec("cross-check: Y's ms is not in X's or W's logins", hits.length === 0, hits.join('; ') || 'clean');
}
{
  const eq = Object.keys(lx1.wire).filter((k) => JSON.stringify(lx1.wire[k]) === JSON.stringify(lx2.wire[k]));
  rec('only fixed or revealed fields repeat across one holder\'s logins at two domains', eq.every((k) => ['v', 'purpose', 'revealedScalars'].includes(k)), eq.join(', '));
}
rec('the HTTP body has no proof/publicSignals fields (verifier rebuilds the public inputs itself)', !('publicSignals' in lx1.body) && !('publicSignals' in lx1.wire) && !('proof' in lx1.body));

console.log('\n=== error paths ===');
{
  // wallet: witness fails (P inconsistent). circom's runtime prints "ERROR: 4 …" and throws.
  const i = inputFor(X, domainHash);
  const cap = await capture(() => proveA1(env, i, { circuit: { pseudonym: (i.pseudonym + 1n) % Q } }));
  const hits = searchMs([['witness failure output + error message + stack', cap.text]], X.ms, tags(X));
  rec('failed witness (circom Assert Failed): error and output carry no ms', !!cap.error && hits.length === 0, `${cap.error ? 'threw' : 'did not throw'}; ${hits.join('; ') || 'clean'}`);
}
{
  // wallet: the self-check refuses a tampered proving key (G-15). The proof and publicSignals exist
  // inside prove() at that moment; the error must not carry them.
  const sec = zkeySection(env.zkey.data, 8);
  const tag = { type: 'mem', data: new Uint8Array(env.zkey.data) };
  tag.data.copyWithin(sec.off + 4 * 96, sec.off + 5 * 96, sec.off + 6 * 96);
  const cap = await capture(async () => proveA1({ ...env, prover: await vkpin.openPinnedProver(tag, vkpin.vkHash(env.key.vk)) }, inputFor(X, domainHash)));
  const hits = searchMs([['self-check refusal output + error', cap.text]], X.ms, tags(X));
  rec('self-check refusal (VkPinError): error and output carry no ms', cap.error instanceof vkpin.VkPinError && hits.length === 0, hits.join('; ') || 'clean');
}
{
  // verifier: rejections return a reason string only.
  const texts = [];
  for (const w of [{ ...lx1.wire, nullifier: lx2.wire.nullifier }, { ...lx1.wire, D: ly.wire.D }, { ...lx1.wire, Cp: lx2.wire.Cp }, { ...lx1.wire, zv: 'zz' }]) {
    const cap = await capture(() => verifyA1(X.pk, w, { challengeId: lx1.wire.challengeId, challenge: '0'.repeat(64), purpose: 'login', domainHash }, env.key, curve));
    texts.push(cap.text + JSON.stringify(cap.result ?? {}));
  }
  const hits = searchMs([['verifier rejections (output + returned reasons)', texts.join('\n')]], X.ms, tags(X));
  rec('verifier rejections carry no ms', hits.length === 0, hits.join('; ') || 'clean');
}
{
  // snarkjs "debug mode": prove and verify with a logger at every level, on a proof whose
  // publicSignals hold ms, and a verify that FAILS (so the error branch runs too).
  const i = inputFor(X, domainHash);
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: i.pseudonym.toString(), nullifier: i.nullifier.toString(), challenge: '7', domainHash: domainHash.toString(), sessionNonce: i.sessionNonce.toString(), masterSecret: X.ms.toString() }, env.wasm, w);
  let lines = '';
  const logger = Object.fromEntries(['debug', 'info', 'warn', 'error', 'log'].map((l) => [l, (...a) => { lines += a.map(String).join(' ') + '\n'; }]));
  const cap = await capture(async () => {
    const { proof, publicSignals } = await snarkjs.groth16.prove(env.zkey, w, logger);
    const ok = await snarkjs.groth16.verify(env.key.vk, publicSignals, proof, logger);
    const bad = await snarkjs.groth16.verify(env.key.vk, publicSignals.map((x, k) => (k === 0 ? (BigInt(x) + 1n).toString() : x)), proof, logger);
    return { ok, bad, hasMs: publicSignals[5] === X.ms.toString() };
  });
  const hits = searchMs([['snarkjs logger lines', lines], ['snarkjs console output', cap.text]], X.ms, tags(X));
  rec('snarkjs with a logger (debug mode), passing and failing verify: no ms logged', cap.result?.ok === true && cap.result?.bad === false && hits.length === 0, `${lines.split('\n').length - 1} logger lines; ${hits.join('; ') || 'clean'}`);
  rec('control: snarkjs publicSignals DOES hold ms (index 5) inside the wallet', cap.result?.hasMs === true);
}

console.log('\n=== positive controls: the search fails when ms is put in on purpose ===');
{
  const ps = await (async () => { const i = inputFor(X, domainHash); const w = { type: 'mem' }; await snarkjs.wtns.calculate({ pseudonym: i.pseudonym.toString(), nullifier: i.nullifier.toString(), challenge: '1', domainHash: domainHash.toString(), sessionNonce: i.sessionNonce.toString(), masterSecret: X.ms.toString() }, env.wasm, w); return (await snarkjs.groth16.prove(env.zkey, w)).publicSignals; })();
  const hits = searchMs([['body with snarkjs publicSignals added', { ...lx1.body, publicSignals: ps }]], X.ms);
  rec('a body that also carries snarkjs publicSignals is caught', hits.length > 0, `${hits.length} hits, e.g. ${hits[0]}`);
}
{
  let missed = [];
  for (const [n, p] of P.text) {
    const found = searchMs([['inject', { ...lx1.body, extra: p }]], X.ms, tags(X)).some((h) => h.endsWith(`: ${n}`));
    if (!found) missed.push(n);
  }
  rec(`each of the ${P.text.length} text encodings, injected alone into the JSON body, is caught`, missed.length === 0, missed.join(', ') || 'all caught');
  missed = [];
  for (const [n, b] of P.bytes) {
    const injected = new Uint8Array(lx1.bin.length + b.length); injected.set(lx1.bin); injected.set(b, lx1.bin.length);
    if (!searchMs([['inject', injected]], X.ms, tags(X)).some((h) => h.endsWith(`: ${n}`))) missed.push(n);
  }
  rec(`each of the ${P.bytes.length} byte encodings, appended alone to the binary login, is caught`, missed.length === 0, missed.join(', ') || 'all caught');
  // a byte encoding overwriting a field in the middle of the binary message
  const mid = new Uint8Array(lx1.bin); mid.set(P.bytes.find(([n]) => n === 'bytes little-endian 32 B')[1], 100);
  rec('little-endian 32 B ms written over bytes 100..131 of the binary login is caught', searchMs([['inject', mid]], X.ms).some((h) => h.includes('little-endian 32 B')));
}
{
  const c1 = await capture(() => { console.log('debug', X.ms); });
  const c2 = await capture(() => { throw new Error('bad input ' + X.ms.toString(16)); });
  rec('ms printed by console.log inside capture() is caught', searchMs([['log', c1.text]], X.ms).length > 0);
  rec('ms in an error message inside capture() is caught', searchMs([['err', c2.text]], X.ms).length > 0);
}

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
const outText = JSON.stringify({ at: new Date().toISOString(), results }, null, 1);
// storage: the only thing this check writes. It must not contain any holder's ms either.
const stored = [X, Y, W].flatMap((c) => searchMs([['results file', outText]], c.ms));
if (stored.length) { console.log('  ✗ results file would contain ms; not written'); process.exit(1); }
writeFileSync(resolve(HERE, 'results/check2-ms-leak.json'), outText);
console.log('  ✓ results file searched for all three secrets before writing: clean');
process.exit(failed.length ? 1 : 0);

function zkeySection(data, type) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let o = 12;
  for (let i = 0, n = dv.getUint32(8, true); i < n; i++) {
    const t = dv.getUint32(o, true), size = Number(dv.getBigUint64(o + 4, true));
    if (t === type) return { off: o + 12, size };
    o += 12 + size;
  }
  throw new Error('no section');
}
