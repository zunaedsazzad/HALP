// Search data that leaves the wallet (or is printed, thrown or stored) for the master secret ms.
// Ported from scratch/leg-c-checks/lib/search.mjs and capture.mjs (check 2, 2026-12-26).
//
// A haystack is [label, value] where value is an object (searched as its JSON text and the UTF-8
// bytes of that text), a string, or a Uint8Array (searched as raw bytes and as latin1 text).
// searchMs returns hit LABELS only ("<haystack>: <pattern name>"), never the secret or a pattern.
import { createRequire } from 'module';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const require = createRequire(resolve(SDK, 'package.json'));
const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
const { bls12_381 } = require('@noble/curves/bls12-381.js');
const { jubjub } = require('@noble/curves/misc.js');
const Q = bls12_381.fields.Fr.ORDER;
const G1 = bls12_381.G1.Point;
// The Jubjub generator G_J of the retired Leg C (GroupHash("G", "HALP_PC_")): ms·G_J was the
// static tag C_bj − r·H_J. Nothing uses Jubjub since A1, but searching for it costs nothing.
const G_J = jubjub.Point.fromAffine({
  x: 47129452321676890884166195660743329439780233072997490236376334856986402939257n,
  y: 46239393566321487931055422701610930696119456803447433319924633562518545994245n,
});
const L_J = jubjub.Point.Fn.ORDER;

const be = (x, n) => Buffer.from(x.toString(16).padStart(2 * n, '0'), 'hex');
const le = (x, n) => Buffer.from(be(x, n)).reverse();
const minLen = (x) => Math.max(1, Math.ceil(x.toString(16).length / 2));
const mulNz = (P, k) => (k === 0n ? P.constructor.ZERO : P.multiply(k));

/**
 * Every encoding of ms searched for. text: [name, string, caseInsensitive]; bytes: [name, Buffer].
 * `extraTags` = [[name, hex]] (e.g. ms·IC_ms). Exported for the positive controls only (which inject
 * each pattern on purpose); never print it.
 */
export function msPatterns(ms, extraTags = []) {
  const raw = [
    ['bytes big-endian 32 B', be(ms, 32)],
    ['bytes little-endian 32 B', le(ms, 32)],
    ['bytes big-endian minimal length', be(ms, minLen(ms))],
    ['bytes little-endian minimal length', le(ms, minLen(ms))],
  ];
  if (ms < 1n << 128n) raw.push(['bytes big-endian 16 B', be(ms, 16)], ['bytes little-endian 16 B', le(ms, 16)]);
  const text = [
    ['decimal', ms.toString(), false],
    ['decimal of the little-endian reading', BigInt('0x' + le(ms, 32).toString('hex')).toString(), false],
    ['hex, no padding', ms.toString(16), true],
    ['hex of −ms mod q (32 B)', ((Q - ms) % Q).toString(16).padStart(64, '0'), true],
  ];
  for (const [n, b] of raw) {
    text.push([`hex of ${n}`, b.toString('hex'), true]);
    text.push([`base64 of ${n}`, b.toString('base64').replace(/=+$/, ''), false]);
    text.push([`base64url of ${n}`, b.toString('base64url'), false]);
  }
  const tags = [
    ['ms·G1', mulNz(G1.BASE, ms % Q).toHex(true)],
    ['ms·h1 (BBS+ generator of message 0)', mulNz(bbs.getGenerators(1)[1], ms % Q).toHex(true)],
    ['ms·G_J (Jubjub, the retired Leg C tag)', Buffer.from(mulNz(G_J, ms % L_J).toBytes()).toString('hex')],
    ...extraTags,
  ];
  for (const [n, h] of tags) { text.push([`${n}, hex`, h, true]); raw.push([`${n}, bytes`, Buffer.from(h, 'hex')]); }
  return { text: text.filter(([, p]) => p.length >= 16), bytes: raw.filter(([, b]) => b.length >= 8) };
}

const asJson = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v));

/** Search every haystack for every pattern. Returns ["<label>: <pattern name>", ...]. */
export function searchMs(haystacks, ms, extraTags = []) {
  const P = msPatterns(ms, extraTags);
  const hits = [];
  for (const [label, h] of haystacks) {
    let str, bytes;
    if (h instanceof Uint8Array) { bytes = Buffer.from(h); str = bytes.toString('latin1'); }
    else { str = typeof h === 'string' ? h : asJson(h); bytes = Buffer.from(str, 'utf8'); }
    const low = str.toLowerCase();
    for (const [n, p, ci] of P.text) if (ci ? low.includes(p.toLowerCase()) : str.includes(p)) hits.push(`${label}: ${n}`);
    for (const [n, b] of P.bytes) if (bytes.indexOf(b) >= 0) hits.push(`${label}: ${n}`);
  }
  return hits;
}

// Run fn while capturing everything written to console.* and process.stdout/stderr (nothing is
// printed). Returns { result, error, text }: text = all captured output plus the error's message and
// stack, for the ms search. Never prints the captured text itself.
const fmt = (a) => a.map((x) => (typeof x === 'string' ? x : (() => { try { return asJson(x); } catch { return String(x); } })())).join(' ');
export async function capture(fn) {
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug, out: process.stdout.write, err: process.stderr.write };
  let text = '';
  const sink = (...a) => { text += fmt(a) + '\n'; };
  console.log = console.info = console.warn = console.error = console.debug = sink;
  process.stdout.write = (c) => { text += String(c); return true; };
  process.stderr.write = (c) => { text += String(c); return true; };
  let result, error;
  try { result = await fn(); } catch (e) { error = e; text += `\n[error] ${e?.message ?? e}\n${e?.stack ?? ''}`; }
  finally {
    console.log = saved.log; console.info = saved.info; console.warn = saved.warn; console.error = saved.error; console.debug = saved.debug;
    process.stdout.write = saved.out; process.stderr.write = saved.err;
  }
  return { result, error, text };
}
