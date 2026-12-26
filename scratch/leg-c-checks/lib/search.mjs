// Check 2: search outgoing data for the secret ms. Returns hit labels, NEVER the secret or a pattern.
//
// A haystack is [label, value] where value is an object (searched as its JSON text and the UTF-8
// bytes of that text), a string, or a Uint8Array (searched as raw bytes and as latin1 text).
import { Q, bbs, jj, G1 } from './common.mjs';

const be = (x, n) => Buffer.from(x.toString(16).padStart(2 * n, '0'), 'hex');
const le = (x, n) => Buffer.from(be(x, n)).reverse();
const minLen = (x) => Math.max(1, Math.ceil(x.toString(16).length / 2));

/**
 * Every encoding of ms we search for. text: [name, string, caseInsensitive]; bytes: [name, Buffer].
 * Exported for the positive controls only (which inject each pattern on purpose); never print it.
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
    ['ms·G1', G1.BASE.multiply(ms).toHex(true)],
    ['ms·h1 (BBS+ generator of message 0)', bbs.getGenerators(1)[1].multiply(ms).toHex(true)],
    ['ms·G_J (Jubjub)', Buffer.from(jj.pack(jj.mul(jj.G_J, ms))).toString('hex')],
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
