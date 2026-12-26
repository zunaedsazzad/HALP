// Search a set of outgoing messages for the secret ms in every encoding we could think of.
// Returns a list of hit descriptions (never the secret itself).
import { Q, bbs, jj, G1 } from './common.mjs';
const hexBE = (x, n) => x.toString(16).padStart(2 * n, '0');
const hexLE = (x, n) => Buffer.from(hexBE(x, n), 'hex').reverse().toString('hex');
const b64 = (h) => Buffer.from(h, 'hex').toString('base64').replace(/=+$/, '');
const ser = (o) => JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v)).toLowerCase();

/** `extraTags`: [name, hexString] public-key-derived tags such as ms·IC_ms that must not appear either. */
export function searchSecret(messages, ms, extraTags = []) {
  const neg = (Q - ms) % Q;
  const sig = (x) => x.toString(16); // significant hex digits only (≥ 32 for a 128-bit ms)
  const pats = [
    ['decimal', ms.toString()],
    ['hex (significant digits)', sig(ms)],
    ['hex BE 32 B', hexBE(ms, 32)],
    ['hex LE 32 B', hexLE(ms, 32)],
    ['hex LE 16 B', ms < 1n << 128n ? hexLE(ms, 16) : null],
    ['base64 BE 32 B', b64(hexBE(ms, 32))],
    ['base64 BE 16 B', ms < 1n << 128n ? b64(hexBE(ms, 16)) : null],
    ['−ms mod q hex', hexBE(neg, 32)],
    ['ms·h1 (BBS generator)', bbs.getGenerators(1)[1].multiply(ms).toHex(true)],
    ['ms·G_J (Jubjub)', Buffer.from(jj.pack(jj.mul(jj.G_J, ms))).toString('hex')],
    ['ms·G1', G1.BASE.multiply(ms).toHex(true)],
    ...extraTags,
  ].filter(([, p]) => p && p.length >= 16);
  const hits = [];
  messages.forEach((m, i) => {
    const s = ser(m);
    for (const [name, p] of pats) if (s.includes(p.toLowerCase())) hits.push(`message ${i}: ${name}`);
  });
  return hits;
}
