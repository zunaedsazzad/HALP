// Known answers of the PERMANENT ID, computed with the code of a1-migration (bb3063f) before any
// daily-ID change. Test constants only (no holder's secret). Run from wallet-sdk/.
import { createRequire } from 'module';
import { resolve } from 'path';
const require = createRequire(resolve(process.cwd(), 'package.json'));
const { PoseidonHash } = require(resolve(process.cwd(), 'dist/poseidon-hash.js'));
const { createHash } = require('crypto');
const Q = require(resolve(process.cwd(), 'dist/crypto-utils.js')).FieldOperations.FIELD_MODULUS;
const h = (x) => x.toString(16).padStart(64, '0');
const testMs = (l) => BigInt('0x' + createHash('sha512').update('HALP daily-ids KAT ' + l).digest('hex')) % Q; // public test constants
const l63 = 'a'.repeat(63);
const domains = ['bank.example', 'localhost', '[::1]', 'xn--bcher-kva.example', 'a'.repeat(31 - 8) + '.example', 'news-and-articles-for-everyone.example',
  't'.repeat(60) + '.example', 'z'.repeat(63) + '.' + 't'.repeat(21) + '.example', 'z'.repeat(63) + '.' + 't'.repeat(22) + '.example', [l63, l63, l63, 'a'.repeat(61)].join('.')];
const out = [];
for (const [k, d] of domains.entries()) {
  const ms = k === 1 ? 5n : testMs(k);
  const dh = PoseidonHash.domainHash(d);
  out.push({ ms: h(ms), domain: d, bytes: d.length, domainHash: h(dh), nf: h(PoseidonHash.deriveNullifier(ms, dh)) });
}
console.log(JSON.stringify(out, null, 1));
