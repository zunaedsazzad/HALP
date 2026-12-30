// node js-vectors.mjs <out dir> [n]
// Test vectors from the product's JavaScript: P and Nf by wallet-sdk's PoseidonHash, the whole witness by snarkjs and the
// published halp-auth.wasm. One .wtns file for each case; the public inputs are its wires 1-6. Values are made up here.
// Reads wallet-sdk/ and circuits/, writes only to <out dir>.
import { mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import { snarkjs, PoseidonHash, FieldOperations, PATHS, Q, mem } from '../../../wallet-sdk/test/lib/a1-fixtures.mjs';
const [out, n = '20'] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const r = () => FieldOperations.randomScalar();
const cases = [[0n, 0n, 0n, 0n], [1n, 2n, 3n, 4n], [Q - 1n, Q - 1n, Q - 1n, Q - 1n]]; // ms, nonce, domainHash, ch
while (cases.length < Number(n)) cases.push([r(), r(), PoseidonHash.domainHash(`site-${cases.length}.example.com`), r()]);
for (const [i, [ms, nonce, dh, ch]] of cases.entries()) {
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({ pseudonym: String(PoseidonHash.hash3(ms, nonce, dh)), nullifier: String(PoseidonHash.deriveNullifier(ms, dh)), challenge: String(ch),
    domainHash: String(dh), sessionNonce: String(nonce), masterSecret: String(ms) }, mem(PATHS.wasm), w);
  writeFileSync(join(out, `${String(i).padStart(2, '0')}.wtns`), w.data);
}
console.log(`${cases.length} witnesses from the JavaScript wallet's code`);
process.exit(0);
