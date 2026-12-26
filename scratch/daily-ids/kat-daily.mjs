// Daily known answers, each confirmed by the CIRCUIT's own Poseidon before it is printed:
// P = Poseidon(masterSecret, sessionNonce, domainHash) with (TAG, domainHash(d), day) is contextHash,
// and Nf = Poseidon(masterSecret, domainHash) with (ms, contextHash) is Nf_day. Run from wallet-sdk/.
import { snarkjs, PoseidonHash, PATHS, mem, readJson, ROOT } from '../../wallet-sdk/test/lib/a1-fixtures.mjs';
import { resolve } from 'path';
const h = (x) => x.toString(16).padStart(64, '0');
const wasm = mem(PATHS.wasm);
async function accepts(ms, nonce, dh, P, Nf) {
  const err = console.error, log = console.log; console.error = console.log = () => {};
  try { await snarkjs.wtns.calculate({ pseudonym: String(P), nullifier: String(Nf), challenge: '1', domainHash: String(dh), sessionNonce: String(nonce), masterSecret: String(ms) }, wasm, { type: 'mem' }); return true; } catch { return false; } finally { console.error = err; console.log = log; }
}
const kat = readJson(resolve(ROOT, 'scratch/daily-ids/baseline/kat-permanent.json'));
for (const [i, day] of [[0, 20813], [0, 20814], [1, 0], [3, 20813], [6, 20813], [7, 20813], [9, 99999999]]) {
  const { domain, ms } = kat[i], m = BigInt('0x' + ms);
  const dh = PoseidonHash.domainHash(domain), ctx = PoseidonHash.contextHash(domain, day), nf = PoseidonHash.deriveNullifier(m, ctx);
  const T = PoseidonHash.TAG_DAILY, d = BigInt(day);
  const good = await accepts(T, dh, d, ctx, PoseidonHash.hash2(T, d)) && await accepts(m, 1n, ctx, PoseidonHash.hash3(m, 1n, ctx), nf);
  const bad = await accepts(T, dh, d, ctx + 1n, PoseidonHash.hash2(T, d)) || await accepts(m, 1n, ctx, PoseidonHash.hash3(m, 1n, ctx), nf + 1n);
  if (!good || bad) throw new Error('the circuit disagrees');
  console.log(`  [${JSON.stringify(domain)}, '${ms}', ${day}, '${h(ctx)}', '${h(nf)}'],`);
}
process.exit(0);
