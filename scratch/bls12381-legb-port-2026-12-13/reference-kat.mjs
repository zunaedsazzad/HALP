// reference-kat.mjs — full Poseidon permutation outputs for the reference instances
// x5_254_3, x5_254_5 (BN254 Fr, controls) and x5_255_3, x5_255_5 (BLS12-381 Fr), computed with
// this folder's generator (lib-poseidon.mjs). The reference implementation's test_vectors.txt
// (also mirrored as eips.ethereum.org/assets/eip-5988/test/poseidon/test_vectors.txt) lists
// perm([0,1,2]) and perm([0,1,2,3,4]) for these instances. Nothing is downloaded here;
// reference-check.mjs compares this output with the copies in downloads/ (approved 2026-12-13).
import { pathToFileURL } from 'url';
import { writeFileSync } from 'fs';
import { P_BN254, Q_BLS, R_F, plainConstants } from './lib-poseidon.mjs';
const SDK = '/home/zunaed/Desktop/research/Halp_system/wallet-sdk/';
const { poseidon } = await import(pathToFileURL(SDK + 'node_modules/@noble/curves/abstract/poseidon.js').href);
const hex = (x) => '0x' + x.toString(16).padStart(64, '0');
const out = {};
for (const [name, p, t, rp] of [
  ['x5_254_3', P_BN254, 3, 57], ['x5_254_5', P_BN254, 5, 60],
  ['x5_255_3', Q_BLS, 3, 57], ['x5_255_5', Q_BLS, 5, 60],
]) {
  const k = plainConstants(p, t, rp);
  const perm = poseidon({ Fp: k.Fp, t, roundsFull: R_F, roundsPartial: rp, sboxPower: 5, mds: k.M, roundConstants: k.Crounds });
  const input = [...Array(t).keys()].map(BigInt);
  out[name] = { R_F, R_P: rp, input: input.map(hex), output: perm(input).map(hex) };
  console.log(name, JSON.stringify(out[name].output));
}
writeFileSync(new URL('./reference-kat.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
