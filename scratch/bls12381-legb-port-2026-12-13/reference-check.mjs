// reference-check.mjs: compares this folder's Poseidon generator (lib-poseidon.mjs, i.e. noble's
// grainGenConstants) with the downloaded reference files (approved 2026-12-13):
//  1. test_vectors.txt from the reference repo and its EIP-5988 copy: byte-identical, and all four
//     instances x5_254_3, x5_254_5, x5_255_3, x5_255_5 equal our permutation outputs (computed now,
//     and as recorded in reference-kat.json);
//  2. the round constants and MDS matrices in the reference instance files poseidonperm_x5_*.sage
//     equal ours;
//  3. for every width t = 2..17 on both fields, our constants and MDS equal what the reference
//     generate_parameters_grain.sage produces (its Grain stream plus algorithms 1-3), as recorded by
//     reference-emulate.py in reference-emulate.json (compared by SHA-256 digest).
// Run from anywhere: node scratch/bls12381-legb-port-2026-12-13/reference-check.mjs
import { readFileSync, writeFileSync } from 'fs';
import { createHash } from 'crypto';
import { pathToFileURL } from 'url';
import { P_BN254, Q_BLS, R_F, R_P, plainConstants } from './lib-poseidon.mjs';
const SDK = '/home/zunaed/Desktop/research/Halp_system/wallet-sdk/';
const { poseidon } = await import(pathToFileURL(SDK + 'node_modules/@noble/curves/abstract/poseidon.js').href);
const here = (p) => new URL(p, import.meta.url);
const REF = 'downloads/hadeshash-208b5a16/';
const hex = (x) => '0x' + BigInt(x).toString(16).padStart(64, '0');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const digest = (C, M) => sha(JSON.stringify({ C: C.map(hex), M: M.map((r) => r.map(hex)) }));

// 1. test vectors
const tvRef = readFileSync(here(REF + 'test_vectors.txt'));
const tvEip = readFileSync(here('downloads/eip-5988/test_vectors.txt'));
const tv = {};
let name = null, mode = null;
for (const line of tvRef.toString().split('\n')) {
  const m = line.match(/^# (\S+)/);
  if (m) { name = m[1]; tv[name] = {}; mode = null; continue; }
  if (line === 'Input:' || line === 'Output:') { mode = line.slice(0, -1).toLowerCase(); continue; }
  if (mode && line.startsWith('[')) { tv[name][mode] = [...line.matchAll(/'(0x[0-9a-fA-F]+)'/g)].map((x) => BigInt(x[1])); mode = null; }
}
const kat = JSON.parse(readFileSync(here('reference-kat.json'), 'utf8'));
const instances = [['x5_254_3', P_BN254, 3, 57], ['x5_254_5', P_BN254, 5, 60], ['x5_255_3', Q_BLS, 3, 57], ['x5_255_5', Q_BLS, 5, 60]];
const vectors = {}, published = {};
for (const [inst, p, t, rp] of instances) {
  const ref = tv['poseidonperm_' + inst];
  const k = plainConstants(p, t, rp);
  const perm = poseidon({ Fp: k.Fp, t, roundsFull: R_F, roundsPartial: rp, sboxPower: 5, mds: k.M, roundConstants: k.Crounds });
  const ours = perm(ref.input).map(hex);
  vectors[inst] = {
    outputs: ref.output.length,
    nowEqual: ours.every((x, i) => x === hex(ref.output[i])),
    katJsonEqual: kat[inst].output.every((x, i) => x === hex(ref.output[i])),
  };
  // 2. constants and MDS in the reference instance file
  const src = readFileSync(here(REF + `poseidonperm_${inst}.sage`), 'utf8');
  const line = (key) => src.split('\n').find((l) => l.startsWith(key + ' = '));
  const C = [...line('round_constants').matchAll(/'(0x[0-9a-fA-F]+)'/g)].map((x) => BigInt(x[1]));
  const M = [...line('MDS_matrix').matchAll(/\[([^[\]]+)\]/g)].map((r) => [...r[1].matchAll(/'(0x[0-9a-fA-F]+)'/g)].map((x) => BigInt(x[1])));
  published[inst] = {
    R_P: Number(line('R_P').split('=')[1]),
    constants: C.length,
    constantsEqual: C.length === k.C.length && C.every((c, i) => c === k.C[i]),
    mdsEqual: M.length === t && M.every((row, i) => row.every((x, j) => x === k.M[i][j])),
    digestEqual: digest(C, M) === digest(k.C, k.M),
  };
}

// 3. every width, against the emulated reference script
const emu = JSON.parse(readFileSync(here('reference-emulate.json'), 'utf8'));
const widths = {};
for (const [curve, p] of [['bls12381', Q_BLS], ['bn254', P_BN254]]) {
  widths[curve] = {};
  for (let t = 2; t <= 17; t++) {
    const k = plainConstants(p, t);
    const e = emu.generator[curve][t];
    widths[curve][t] = { R_P: R_P[t - 2], referenceRP: e.R_P, digestEqual: digest(k.C, k.M) === e.digest, matricesSampled: e.matrices_sampled };
  }
}
const all = (o) => Object.values(o).every((v) => (typeof v === 'object' ? all(v) : v !== false));
const out = {
  generated: new Date().toISOString(),
  downloads: {
    'hadeshash@208b5a164c6a252b137997694d90931b2bb851c5/code/test_vectors.txt': sha(tvRef),
    'eips.ethereum.org/assets/eip-5988/test/poseidon/test_vectors.txt': sha(tvEip),
    byteIdentical: tvRef.equals(tvEip),
  },
  testVectors: vectors,
  publishedInstances: published,
  everyWidthMatchesReferenceScript: widths,
  allMatch: tvRef.equals(tvEip) && all(vectors) && all(published) && Object.values(widths).every((c) => Object.values(c).every((r) => r.digestEqual && r.R_P === r.referenceRP)),
};
writeFileSync(here('reference-check.json'), JSON.stringify(out, null, 2) + '\n');
console.log(JSON.stringify({ byteIdentical: out.downloads.byteIdentical, testVectors: vectors, publishedInstances: published }, null, 0));
console.log('widths', Object.fromEntries(Object.entries(widths).map(([c, r]) => [c, Object.values(r).every((x) => x.digestEqual)])), 'allMatch', out.allMatch);
