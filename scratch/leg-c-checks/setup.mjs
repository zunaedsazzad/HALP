// DEV-ONLY single-party Groth16 setup for the A1 prototype circuit of scratch/leg-c-checks.
// Writes into scratch/leg-c-checks/build only. Reads (never writes) the repo's dev phase-1 file
// circuits/build/pot_bls12381_dev-only.ptau. Compile first (from scratch/leg-c-checks):
//   circom circuits/halp-auth-a1.circom --r1cs --wasm --sym --prime bls12381 -l ../../circuits -o build
// Run from wallet-sdk/:  node ../scratch/leg-c-checks/setup.mjs
import { writeFileSync, readFileSync } from 'fs';
import { resolve } from 'path';
import { createHash, randomBytes } from 'crypto';
import { HERE, ROOT, snarkjs, vkpin, A1 } from './lib/common.mjs';
import { delta1ViaVkPin, vkWithDelta1, pinWithDelta1 } from './lib/delta1.mjs';

const B = resolve(HERE, 'build');
const PTAU = resolve(ROOT, 'circuits/build/pot_bls12381_dev-only.ptau');
await snarkjs.zKey.newZKey(A1.r1cs, PTAU, resolve(B, 'a1_0.zkey'));
await snarkjs.zKey.contribute(resolve(B, 'a1_0.zkey'), A1.zkey, 'HALP A1 LEG-C-CHECKS DEV-ONLY', randomBytes(64).toString('hex'));
const vk = await snarkjs.zKey.exportVerificationKey(A1.zkey);
writeFileSync(A1.vk, JSON.stringify(vk, null, 1));
writeFileSync(A1.pin, vkpin.vkHash(vk) + '\n');
const vkD1 = vkWithDelta1(vk, delta1ViaVkPin(new Uint8Array(readFileSync(A1.zkey))));
writeFileSync(A1.vkD1, JSON.stringify(vkD1, null, 1));
writeFileSync(A1.pinD1, pinWithDelta1(vkD1) + '\n');
const sha = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
console.log('A1 dev zkey sha256', sha(A1.zkey).slice(0, 16), '| VK_SHA256', vkpin.vkHash(vk).slice(0, 16), '| VK_SHA256_D1', pinWithDelta1(vkD1).slice(0, 16), '| nPublic', vk.nPublic);
process.exit(0);
