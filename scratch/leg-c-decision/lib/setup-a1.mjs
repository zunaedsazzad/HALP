// DEV-ONLY single-party Groth16 setup for the A1 prototype circuit. Writes into scratch/leg-c-decision/build only.
// Reads (never writes) the repo's dev phase-1 file circuits/build/pot_bls12381_dev-only.ptau.
import { createRequire } from 'module';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { writeFileSync, readFileSync } from 'fs';
import { createHash, randomBytes } from 'crypto';
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../../..');
const require = createRequire(resolve(ROOT, 'wallet-sdk/package.json'));
const snarkjs = require('snarkjs');
const { vkHash } = require(resolve(ROOT, 'wallet-sdk/dist/vk-pin.js'));
const B = resolve(HERE, '../build');
const PTAU = resolve(ROOT, 'circuits/build/pot_bls12381_dev-only.ptau');
const r1cs = resolve(B, 'halp-auth-a1.r1cs');
await snarkjs.zKey.newZKey(r1cs, PTAU, resolve(B, 'a1_0.zkey'));
await snarkjs.zKey.contribute(resolve(B, 'a1_0.zkey'), resolve(B, 'a1_final.zkey'), 'HALP A1 PROTOTYPE DEV-ONLY', randomBytes(64).toString('hex'));
const vk = await snarkjs.zKey.exportVerificationKey(resolve(B, 'a1_final.zkey'));
writeFileSync(resolve(B, 'a1_verification_key.json'), JSON.stringify(vk, null, 1));
writeFileSync(resolve(B, 'a1_verification_key.sha256'), vkHash(vk) + '\n');
const sha = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
console.log('A1 dev zkey', sha(resolve(B, 'a1_final.zkey')).slice(0, 16), 'VK_SHA256', vkHash(vk), 'nPublic', vk.nPublic);
process.exit(0);
