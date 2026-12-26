// DEV-ONLY single-party setup for a scratch circuit: node setup-generic.mjs <r1cs> <outPrefix>
import { resolve } from 'path';
import { writeFileSync } from 'fs';
import { randomBytes } from 'crypto';
import { ROOT, snarkjs, vkpin } from './common.mjs';
const [r1cs, out] = process.argv.slice(2);
const PTAU = resolve(ROOT, 'circuits/build/pot_bls12381_dev-only.ptau');
await snarkjs.zKey.newZKey(r1cs, PTAU, out + '_0.zkey');
await snarkjs.zKey.contribute(out + '_0.zkey', out + '_final.zkey', 'HALP SCRATCH DEV-ONLY', randomBytes(64).toString('hex'));
const vk = await snarkjs.zKey.exportVerificationKey(out + '_final.zkey');
writeFileSync(out + '_verification_key.json', JSON.stringify(vk, null, 1));
writeFileSync(out + '_verification_key.sha256', vkpin.vkHash(vk) + '\n');
console.log(out.split('/').pop(), 'VK_SHA256', vkpin.vkHash(vk).slice(0, 16), 'nPublic', vk.nPublic);
process.exit(0);
