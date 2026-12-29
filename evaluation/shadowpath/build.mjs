/** Circuit and dev-only Groth16 key for the ShadowPath port, into build/. Needs circom and HALP's dev powers of tau. */
import { execFileSync } from 'child_process';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { randomBytes } from 'crypto';
import { join } from 'path';
import { HERE, OUT, ROOT, require } from './lib.mjs';
const snarkjs = require('snarkjs'), quiet = { info() {}, debug() {}, warn: console.warn, error: console.error }, f = (x) => join(OUT, x);
mkdirSync(OUT, { recursive: true });
// --O2, as for FAB: the compared system's best case (HALP's own circuit uses circom's default, --O1)
execFileSync('circom', [join(HERE, 'shadowpath-smt.circom'), '--r1cs', '--wasm', '--O2', '--prime', 'bls12381', '-o', OUT], { stdio: 'inherit' });
await snarkjs.zKey.newZKey(f('shadowpath-smt.r1cs'), join(ROOT, 'circuits/build/pot_bls12381_dev-only.ptau'), f('0.zkey'), quiet);
await snarkjs.zKey.contribute(f('0.zkey'), f('smt.zkey'), 'ShadowPath comparison DEV-ONLY', randomBytes(32).toString('hex'), quiet);
rmSync(f('0.zkey'));
writeFileSync(f('smt.vkey.json'), JSON.stringify(await snarkjs.zKey.exportVerificationKey(f('smt.zkey'), quiet)));
const i = await snarkjs.r1cs.info(f('shadowpath-smt.r1cs'));
const size = { constraints: i.nConstraints, public: i.nPubInputs, private: i.nPrvInputs, zkeyBytes: readFileSync(f('smt.zkey')).length };
writeFileSync(f('size.json'), JSON.stringify(size)); console.log(size); process.exit(0);
