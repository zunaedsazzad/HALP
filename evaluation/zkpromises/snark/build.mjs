/**
 * Dev-only Groth16 keys for zk-promises' own circuits on HALP's stack (snarkjs), into build/.
 *   node build.mjs            powers of tau 2^16 (kept once made), the exported circuits, their keys and vkeys
 * The circuits are not rewritten: `zkp-bench export` writes the authors' constraint systems as .r1cs files.
 * Needs: ../setup.sh and the native zkp-bench binary.
 */
import { execFileSync, spawn } from 'child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'fs';
import { createRequire } from 'module';
import { randomBytes } from 'crypto';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const HERE = dirname(fileURLToPath(import.meta.url)), OUT = join(HERE, 'build'), ROOT = join(HERE, '../../..');
const snarkjs = createRequire(join(ROOT, 'wallet-sdk/package.json'))('snarkjs');
const PTAU = join(OUT, 'pot16_bls12381_dev-only.ptau');
const quiet = { log() {}, info() {}, debug() {}, warn: console.warn, error: console.error };
const NAMES = ['show-only-sig', 'show-sig', 'show-tree32', 'scan-sig', 'scan-tree32'];
const dev = () => `dev-${randomBytes(32).toString('hex')}`;
mkdirSync(OUT, { recursive: true });

const only = process.argv[2];
if (!only) {
  if (!existsSync(PTAU)) {
    const p = (n) => join(OUT, `pot_${n}.tmp.ptau`);
    const curve = await snarkjs.curves.getCurveFromName('bls12381');
    await snarkjs.powersOfTau.newAccumulator(curve, 16, p(0), quiet);
    await snarkjs.powersOfTau.contribute(p(0), p(1), 'zk-promises comparison DEV-ONLY', dev(), quiet);
    rmSync(p(0));
    await snarkjs.powersOfTau.preparePhase2(p(1), p(2), quiet);
    rmSync(p(1)); renameSync(p(2), PTAU);
    console.log('powers of tau 2^16 ready');
  }
  execFileSync(join(HERE, '../native/target/native/release/zkp-bench'), ['export', OUT], { stdio: 'inherit' });
  const queue = [...NAMES]; // three circuits at a time, one process each
  await Promise.all([1, 2, 3].map(async () => {
    for (let n; (n = queue.shift());) await new Promise((ok, no) => spawn(process.execPath, [fileURLToPath(import.meta.url), n], { stdio: 'inherit' })
      .on('exit', (c) => (c === 0 ? ok() : no(new Error(`${n} failed`)))));
  }));
  writeFileSync(join(OUT, 'circuits.json'), JSON.stringify(Object.fromEntries(NAMES.map((n) => [n, JSON.parse(readFileSync(join(OUT, `${n}.size.json`), 'utf8'))])), null, 2));
  process.exit(0);
}
const r1cs = join(OUT, `${only}.r1cs`), zkey = join(OUT, `${only}.zkey`), tmp = join(OUT, `${only}_0.zkey`);
await snarkjs.zKey.newZKey(r1cs, PTAU, tmp, quiet);
await snarkjs.zKey.contribute(tmp, zkey, 'zk-promises comparison DEV-ONLY', dev(), quiet);
rmSync(tmp);
writeFileSync(join(OUT, `${only}.vkey.json`), JSON.stringify(await snarkjs.zKey.exportVerificationKey(zkey, quiet)));
const i = await snarkjs.r1cs.info(r1cs);
const size = { constraints: i.nConstraints, public: i.nPubInputs, private: i.nPrvInputs, zkeyBytes: readFileSync(zkey).length };
writeFileSync(join(OUT, `${only}.size.json`), JSON.stringify(size));
console.log(only, JSON.stringify(size));
process.exit(0);
