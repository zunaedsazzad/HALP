// r1cs-counts.mjs — constraint/wire counts of every compiled variant, read from the .r1cs files
// (r1csfile, a snarkjs dependency). "nonLinear" = constraints with both A and B non-empty.
//   node r1cs-counts.mjs [BUILD_DIR]
import { createRequire } from 'module';
import { writeFileSync, existsSync } from 'fs';
const require = createRequire('/home/zunaed/Desktop/research/Halp_system/wallet-sdk/');
const { readR1cs } = require('r1csfile');
const REPO = '/home/zunaed/Desktop/research/Halp_system/';
const B = (process.argv[2] || '/tmp/claude-1000/s/887796205823/scratchpad/legb-port/build').replace(/\/$/, '') + '/';
const files = {
  bn254_shipped: REPO + 'circuits/build/halp-auth.r1cs',
  bn254_t2_5: B + 'bn-t2-5/halp-auth.r1cs',
  bls12381_port: B + 'halp-auth-bls12381.r1cs',
  bls12381_port_t2_17: B + 'bls-t2-17/halp-auth-bls12381.r1cs',
  bls12381_nocommit: B + 'nocommit/halp-auth-bls12381-nocommit.r1cs',
  fw_num2bits_strict_circomlib_254: B + 'fw/orig/n2b-strict.r1cs',
  fw_num2bits_strict_port_255: B + 'fw/patched/n2b-strict.r1cs',
  fw_bits2num_strict_port_255: B + 'fw/b2n/b2n-strict-patched.r1cs',
};
const out = { generated: new Date().toISOString(), buildDir: B, variants: {} };
for (const [k, f] of Object.entries(files)) {
  if (!existsSync(f)) { out.variants[k] = { missing: f }; continue; }
  const r = await readR1cs(f, { loadConstraints: true, loadMap: false, singleThread: true });
  const nonLinear = r.constraints.filter(([a, b]) => Object.keys(a).length > 0 && Object.keys(b).length > 0).length;
  out.variants[k] = {
    file: f.replace(REPO, ''), prime: '0x' + r.prime.toString(16), constraints: r.nConstraints, nonLinear,
    linear: r.nConstraints - nonLinear, wires: r.nVars, publicInputs: r.nPubInputs, privateInputs: r.nPrvInputs, outputs: r.nOutputs,
  };
  if (r.curve && r.curve.terminate) await r.curve.terminate();
}
console.log(JSON.stringify(out, null, 1));
writeFileSync(new URL('./r1cs-counts.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
process.exit(0);
