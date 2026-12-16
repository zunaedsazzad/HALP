// field-width-tests.mjs — why Num2Bits_strict / AliasCheck / CompConstant need 255-bit versions.
//
// Witness generation (the circom assert path) for:
//   orig    circomlib 2.0.5 Num2Bits_strict (254-bit) compiled with --prime bls12381
//   patched the 255-bit port in circomlib-bls12381/
//   b2n     the ported Bits2Num_strict, with the bit string supplied by the prover (alias attempts)
// Build first (see README): circom field-width-tests/*.circom --prime bls12381 ...
import { createRequire } from 'module';
import { writeFileSync } from 'fs';
import { randomBytes } from 'crypto';

const SDK = '/home/zunaed/Desktop/research/Halp_system/wallet-sdk/';
const require = createRequire(SDK + 'package.json');
const snarkjs = require('snarkjs');
const B = (process.env.BUILD_DIR || '/tmp/claude-1000/s/887796205823/scratchpad/legb-port/build/') + 'fw/';
const q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const P254 = 1n << 254n;

async function accepts(wasm, input) {
  try {
    await snarkjs.wtns.calculate(input, wasm, { type: 'mem' });
    return true;
  } catch {
    return false;
  }
}
const bits = (x) => Array.from({ length: 255 }, (_, i) => ((x >> BigInt(i)) & 1n).toString());
const rnd = () => BigInt('0x' + randomBytes(48).toString('hex')) % q;

const n2b = (dir) => B + dir + '/n2b-strict_js/n2b-strict.wasm';
const cases = {
  'x = 1': 1n,
  'x = 2^254 - 1': P254 - 1n,
  'x = 2^254': P254,
  'x = q - 1': q - 1n,
  'x = 0x33eda753...ffff (low 254 bits of q - 1, the truncated AliasCheck constant)': (q - 1n) - P254,
  'x = that + 1': (q - 1n) - P254 + 1n,
};
const out = { num2bits_strict: {}, bits2num_strict_aliases: {} };
for (const [name, x] of Object.entries(cases)) {
  out.num2bits_strict[name] = {
    circomlib_254bit: await accepts(n2b('orig'), { in: x.toString() }),
    port_255bit: await accepts(n2b('patched'), { in: x.toString() }),
  };
}
// share of honest (uniform) field elements the 254-bit template cannot decompose at all
out.share_of_field_at_or_above_2_254 = +(Number((q - P254) * 10000n / q) / 10000).toFixed(4);
// the 254-bit template rejects every x > (q - 1) - 2^254 (Num2Bits(254) for x >= 2^254, the
// truncated AliasCheck constant below that): 2^254 values, i.e. this share of honest inputs
out.share_rejected_by_254bit_template = +(Number(P254 * 10000n / q) / 10000).toFixed(4);

const b2n = B + 'b2n/b2n-strict-patched_js/b2n-strict-patched.wasm';
const x0 = rnd() % ((1n << 255n) - q); // has an alias x0 + q < 2^255
const aliasCases = {
  'bits(q - 1)  [canonical, must accept]': q - 1n,
  'bits(q)      [alias of 0, must reject]': q,
  'bits(q + 1)  [alias of 1, must reject]': q + 1n,
  'bits(x0 + q) [alias of a random x0 < 2^255 - q, must reject]': x0 + q,
  'bits(x0)     [canonical, must accept]': x0,
  'bits(2^255 - 1) [must reject]': (1n << 255n) - 1n,
  'bits(2^254)  [canonical, must accept]': P254,
};
for (const [name, x] of Object.entries(aliasCases)) out.bits2num_strict_aliases[name] = await accepts(b2n, { in: bits(x) });

writeFileSync(new URL('./field-width-tests.json', import.meta.url), JSON.stringify(out, null, 2));
console.log(JSON.stringify(out, null, 2));
process.exit(0);
