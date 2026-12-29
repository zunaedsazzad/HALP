/**
 * The circom port against the Rust code: values made by fab-bench (vectors.json) must be accepted, wrong ones refused.
 * Run after build.mjs:  node test.mjs
 */
import { readFileSync, writeFileSync, mkdirSync } from 'fs';
import { execFileSync } from 'child_process';
import { createRequire } from 'module';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
const HERE = dirname(fileURLToPath(import.meta.url)), OUT = join(HERE, 'build');
const snarkjs = createRequire(join(HERE, '../../../wallet-sdk/package.json'))('snarkjs');
const v = JSON.parse(readFileSync(join(OUT, 'vectors.json'), 'utf8'));
const Q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const log = console.log; console.log = (...a) => { if (!/Error in template/.test(String(a[0]))) log(...a); }; // circom prints every refused input
let failed = 0, n = 0;
const check = (name, ok) => { n++; if (!ok) failed++; console.log(`${ok ? '✓' : '✗'} ${name}`); };
const wtns = async (name, input) => { const w = { type: 'mem' }; await snarkjs.wtns.calculate(input, join(OUT, `${name}_js/${name}.wasm`), w); return w; };
const accepts = async (name, input) => { try { await wtns(name, input); return true; } catch (e) { if (!/Assert Failed/.test(e.message)) throw e; return false; } };

const auth = (l) => ({ pseudonym: l.id, seed: l.seed, issuer: v.issuer, x: l.x, e: l.e, s: l.s });
const D = v.depth, B = `fab-block-${D}`;
const block = (l, p) => ({ pseudonym: l.id, seed: l.seed, seed2: l.realms[0].seed, root: p.root, x: l.x, lower: p.lower, upper: p.upper,
  path: p.path, index: Array.from({ length: D }, (_, i) => (p.index >> i) & 1) });
const inc = (s) => ((BigInt(s) + 1n) % Q).toString();

let a = true, b = true, blocked = false, wrong = false;
for (const l of v.logins) {
  a &&= await accepts('fab-auth', auth(l));
  b &&= await accepts(B, block(l, l.realms[0].free));
  blocked ||= await accepts(B, block(l, l.blocked));
  for (const k of ['pseudonym', 'seed', 'x', 'e', 's']) wrong ||= await accepts('fab-auth', { ...auth(l), [k]: inc(auth(l)[k]) });
  for (const k of ['pseudonym', 'seed', 'root', 'x', 'lower', 'upper']) wrong ||= await accepts(B, { ...block(l, l.realms[0].free), [k]: inc(block(l, l.realms[0].free)[k]) });
}
check(`auth accepts ${v.logins.length} credentials and IDs made in Rust`, a);
check(`block(${D}) accepts ${v.logins.length} paths made in Rust (lists with 50 entries)`, b);
check('block refuses a blocked user who uses another leaf (F1)', !blocked);
check('auth and block refuse every changed value', !wrong);
const other = { ...auth(v.logins[0]), issuer: v.generator };
check('auth refuses another issuer key', !(await accepts('fab-auth', other)));

// CanonicalBits alone: exactly the bit strings with value < q
mkdirSync(join(OUT, 't'), { recursive: true });
writeFileSync(join(OUT, 't/bits.circom'), 'pragma circom 2.1.6;\ninclude "../../fab-lib.circom";\ncomponent main = CanonicalBits();\n');
execFileSync('circom', ['bits.circom', '--wasm', '--prime', 'bls12381', '-o', '.'], { cwd: join(OUT, 't'), stdio: ['ignore', 'ignore', 'inherit'] });
const canonical = async (x) => {
  const bits = Array.from({ length: 255 }, (_, i) => ((x >> BigInt(i)) & 1n).toString());
  try { await snarkjs.wtns.calculate({ in: bits }, join(OUT, 't/bits_js/bits.wasm'), { type: 'mem' }); return true; } catch { return false; }
};
const rnd = () => BigInt('0x' + Array.from(crypto.getRandomValues(new Uint8Array(32)), (x) => x.toString(16).padStart(2, '0')).join('')) % (1n << 255n);
const xs = [0n, 1n, Q - 2n, Q - 1n, Q, Q + 1n, Q + 12345n, (1n << 254n), (1n << 254n) - 1n, (1n << 255n) - 1n, (1n << 255n) - 2n];
for (let i = 0; i < 255; i++) xs.push((Q - 1n) ^ (1n << BigInt(i))); // one bit away from q − 1, both sides
for (let i = 0; i < 300; i++) xs.push(rnd());
let right = true;
for (const x of xs) right &&= (await canonical(x)) === (x < Q);
check(`CanonicalBits accepts a value exactly when it is below q (${xs.length} values)`, right);

// real proofs
for (const [name, input] of [['fab-auth', auth(v.logins[0])], [B, block(v.logins[0], v.logins[0].realms[0].free)]]) {
  const { proof, publicSignals } = await snarkjs.groth16.prove(join(OUT, `${name}.zkey`), await wtns(name, input));
  const vk = JSON.parse(readFileSync(join(OUT, `${name}.vkey.json`), 'utf8'));
  const bad = [...publicSignals]; bad[0] = inc(bad[0]);
  check(`${name}: proof verifies, and not for another ID`, await snarkjs.groth16.verify(vk, publicSignals, proof) && !(await snarkjs.groth16.verify(vk, bad, proof)));
}
console.log(`${n - failed}/${n} passed`);
process.exit(failed ? 1 : 0);
