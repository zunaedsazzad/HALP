/** ShadowPath's SMT status relation outside the circuit: values, a sparse registry, witness inputs. */
import { createRequire } from 'module';
import { randomBytes } from 'crypto';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
export const HERE = dirname(fileURLToPath(import.meta.url)), ROOT = join(HERE, '../..'), OUT = join(HERE, 'build'), DEPTH = 50;
export const require = createRequire(join(ROOT, 'wallet-sdk/package.json'));
const { poseidonHash } = require(join(ROOT, 'wallet-sdk/dist/poseidon-hash.js'));
export const Q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
export const rnd = () => BigInt('0x' + randomBytes(48).toString('hex')) % Q;
export const H = (tag, a, b = 0n) => poseidonHash([BigInt(tag), a, b]);
export const vcidOf = (ls, nonce) => H(102, H(101, ls, 1n), nonce);
export const betaOf = (vcid, c, e, r) => H(106, H(105, vcid, H(104, c, e)), r);
export const lookup = (vcid) => { const h = H(103, vcid); return { fp: h & ((1n << 128n) - 1n), idx: (h >> 128n) & ((1n << BigInt(DEPTH)) - 1n) }; };

const EMPTY = [0n];
for (let i = 0; i < DEPTH; i++) EMPTY.push(H(107, EMPTY[i], EMPTY[i]));
export class Registry { // level 0 = leaves; bit i of idx picks the side at level i, as in the circuit
  constructor() { this.levels = Array.from({ length: DEPTH + 1 }, () => new Map()); }
  get(l, i) { return this.levels[l].get(i) ?? EMPTY[l]; }
  revoke({ fp, idx }) {
    this.levels[0].set(idx, fp);
    for (let l = 0; l < DEPTH; l++) { idx >>= 1n; this.levels[l + 1].set(idx, H(107, this.get(l, 2n * idx), this.get(l, 2n * idx + 1n))); }
  }
  get root() { return this.get(DEPTH, 0n); }
  path(idx) { return { leaf: this.get(0, idx), siblings: Array.from({ length: DEPTH }, (_, l) => this.get(l, (idx >> BigInt(l)) ^ 1n)) }; }
}
export const credential = () => { const ls = rnd(), nonce = rnd(); return { ls, nonce, vcid: vcidOf(ls, nonce) }; };
/** Inputs of one presentation, in the paper's order. */
export function present(reg, cred, { epoch = 7n, challenge = rnd(), r = rnd() } = {}) {
  return { root: reg.root, epoch, challenge, r, beta: betaOf(cred.vcid, challenge, epoch, r), ls: cred.ls, nonce: cred.nonce, ...reg.path(lookup(cred.vcid).idx) };
}
