// jubjub-gens.mjs — HALP's Pedersen generators on Jubjub, derived reproducibly (NUMS).
//
// G_J = jubjub_findGroupHash("G", "HALP_PC_"),  H_J = jubjub_findGroupHash("H", "HALP_PC_")
// (@noble/curves 2.0.1 misc.js: Zcash Sapling's GroupHash^J — BLAKE2s-256 with an 8-byte
// personalization over the Sapling URS block ‖ tag, decoded as a point, times the cofactor 8,
// identity rejected; findGroupHash appends a counter byte and takes the first success.)
// Neither generator's discrete log w.r.t. the other is known to anyone, and anyone can recompute
// both from two ASCII strings — unlike today's H_jub, a constant copied from circomlib's tests
// (halp-auth.circom:209-214).
//
// Usage: node scratch/bls12381-legb-port-2026-12-13/jubjub-gens.mjs   → jubjub-gens.json
import { pathToFileURL } from 'url';
import { writeFileSync } from 'fs';

const SDK = '/home/zunaed/Desktop/research/Halp_system/wallet-sdk/';
const noble = (p) => import(pathToFileURL(SDK + 'node_modules/@noble/curves/' + p).href);
const { jubjub, jubjub_findGroupHash } = await noble('misc.js');
const { bls12_381 } = await noble('bls12-381.js');

const enc = (s) => new TextEncoder().encode(s);
export const PERSONALIZATION = 'HALP_PC_';
const Pt = jubjub.Point;
const { p, n, h, a, d } = Pt.CURVE();
const q = bls12_381.fields.Fr.ORDER;
const md = (x) => ((x % p) + p) % p;
const pw = (b, e) => { let r = 1n; b = md(b); while (e > 0n) { if (e & 1n) r = (r * b) % p; b = (b * b) % p; e >>= 1n; } return r; };
const inv = (x) => pw(x, p - 2n);

const derive = (tag) => jubjub_findGroupHash(enc(tag), enc(PERSONALIZATION));
const G = derive('G');
const H = derive('H');

function checks(P, name) {
  P.assertValidity();
  const inSubgroup = P.multiply(n - 1n).equals(P.negate()); // ⟺ n·P = O (noble rejects the scalar n)
  const notSmall = !P.multiply(h).equals(Pt.ZERO);
  if (!inSubgroup || !notSmall) throw new Error(`${name}: not a prime-order point`);
  return { inSubgroup, notSmall };
}

const out = {
  derivation: `jubjub_findGroupHash(tag, "${PERSONALIZATION}") with tag "G" / "H" (@noble/curves 2.0.1 misc.js)`,
  curve: {
    p_equals_bls12381_Fr: p === q,
    a_is_minus_1: a === p - 1n,
    d_is_minus_10240_over_10241: d === md(-10240n * inv(10241n)),
    n: '0x' + n.toString(16),
    log2_n: +(Math.log2(Number(n >> 200n)) + 200).toFixed(3),
    cofactor: Number(h),
    // circomlib's montgomery.circom derives A = 2(a+d)/(a-d), B = 4/(a-d) from (a, d)
    montgomeryA: md(2n * (a + d) * inv(md(a - d))).toString(),
    montgomeryB_is_minus_40964: md(4n * inv(md(a - d))) === md(-40964n),
  },
  G: { x: G.toAffine().x.toString(), y: G.toAffine().y.toString(), ...checks(G, 'G') },
  H: { x: H.toAffine().x.toString(), y: H.toAffine().y.toString(), ...checks(H, 'H') },
  G_ne_H: !G.equals(H),
};
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeFileSync(new URL('./jubjub-gens.json', import.meta.url), JSON.stringify(out, null, 2));
  console.log(JSON.stringify(out, null, 2));
}
export { G, H, Pt, n as L_J, out as GENS };
