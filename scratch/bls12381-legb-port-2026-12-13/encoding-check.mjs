// encoding-check.mjs — the Jubjub point encoding the TypeScript port would put on the wire (Leg C
// C_bj / T_bj slots, crossgroup-bounded.ts:576-618). @noble/curves jubjub toBytes/fromBytes:
// 32 bytes, y little-endian, top bit of the last byte = x is odd (the Zcash encoding). Also checks
// that small-order points decode, so the verifier must keep its own subgroup check.
import { writeFileSync } from 'fs';
import { randomBytes } from 'crypto';
import { G, H, Pt, L_J } from './jubjub-gens.mjs';
let ok = 0, signBitIsXOdd = 0;
const n = 200;
for (let i = 0; i < n; i++) {
  const s = BigInt('0x' + randomBytes(40).toString('hex')) % L_J || 1n;
  const P = G.multiply(s).add(H.multiply(s + 7n));
  const b = P.toBytes();
  if (b.length === 32 && Pt.fromBytes(b).equals(P)) ok++;
  const { x, y } = P.toAffine();
  let yy = 0n;
  for (let k = 31; k >= 0; k--) yy = (yy << 8n) | BigInt(k === 31 ? b[k] & 0x7f : b[k]);
  if (yy === y && ((b[31] & 0x80) !== 0) === ((x & 1n) === 1n)) signBitIsXOdd++;
}
let identityRoundTrip;
try { identityRoundTrip = Pt.fromBytes(Pt.ZERO.toBytes()).equals(Pt.ZERO); } catch (e) { identityRoundTrip = 'throws: ' + e.message; }
// (0, -1) has order 2 on any twisted Edwards curve with a = -1.
const T2 = Pt.fromAffine({ x: 0n, y: Pt.Fp.neg(1n) });
let order2Decodes;
try { order2Decodes = Pt.fromBytes(T2.toBytes()).equals(T2) && !T2.is0() && T2.double().is0(); } catch (e) { order2Decodes = 'throws: ' + e.message; }
const out = { n, roundTrip32B: `${ok}/${n}`, encoding_LE_y_signbit_x_odd: `${signBitIsXOdd}/${n}`, identityRoundTrip, order2PointDecodes: order2Decodes };
console.log(JSON.stringify(out));
writeFileSync(new URL('./encoding-check.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
