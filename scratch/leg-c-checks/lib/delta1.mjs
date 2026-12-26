// Check 3 helpers: export δ1 from a snarkjs zkey and pin it.
//
// snarkjs's verification_key.json has vk_alpha_1, vk_beta_2, vk_gamma_2, vk_delta_2, IC, but no
// vk_delta_1: δ1 lives only in the zkey's Groth16 header (section 2). Two independent readers:
//   (1) the repo's own vk-pin.readZkeyDeltas (wallet-sdk/src/vk-pin.ts:132), already used by the
//       wallet's assertZkeyWellFormed;
//   (2) snarkjs's zKey.exportJson (snarkjs 0.7.6 build/main.cjs:5962, header read at :508),
//       i.e. the CLI `snarkjs zkey export json <zkey> <out.json>` and its field `vk_delta_1`.
//
// Proposed pin: VK_SHA256_D1 = SHA-256(canonical JSON of the vk WITH vk_delta_1 added), computed by
// the repo's own vkHash. It covers δ1 directly. The pairing check e(δ1, g2) = e(g1, δ2) pins it too,
// given the pinned δ2 (see check3-delta1.mjs). Both are applied.
import { vkpin, snarkjs } from './common.mjs';

/** δ1 as an affine {x, y} from the zkey bytes, via the repo's reader. */
export function delta1ViaVkPin(zkeyData) {
  return vkpin.readZkeyDeltas(zkeyData).delta1;
}

/** δ1 as an affine {x, y} via snarkjs's own zkey → JSON export. */
export async function delta1ViaSnarkjs(zkey) {
  const j = await snarkjs.zKey.exportJson(zkey);
  const [x, y, z] = j.vk_delta_1.map(BigInt);
  if (z !== 1n) throw new Error('snarkjs exported δ1 in non-affine form');
  return { x, y, raw: j.vk_delta_1 };
}

/** The verification key object with δ1 added, in snarkjs's own JSON format for a G1 point. */
export function vkWithDelta1(vk, d1) {
  if ('vk_delta_1' in vk) throw new Error('vk already carries vk_delta_1');
  return { ...vk, vk_delta_1: [d1.x.toString(), d1.y.toString(), '1'] };
}

/** VK_SHA256_D1: the repo's vkHash over the vk with δ1. */
export const pinWithDelta1 = (vkD1) => vkpin.vkHash(vkD1);
