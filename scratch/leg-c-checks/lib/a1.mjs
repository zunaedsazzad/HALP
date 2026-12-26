// Leg C removed (scratch/leg-c-checks; copied from scratch/leg-c-decision/lib/a1.mjs and changed as
// marked "CHANGED"). Ordinary snarkjs Groth16 with ms as a COMMITTED public input, as in Crescent's
// code (creds/src/groth16rand.rs, show_groth16 lines 129-150 and 167-168; verify lines 246-280 at
// commit c211367): for a Committed input i, c_i = r_i·δ1 + in_i·IC_i, C' = C − (Σr_i + z)·G1, and the
// verifier adds c_i to IC_0 + Σ revealed. Crescent's com_hidden_inputs = Σ_hidden in_j·IC_j + z·δ1;
// HALP has no Hidden inputs, so that term is z·δ1 alone and is dropped here (z = 0): the Groth16 proof
// is fresh each login, not a stored proof that must be re-randomised.
// Real Leg A (bbs-noble), real Poseidon, real pinned prover (vk-pin.openPinnedProver).
//
//   D   = ms·IC_ms + v·δ1                 (G1 of BLS12-381, the same group as Leg A)
//   T_D = ρ_ms·IC_ms + ρ_v·δ1             (ρ_ms = Leg A's nonce for ms: this shared nonce IS the link)
//   c   = H512(transcript incl. D, T_D) mod q ;  ch = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod q
//   ŝ_ms = ρ_ms + c·ms  (Leg A's response, reused) ;  z_v = ρ_v + c·v
//   Groth16 (A, B, C) for publics [P, Nf, ch, dh, nonce, ms]; send C' = C − v·G1, never ms.
//   Verifier:  ŝ_ms·IC_ms + z_v·δ1 == T_D + c·D
//              e(A,B) == e(α,β)·e(IC_0 + Σ_{i≤5} s_i·IC_i + D, γ)·e(C', δ)    with γ2 = G2 generator
//
// Secrets (ms, v, ρ_v, Leg A nonces) never leave proveA1: the returned package is built from an
// explicit field list, and publicSignals (which holds ms) is dropped inside this function.
import {
  bbs, vkpin, snarkjs, Q, G1, G2, bls, modq, randQ, s32, hex64, utf8, lp, concat, challengeModQ, snarkBind,
  g1FromSnark, g1ToSnark, g2FromSnark, g2ToSnark, readJson, readPin, mem, A1,
} from './common.mjs';
import { vkWithDelta1, delta1ViaVkPin } from './delta1.mjs';

export const PUBLIC_ORDER_A1 = ['pseudonym', 'nullifier', 'challenge', 'domainHash', 'sessionNonce', 'masterSecret'];
const IDX_MS = 5; // masterSecret is the last public input → IC[6]

/** Scalar multiplication that accepts 0 (noble's multiply throws on 0). */
export const mul = (P, s) => (modq(s) === 0n ? G1.ZERO : P.multiply(modq(s)));

// ── keys ─────────────────────────────────────────────────────────────────────

export class A1KeyError extends Error {}

/**
 * CHANGED: the verifier's key file is the snarkjs vk WITH vk_delta_1 (lib/delta1.mjs), pinned by
 * VK_SHA256_D1 = vkHash(that object), so the pin covers δ1 directly. On top of the pin: γ2 must be
 * the G2 generator (the method needs it), δ1 must be a valid non-identity G1 point of the prime-order
 * subgroup with e(δ1, g2) == e(g1, δ2) (this alone fixes δ1 given the pinned δ2), and IC_ms ≠ 0.
 */
export function a1VerifierKey(vkD1, pinD1) {
  vkpin.assertVkPinned(vkD1, pinD1);
  const { vk_delta_1: d1json, ...vk } = vkD1;
  if (!Array.isArray(d1json) || d1json.length !== 3 || d1json[2] !== '1') throw new A1KeyError('vk_delta_1 missing or not affine');
  const delta1Affine = { x: BigInt(d1json[0]), y: BigInt(d1json[1]) };
  return a1KeyChecks(vk, delta1Affine, vkpin.vkHash(vkD1));
}

/** The checks on δ1 and the vk that do not depend on how δ1 was pinned (also used on the wallet side). */
export function a1KeyChecks(vk, delta1Affine, pinD1) {
  if (vk.curve !== 'bls12381' || vk.nPublic !== PUBLIC_ORDER_A1.length) throw new A1KeyError('vk shape');
  const gamma2 = g2FromSnark(vk.vk_gamma_2);
  if (!gamma2.equals(G2.BASE)) throw new A1KeyError('γ2 is not the G2 generator: the committed-input method does not apply');
  const delta2 = g2FromSnark(vk.vk_delta_2);
  let delta1;
  try { delta1 = G1.fromAffine(delta1Affine); delta1.assertValidity(); } catch { throw new A1KeyError('δ1 is not a valid G1 point'); }
  if (delta1.is0()) throw new A1KeyError('δ1 is the identity');
  if (!bls.fields.Fp12.eql(bls.pairing(delta1, G2.BASE), bls.pairing(G1.BASE, delta2))) throw new A1KeyError('e(δ1, g2) ≠ e(g1, δ2): δ1 does not belong to the pinned vk');
  const IC = vk.IC.map(g1FromSnark);
  const ICms = IC[IDX_MS + 1];
  if (ICms.is0()) throw new A1KeyError('IC_ms is the identity: D would not bind ms');
  // fixed bases → wNAF tables, as the SDK does for its generators
  ICms.precompute(8); delta1.precompute(8);
  return { vk, IC, ICms, delta1, delta2, pinD1 };
}

/**
 * CHANGED. Wallet side: the wallet holds the zkey and the published pin VK_SHA256_D1. It rebuilds the
 * vk-with-δ1 from the zkey (snarkjs vk + vk-pin's δ1 reader) and checks it against the pin, so the
 * zkey's vk AND its δ1 are pinned. Then the real openPinnedProver: δ1/δ2 well-formed and consistent,
 * and a self-check of every proof under the pinned vk (G-15).
 */
export async function openA1Prover(paths = A1) {
  const zkey = mem(paths.zkey);
  const pinD1 = readPin(paths.pinD1);
  const vk = await snarkjs.zKey.exportVerificationKey(zkey);
  const vkD1 = vkWithDelta1(vk, delta1ViaVkPin(zkey.data));
  vkpin.assertVkPinned(vkD1, pinD1);
  const prover = await vkpin.openPinnedProver(zkey, vkpin.vkHash(vk)); // vk is pinned via vkD1 just above
  const key = a1VerifierKey(vkD1, pinD1);
  return { prover, key, wasm: mem(paths.wasm), zkey, pinD1, vkD1 };
}

// ── transcript ───────────────────────────────────────────────────────────────

const PURPOSE_TAG = { login: 'HALP_LOGIN', 'self-revoke': 'HALP_SELF_REVOKE' };

function transcriptA1({ keyPin, ctx, issuerPk, domainHash, revealed, legAcommits, D, TD, pseudonym, nullifier, sessionNonce }) {
  if (!/^[0-9a-f]{64}$/.test(keyPin ?? '')) throw new Error('transcript needs the key pin');
  const parts = [
    lp(utf8('HALP_AUTH_A1_CHECKS_PROTO')), // a migration would call this HALP_AUTH_V4
    // CHANGED: the key fingerprint (covers IC_ms, δ1 and every other base), as Crescent's DLogPoK
    // hashes its bases (creds/src/dlog.rs:79-81).
    Uint8Array.from(Buffer.from(keyPin, 'hex')),
    lp(utf8(PURPOSE_TAG[ctx.purpose])), lp(utf8(ctx.challengeId)), s32(BigInt('0x' + ctx.challenge)),
    lp(issuerPk.toBytes(true)), s32(domainHash),
  ];
  const idx = Object.keys(revealed).map(Number).sort((a, b) => a - b);
  const n = new Uint8Array(4); new DataView(n.buffer).setUint32(0, idx.length, false); parts.push(n);
  for (const i of idx) { const ib = new Uint8Array(4); new DataView(ib.buffer).setUint32(0, i, false); parts.push(ib, s32(revealed[i])); }
  for (const p of legAcommits) parts.push(p.toBytes(true));
  parts.push(D.toBytes(true), TD.toBytes(true), s32(pseudonym), s32(nullifier), s32(sessionNonce));
  return concat(parts);
}

// ── prover ───────────────────────────────────────────────────────────────────

/**
 * Wallet: one A1 login. Returns { wire, t }. `opt` hooks (msInLink, msInCircuit, circuit, sendC, alsoWithC)
 * are for attack tests only.
 * The witness holds ms; it is computed and consumed here and dropped with publicSignals.
 */
export async function proveA1(env, input, opt = {}) {
  const { prover, key, wasm } = env;
  const { ctx, pk, sig, ms, scalars, revealedIdx, pseudonym, nullifier, domainHash, sessionNonce } = input;
  if (revealedIdx.includes(0)) throw new Error('ms must stay hidden');
  const t = {};
  let t0 = performance.now();
  const a = bbs.proveHiddenCommit(sig, scalars, revealedIdx);
  const msForD = opt.msInLink ?? ms; // attack hook: a different ms in the link than in the circuit
  const v = randQ(), rhoV = randQ();
  const D = mul(key.ICms, modq(msForD)).add(mul(key.delta1, v));
  const TD = mul(key.ICms, a.rhoMs).add(mul(key.delta1, rhoV));
  const revealed = {};
  for (const i of revealedIdx) revealed[i] = scalars[i];
  const tr = transcriptA1({ keyPin: key.pinD1, ctx, issuerPk: pk, domainHash, revealed, legAcommits: a.commitments, D, TD, pseudonym, nullifier, sessionNonce });
  const c = challengeModQ(tr);
  const ch = snarkBind(tr);
  const aFin = bbs.proveHiddenFinish(a.state, c);
  const zv = modq(rhoV + c * v);
  t.legs = performance.now() - t0;

  t0 = performance.now();
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate({
    pseudonym: (opt.circuit?.pseudonym ?? pseudonym).toString(), nullifier: (opt.circuit?.nullifier ?? nullifier).toString(), challenge: ch.toString(),
    domainHash: (opt.circuit?.domainHash ?? domainHash).toString(), sessionNonce: (opt.circuit?.sessionNonce ?? sessionNonce).toString(),
    masterSecret: (opt.msInCircuit ?? ms).toString(),
  }, wasm, w);
  t.witness = performance.now() - t0;

  // Real G-15 prover: proves and self-checks under the pinned vk (with ms among its publicSignals,
  // inside the wallet), never returns a proof that fails.
  const { proof, publicSignals, proveMs, selfVerifyMs } = await prover.prove(w);
  t.groth16 = proveMs; t.selfCheck = selfVerifyMs;
  t0 = performance.now();
  const C = g1FromSnark(proof.pi_c);
  const Cp = opt.sendC ? C : C.subtract(mul(G1.BASE, v)); // attack hook: send C, not C'
  const wire = {
    v: 'a1', challengeId: ctx.challengeId, purpose: ctx.purpose,
    legA: wireLegA(aFin.proof),
    D: D.toHex(true), TD: TD.toHex(true), zv: hex64(zv),
    A: g1FromSnark(proof.pi_a).toHex(true), B: g2FromSnark(proof.pi_b).toHex(true), Cp: Cp.toHex(true),
    pseudonym: hex64(pseudonym), nullifier: hex64(nullifier), domainHash: hex64(domainHash), sessionNonce: hex64(sessionNonce),
    revealedScalars: Object.fromEntries(revealedIdx.map((i) => [String(i), hex64(scalars[i])])),
  };
  t.legs += performance.now() - t0;
  // publicSignals[IDX_MS] is ms: it is not referenced after this point and not part of `wire`.
  void publicSignals;
  // attack hook: the same login with the uncorrected C in place of C' (v itself never leaves).
  if (opt.alsoWithC) return { wire, t, wireWithC: { ...wire, Cp: C.toHex(true) } };
  return { wire, t };
}

function wireLegA(p) {
  const mHat = {};
  for (const [k, v] of Object.entries(p.mHat)) mHat[String(k)] = hex64(v);
  return {
    Aprime: p.Aprime.toHex(true), Abar: p.Abar.toHex(true), d: p.d.toHex(true), C1: p.C1.toHex(true), C2: p.C2.toHex(true),
    eHat: hex64(p.eHat), r2Hat: hex64(p.r2Hat), r3Hat: hex64(p.r3Hat), sHat: hex64(p.sHat), mHat, revealedIdx: [...p.revealedIdx], L: p.L,
  };
}

// ── verifier ─────────────────────────────────────────────────────────────────

const fail = (reason) => ({ ok: false, reason });
const hexOk = (x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x);
function scalar(x) { if (!hexOk(x)) throw new Error('hex'); const v = BigInt('0x' + x); if (v >= Q) throw new Error('range'); return v; }
function g1(x) { if (typeof x !== 'string' || !/^[0-9a-f]{96}$/.test(x)) throw new Error('g1'); const P = G1.fromHex(x); P.assertValidity(); return P; }
function g2(x) { if (typeof x !== 'string' || !/^[0-9a-f]{192}$/.test(x)) throw new Error('g2'); const P = G2.fromHex(x); P.assertValidity(); return P; }

export function parseLegA(a) {
  const mHat = {};
  for (const [k, v] of Object.entries(a.mHat)) mHat[Number(k)] = scalar(v);
  return { Aprime: g1(a.Aprime), Abar: g1(a.Abar), d: g1(a.d), C1: g1(a.C1), C2: g1(a.C2), eHat: scalar(a.eHat), r2Hat: scalar(a.r2Hat), r3Hat: scalar(a.r3Hat), sHat: scalar(a.sHat), mHat, revealedIdx: a.revealedIdx.map(Number), L: Number(a.L) };
}

/**
 * Verifier: everything except the ban lookup. `expected` = the verifier's OWN challenge record and
 * domainHash. `key` = a1VerifierKey(vkD1, pinD1). `curve` = snarkjs's ffjavascript BLS12-381 engine.
 * Returns { ok, reason, t: { legs, groth16 } }.
 */
/** Strict parse of an untrusted A1 wire package (kept out of the timed verifier, as for Options 0 and B). */
export function parseA1(wire) {
  const keys = ['v', 'challengeId', 'purpose', 'legA', 'D', 'TD', 'zv', 'A', 'B', 'Cp', 'pseudonym', 'nullifier', 'domainHash', 'sessionNonce', 'revealedScalars'];
  if (Object.keys(wire).sort().join() !== [...keys].sort().join()) throw new Error('wire-keys');
  if (wire.v !== 'a1') throw new Error('version');
  const revealed = {};
  for (const [k, v] of Object.entries(wire.revealedScalars)) revealed[Number(k)] = scalar(v);
  return {
    challengeId: wire.challengeId, purpose: wire.purpose, legA: parseLegA(wire.legA),
    D: g1(wire.D), TD: g1(wire.TD), zv: scalar(wire.zv), A: g1(wire.A), B: g2(wire.B), Cp: g1(wire.Cp),
    P: scalar(wire.pseudonym), Nf: scalar(wire.nullifier), dh: scalar(wire.domainHash), nonce: scalar(wire.sessionNonce), revealed,
  };
}

export async function verifyA1(pk, wire, expected, key, curve) {
  let parsed;
  try { parsed = parseA1(wire); } catch { return fail('parse'); }
  return verifyA1Parsed(pk, parsed, expected, key, curve);
}

export async function verifyA1Parsed(pk, parsed, expected, key, curve) {
  const t = {}; let t0 = performance.now();
  const { legA, D, TD, zv, A, B, Cp, P, Nf, dh, nonce, revealed } = parsed;
  const wire = parsed;
  if (wire.challengeId !== expected.challengeId) return fail('context');
  if (wire.purpose !== expected.purpose) return fail('purpose');
  if (dh !== expected.domainHash) return fail('domain');
  if (legA.revealedIdx.includes(0)) return fail('ms-revealed');

  const tr = transcriptA1({ keyPin: key.pinD1, ctx: expected, issuerPk: pk, domainHash: dh, revealed, legAcommits: [legA.Aprime, legA.Abar, legA.d, legA.C1, legA.C2], D, TD, pseudonym: P, nullifier: Nf, sessionNonce: nonce });
  const c = challengeModQ(tr);
  const ch = snarkBind(tr);
  const vh = bbs.verifyHidden(pk, legA, revealed, c);
  if (!vh.ok || vh.sMs === undefined) return fail('legA');
  // the link: Leg A's ms-response opens D together with z_v
  const lhsD = mul(key.ICms, vh.sMs).add(mul(key.delta1, zv));
  const rhsD = TD.add(mul(D, c));
  if (!lhsD.equals(rhsD)) return fail('link-D');
  t.legs = performance.now() - t0;

  t0 = performance.now();
  const ok = await groth16VerifyCommitted(curve, key.vk, [P, Nf, ch, dh, nonce], D, A, B, Cp);
  t.groth16 = performance.now() - t0;
  if (!ok) return fail('groth16');
  return { ok: true, nullifier: hex64(Nf), t };
}

/**
 * snarkjs's groth16Verify with ONE change: the committed public input's term is the point D
 * instead of ms·IC_ms. Same engine (ffjavascript multiExpAffine + pairingEq), so its time is
 * comparable with snarkjs.groth16.verify.
 */
export async function groth16VerifyCommitted(curve, vk, publics, D, A, B, Cp) {
  const n8 = curve.G1.F.n8;
  const IC = new Uint8Array(n8 * 2 * publics.length);
  const w = new Uint8Array(curve.Fr.n8 * publics.length);
  for (let i = 0; i < publics.length; i++) {
    if (publics[i] < 0n || publics[i] >= Q) return false;
    IC.set(curve.G1.fromObject(vk.IC[i + 1].map(BigInt)), i * n8 * 2);
    toRprLE(w, curve.Fr.n8 * i, publics[i], curve.Fr.n8);
  }
  let cpub = await curve.G1.multiExpAffine(IC, w);
  cpub = curve.G1.add(cpub, curve.G1.fromObject(vk.IC[0].map(BigInt)));
  cpub = curve.G1.add(cpub, curve.G1.fromObject(g1ToSnark(D).map(BigInt)));
  const pa = curve.G1.fromObject(g1ToSnark(A).map(BigInt));
  const pb = curve.G2.fromObject(g2ToSnark(B).map((r) => r.map(BigInt)));
  const pc = curve.G1.fromObject(g1ToSnark(Cp).map(BigInt));
  return curve.pairingEq(
    curve.G1.neg(pa), pb,
    cpub, curve.G2.fromObject(vk.vk_gamma_2.map((r) => r.map(BigInt))),
    pc, curve.G2.fromObject(vk.vk_delta_2.map((r) => r.map(BigInt))),
    curve.G1.fromObject(vk.vk_alpha_1.map(BigInt)), curve.G2.fromObject(vk.vk_beta_2.map((r) => r.map(BigInt))),
  );
}

function toRprLE(buff, o, x, n8) {
  for (let i = 0; i < n8; i++) { buff[o + i] = Number(x & 0xffn); x >>= 8n; }
}

export const _transcriptA1 = transcriptA1;

// ── sizes ────────────────────────────────────────────────────────────────────

/** Binary login size: every field sent, points compressed, scalars 32 B (same convention as bench-nym.mjs). */
export function binarySizeA1(wire) {
  const hidden = Object.keys(wire.legA.mHat).length;
  const legA = 5 * 48 + 4 * 32 + hidden * 32;
  const groth16 = 48 + 96 + 48;
  const link = 48 + 48 + 32;          // D, T_D, z_v
  const publics = 5 * 32;             // P, Nf, ch, dh, nonce (the circuit's public inputs other than ms)
  return { legA, groth16, link, publics, total: legA + groth16 + link + publics };
}

/**
 * CHANGED (new): the login as actual bytes, every wire field in a fixed order (strings and index lists
 * length-prefixed, points compressed, scalars 32 B big-endian). Used for the byte-level ms search and
 * the "as encoded" size. Unknown wire keys are not encoded (parseA1 refuses them anyway).
 */
export function encodeLoginBinary(wire) {
  const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, Number(n), false); return b; };
  const hx = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
  const a = wire.legA;
  const parts = [lp(utf8(wire.v)), lp(utf8(wire.challengeId)), lp(utf8(wire.purpose)),
    hx(a.Aprime), hx(a.Abar), hx(a.d), hx(a.C1), hx(a.C2), hx(a.eHat), hx(a.r2Hat), hx(a.r3Hat), hx(a.sHat), u32(a.L), u32(a.revealedIdx.length)];
  for (const i of a.revealedIdx) parts.push(u32(i));
  const hk = Object.keys(a.mHat).map(Number).sort((x, y) => x - y);
  parts.push(u32(hk.length));
  for (const k of hk) parts.push(u32(k), hx(a.mHat[String(k)]));
  parts.push(hx(wire.D), hx(wire.TD), hx(wire.zv), hx(wire.A), hx(wire.B), hx(wire.Cp),
    hx(wire.pseudonym), hx(wire.nullifier), hx(wire.domainHash), hx(wire.sessionNonce));
  const rk = Object.keys(wire.revealedScalars).map(Number).sort((x, y) => x - y);
  parts.push(u32(rk.length));
  for (const k of rk) parts.push(u32(k), hx(wire.revealedScalars[String(k)]));
  return concat(parts);
}

/** The HTTP body a migrated wallet would POST: { challengeId, package }. No proof/publicSignals fields. */
export const loginRequestBody = (wire) => ({ challengeId: wire.challengeId, package: wire });
