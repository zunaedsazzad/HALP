// "Option 0 + combined check": the CURRENT login package (real ao.proveAuth, real circuit and key),
// verified with every equation folded into one random-weight check per group:
//   G1 (BLS12-381): Leg A R1, R2; Leg C's 8 BLS halves; link ①          → one MSM, must be 0
//   Jubjub:         Leg C's 8 Jubjub halves                             → one MSM, must be 0
//   pairings:       Leg A e(A',pk)=e(Ā,g2) and Groth16                   → one 5-pair product, one final exp.
// Small-exponent batch test: 128-bit weights drawn by the verifier AFTER it has the proof, so a
// false equation survives with probability ≤ 2^-128 per group. Non-crypto checks are the same as
// ao.verifyLogin (domain, publics == package, C_bj == SNARK input, SNARK challenge, ranges).
import { ao, bbs, cgb, jj, Q, L_J, G1, G2, bls, pippenger, rand128, g1FromSnark, g2FromSnark } from './common.mjs';

const { G_BLS, H_BLS, cL } = cgb._internals;
const JP = jj.G_J.constructor;
const modr = (x) => ((x % Q) + Q) % Q;
const modl = (x) => ((x % L_J) + L_J) % L_J;
const w128 = () => { let w; do w = rand128(); while (w === 0n); return w; };

/** Returns { ok, reason, t: { legs, pairing } }. `curve` = snarkjs's ffjavascript BLS12-381 engine. */
export async function verifyCombined0(pk, pkg, publicSignals, proof, expected, vk, curve, params = cgb.PARAMS_DEFAULT) {
  const t = {}; let t0 = performance.now();
  const SIG = Object.fromEntries(ao.PUBLIC_SIGNAL_ORDER.map((n, i) => [n, i]));
  if (!Array.isArray(publicSignals) || publicSignals.length !== 7) return { ok: false, reason: 'publicSignals-shape' };
  let ps; try { ps = publicSignals.map((x) => { if (!/^[0-9]+$/.test(x)) throw 0; return BigInt(x); }); } catch { return { ok: false, reason: 'publicSignals-shape' }; }
  if (ps.some((x) => x >= Q)) return { ok: false, reason: 'publicSignals-range' };
  const H = (h) => BigInt('0x' + h);
  if (H(pkg.domainHash) !== expected.domainHash) return { ok: false, reason: 'domain-transcript' };
  if (ps[SIG.domainHash] !== expected.domainHash) return { ok: false, reason: 'domain-snark' };
  if (ps[SIG.pseudonym] !== H(pkg.pseudonym) || ps[SIG.nullifier] !== H(pkg.nullifier) || ps[SIG.sessionNonce] !== H(pkg.sessionNonce)) return { ok: false, reason: 'publics' };
  if (ps[SIG.commitmentX] !== pkg.legC.Cbj.x || ps[SIG.commitmentY] !== pkg.legC.Cbj.y) return { ok: false, reason: 'Cbj-snark' };
  if (H(pkg.commitmentX) !== pkg.legC.Cbj.x || H(pkg.commitmentY) !== pkg.legC.Cbj.y) return { ok: false, reason: 'Cbj-package' };
  if (pkg.challengeId !== expected.challengeId || pkg.purpose !== expected.purpose) return { ok: false, reason: 'context' };
  const ctx = { challengeId: expected.challengeId, challenge: expected.challenge, purpose: expected.purpose };
  let c, ch;
  try { c = ao.fiatShamirChallenge(pk, pkg, ctx); ch = ao.snarkChallenge(pk, pkg, ctx); } catch { return { ok: false, reason: 'legC' }; }
  if (ps[SIG.challenge] !== ch) return { ok: false, reason: 'snark-challenge' };

  // ── Leg A + Leg C, G1 part ──
  const a = pkg.legA;
  if (a.Aprime.is0()) return { ok: false, reason: 'legA' };
  const L = a.L;
  const Hs = bbs.getGenerators(L);
  const revSet = new Set(a.revealedIdx);
  const hidden = [...Array(L).keys()].filter((i) => !revSet.has(i));
  const sMs = a.mHat[0];
  if (sMs === undefined) return { ok: false, reason: 'legA' };
  const lc = pkg.legC;
  if (lc.reps.length !== params.R) return { ok: false, reason: 'legC' };
  const cc = cL(c);
  const chs = cgb.repChallenges(cc, params);
  const bound = cgb.zBound(params);
  for (const rp of lc.reps) {
    if (rp.zMs < 0n || rp.zMs >= bound || rp.zRho < 0n || rp.zRho >= L_J || rp.zTau < 0n || rp.zTau >= Q) return { ok: false, reason: 'legC' };
  }
  const pts = [], scs = [];
  const add = (P, s) => { pts.push(P); scs.push(modr(s)); };
  const w1 = w128(), w2 = w128(), wl = w128();
  // R1: −ê·A' + r̂2·h0 − C1 − c·Ā + c·d = 0
  add(a.Aprime, -w1 * a.eHat); add(a.C1, -w1); add(a.Abar, -w1 * c);
  // R2: r̂3·d − ŝ·h0 − Σ_H m̂_i·h_{i+1} − C2 − c·g1 − Σ_R c·m_i·h_{i+1} = 0
  add(a.d, w1 * c + w2 * a.r3Hat);
  add(Hs[0], w1 * a.r2Hat - w2 * a.sHat);
  for (const i of hidden) add(Hs[i + 1], -w2 * a.mHat[i]);
  add(a.C2, -w2); add(bbs.curve.g1, -w2 * c);
  for (const i of a.revealedIdx) add(Hs[i + 1], -w2 * c * H(pkg.revealedScalars[i]));
  // Leg C BLS halves and link ①
  let gB = wl * sMs, hB = wl * lc.zt, pB = -wl * cc;
  add(lc.Tlink, -wl);
  const jPts = [], jScs = []; let gJ = 0n, hJ = 0n, cJ = 0n;
  let Cbj; try { Cbj = jj.fromPt(lc.Cbj); Cbj.assertValidity(); if (!Cbj.isTorsionFree()) throw 0; } catch { return { ok: false, reason: 'legC' }; }
  for (let i = 0; i < params.R; i++) {
    const rp = lc.reps[i]; const wb = w128(), wj = w128();
    gB += wb * rp.zMs; hB += wb * rp.zTau; pB -= wb * chs[i]; add(rp.Tbls, -wb);
    let Tbj; try { Tbj = jj.fromPt(rp.Tbj); Tbj.assertValidity(); if (!Tbj.isTorsionFree()) throw 0; } catch { return { ok: false, reason: 'legC' }; }
    gJ += wj * rp.zMs; hJ += wj * rp.zRho; cJ -= wj * chs[i]; jPts.push(Tbj); jScs.push(modl(-wj));
  }
  add(G_BLS, gB); add(H_BLS, hB); add(lc.Pbls, pB);
  const nz = pts.map((P, i) => [P, scs[i]]).filter(([, s]) => s !== 0n);
  const sumG1 = pippenger(G1, nz.map(([P]) => P), nz.map(([, s]) => s));
  if (!sumG1.is0()) return { ok: false, reason: 'batch-G1' };
  jPts.push(jj.G_J, jj.H_J, Cbj); jScs.push(modl(gJ), modl(hJ), modl(cJ));
  const jnz = jPts.map((P, i) => [P, jScs[i]]).filter(([, s]) => s !== 0n);
  const sumJ = pippenger(JP, jnz.map(([P]) => P), jnz.map(([, s]) => s));
  if (!sumJ.is0()) return { ok: false, reason: 'batch-Jubjub' };
  t.legs = performance.now() - t0;

  // ── one multi-pairing: w_p·[e(A',pk)·e(−Ā,g2)] · [e(−A,B)·e(α,β)·e(vk_x,g2)·e(C,δ2)] = 1 ──
  t0 = performance.now();
  const wp = w128();
  const n8 = curve.G1.F.n8;
  const IC = new Uint8Array(n8 * 2 * 7), wv = new Uint8Array(curve.Fr.n8 * 7);
  for (let i = 0; i < 7; i++) { IC.set(curve.G1.fromObject(vk.IC[i + 1].map(BigInt)), i * n8 * 2); le(wv, curve.Fr.n8 * i, ps[i], curve.Fr.n8); }
  let vkx = await curve.G1.multiExpAffine(IC, wv);
  vkx = curve.G1.add(vkx, curve.G1.fromObject(vk.IC[0].map(BigInt)));
  const toF1 = (P) => { const q = P.toAffine(); return curve.G1.fromObject([q.x, q.y, 1n]); };
  const toF2 = (P) => { const q = P.toAffine(); return curve.G2.fromObject([[q.x.c0, q.x.c1], [q.y.c0, q.y.c1], [1n, 0n]]); };
  const wA = curve.G1.timesScalar(toF1(a.Aprime), wp);
  const wAbar = curve.G1.timesScalar(toF1(a.Abar), wp);
  const pa = curve.G1.fromObject(proof.pi_a.map(BigInt)), pb = curve.G2.fromObject(proof.pi_b.map((r) => r.map(BigInt))), pc = curve.G1.fromObject(proof.pi_c.map(BigInt));
  if (!curve.G1.isValid(pa) || !curve.G2.isValid(pb) || !curve.G1.isValid(pc)) return { ok: false, reason: 'groth16' };
  const ok = await curve.pairingEq(
    wA, toF2(pk),
    curve.G1.neg(pa), pb,
    curve.G1.sub(vkx, wAbar), curve.G2.fromObject(vk.vk_gamma_2.map((r) => r.map(BigInt))),
    pc, curve.G2.fromObject(vk.vk_delta_2.map((r) => r.map(BigInt))),
    curve.G1.fromObject(vk.vk_alpha_1.map(BigInt)), curve.G2.fromObject(vk.vk_beta_2.map((r) => r.map(BigInt))),
  );
  t.pairing = performance.now() - t0;
  if (!ok) return { ok: false, reason: 'batch-pairing' };
  return { ok: true, t };
}
function le(buff, o, x, n8) { for (let i = 0; i < n8; i++) { buff[o + i] = Number(x & 0xffn); x >>= 8n; } }
// γ2 is the G2 generator in our key (checked in the report), which is why e(vk_x − w·Ā, γ2) merges the two g2 terms.
export const _assertGammaIsG2 = (vk) => g2FromSnark(vk.vk_gamma_2).equals(G2.BASE);
void bls; void g1FromSnark;
