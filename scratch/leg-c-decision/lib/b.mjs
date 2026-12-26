// Option B prototype: Leg C shortened to R = 2 repetitions with 64-bit challenges and a restart rule.
// Same statement and links as wallet-sdk/src/crossgroup-bounded.ts; same real circuit and key (Leg B
// unchanged, Num2Bits(129) kept); real Leg A (bbs-noble); real pinned prover.
//
//   k_i ←$ [0, 2^250)  (integer)    c_i = SHA256("HALP_CG_B_PROTO" ‖ c ‖ params ‖ i) mod 2^64
//   z_i = k_i + c_i·ms  over ℤ      send only if BOTH z_i ∈ [2^192, 2^250); otherwise restart the
//   commit step of Legs A AND C with all-new nonces (they share ρ_ms, G-10).
//   Verifier: z_i ∈ [2^192, 2^250) and the two group equations, plus link ① under c.
//   Binding condition: 2^250 + 2^(129+64) < ℓ_J  (circuit range check Num2Bits(129) stays).
import { bbs, cgb, jj, ao, Q, L_J, s32, hex64, utf8, lp, concat, big, sha256, snarkBind, G1 } from './common.mjs';

const { G_BLS, H_BLS, cL, cR, randBits } = cgb._internals;
const { fAdd, fMul } = bbs.curve;

export const PARAMS_B = { t: 128, lc: 64, lo: 192, hi: 250, R: 2, B: 129 };
export function assertParamsB(p = PARAMS_B) {
  if ((1n << BigInt(p.hi)) + (1n << BigInt(p.B + p.lc)) >= L_J) throw new Error('binding condition 2^hi + 2^(B+λc) < ℓ_J fails');
  if (p.t + p.lc > p.lo) throw new Error('c_i·ms can exceed the lower bound: honest z_i < 2^lo leaks');
  if (p.R * p.lc < 128) throw new Error('challenge space < 2^128');
  if (p.t > p.B) throw new Error('t above the circuit range check');
}
assertParamsB();
const LO = 1n << BigInt(PARAMS_B.lo), HI = 1n << BigInt(PARAMS_B.hi);

const randL = () => cL(randBits(384));
const randR = () => cR(randBits(384));
const mulG = (P, s) => (s === 0n ? G1.ZERO : P.multiply(s));
const blsCommit = (v, b) => mulG(G_BLS, cR(v)).add(mulG(H_BLS, cR(b)));

function paramBytes(p) {
  const b = new Uint8Array(20), dv = new DataView(b.buffer);
  dv.setUint32(0, p.t); dv.setUint32(4, p.lc); dv.setUint32(8, p.lo); dv.setUint32(12, p.hi); dv.setUint32(16, p.R);
  return b;
}

export function repChallengesB(c, p = PARAMS_B) {
  const mask = (1n << BigInt(p.lc)) - 1n;
  const base = concat([utf8('HALP_CG_B_PROTO'), s32(cL(c)), paramBytes(p)]);
  return Array.from({ length: p.R }, (_, i) => {
    const b = new Uint8Array(base.length + 4); b.set(base); new DataView(b.buffer).setUint32(base.length, i);
    return big(sha256(b)) & mask;
  });
}

function legCBytes(Pbls, Cbj, Tlink, reps, p = PARAMS_B) {
  const parts = [utf8('HALP_CROSSGROUP_B_PROTO'), paramBytes(p), Pbls.toBytes(true), jj.pack(jj.fromPt(Cbj)), Tlink.toBytes(true)];
  for (const r of reps) parts.push(r.Tbls.toBytes(true), jj.pack(jj.fromPt(r.Tbj)));
  return concat(parts);
}

/** Commit step of Leg C (B). `hooks.kMs(i)` is a TEST-ONLY override to force a restart. */
export function proveCommitB(ms, rhoMs, hooks = {}) {
  if (ms < 0n || ms >= 1n << BigInt(PARAMS_B.t)) throw new Error('ms must be < 2^128');
  const rho = randL(), tau = randR();
  const Pbls = blsCommit(ms, tau);
  const Cbj = jj.toPt(jj.commit(ms, rho));
  const reps = Array.from({ length: PARAMS_B.R }, (_, i) => {
    const kMs = hooks.kMs?.(i) ?? randBits(PARAMS_B.hi); // uniform on [0, 2^250)
    const kRho = randL(), kTau = randR();
    return { kMs, kRho, kTau, Tbls: blsCommit(kMs, kTau), Tbj: jj.toPt(jj.commit(kMs, kRho)) };
  });
  const rhoT = randR();
  const Tlink = mulG(G_BLS, cR(rhoMs)).add(mulG(H_BLS, rhoT));
  const state = { ms, rho, tau, Pbls, Cbj, rhoT, Tlink, reps, finished: false };
  return { state, commitBytes: legCBytes(Pbls, Cbj, Tlink, reps), Cbj, r: rho };
}

/** Respond, or report an abort. Either way the state is consumed and its nonces dropped. */
export function proveFinishB(state, c) {
  if (state.finished) throw new Error('Leg C (B) state already used (G-10)');
  state.finished = true;
  const ch = repChallengesB(c);
  const z = state.reps.map((r, i) => r.kMs + ch[i] * state.ms);
  const inWindow = z.every((x) => x >= LO && x < HI);
  let out = null;
  if (inWindow) {
    out = {
      Pbls: state.Pbls, Cbj: state.Cbj, Tlink: state.Tlink, zt: fAdd(state.rhoT, fMul(cL(c), state.tau)),
      reps: state.reps.map((r, i) => ({ Tbls: r.Tbls, Tbj: r.Tbj, zMs: z[i], zRho: cL(r.kRho + ch[i] * state.rho), zTau: cR(r.kTau + ch[i] * state.tau) })),
    };
  }
  state.rhoT = 0n; for (const r of state.reps) r.kMs = r.kRho = r.kTau = 0n;
  return out; // null = abort: nothing from this attempt may be sent
}

export function verifyCrossGroupB(proof, c, sMs) {
  if (proof.reps.length !== PARAMS_B.R) return false;
  const cc = cL(c), ch = repChallengesB(cc);
  let Cbj; try { Cbj = jj.fromPt(proof.Cbj); Cbj.assertValidity(); } catch { return false; }
  for (let i = 0; i < PARAMS_B.R; i++) {
    const rp = proof.reps[i];
    if (rp.zMs < LO || rp.zMs >= HI) return false;           // the window: soundness (upper) and ZK (both ends)
    if (rp.zRho < 0n || rp.zRho >= L_J || rp.zTau < 0n || rp.zTau >= Q) return false;
    let Tbj; try { Tbj = jj.fromPt(rp.Tbj); Tbj.assertValidity(); } catch { return false; }
    if (!jj.mul(jj.G_J, rp.zMs).add(jj.mul(jj.H_J, rp.zRho)).equals(Tbj.add(jj.mul(Cbj, ch[i])))) return false;
    if (!mulG(G_BLS, rp.zMs).add(mulG(H_BLS, rp.zTau)).equals(rp.Tbls.add(mulG(proof.Pbls, ch[i])))) return false;
  }
  return mulG(G_BLS, cR(sMs)).add(mulG(H_BLS, proof.zt)).equals(proof.Tlink.add(mulG(proof.Pbls, cc)));
}

// ── orchestration (mirrors auth-orchestrator.ts; transcript version bumped) ──────────────────────

const PURPOSE_TAG = { login: 'HALP_LOGIN', 'self-revoke': 'HALP_SELF_REVOKE' };
function transcriptB({ ctx, issuerPk, domainHash, revealed, legAcommits, legCBytes: lcb, pseudonym, nullifier, sessionNonce }) {
  const parts = [lp(utf8('HALP_AUTH_B_PROTO')), lp(utf8(PURPOSE_TAG[ctx.purpose])), lp(utf8(ctx.challengeId)), s32(BigInt('0x' + ctx.challenge)), lp(issuerPk.toBytes(true)), s32(domainHash)];
  const idx = Object.keys(revealed).map(Number).sort((a, b) => a - b);
  const n = new Uint8Array(4); new DataView(n.buffer).setUint32(0, idx.length); parts.push(n);
  for (const i of idx) { const ib = new Uint8Array(4); new DataView(ib.buffer).setUint32(0, i); parts.push(ib, s32(revealed[i])); }
  for (const p of legAcommits) parts.push(p.toBytes(true));
  parts.push(lp(lcb), s32(pseudonym), s32(nullifier), s32(sessionNonce));
  return concat(parts);
}
const fsc = (t) => cL(big(sha256(t)));

/**
 * Wallet: Legs A + C (B) under one challenge, with the restart rule. Returns the package, the
 * SNARK inputs (prover side only), and `attempts`. `hooks.kMs(attempt, i)` is TEST-ONLY.
 * `hooks.onAttempt(info)` sees only public first-round values (for the nonce-reuse test).
 */
export function proveAuthB(input, hooks = {}) {
  const { ctx, pk, sig, ms, scalars, revealedIdx, pseudonym, nullifier, domainHash, sessionNonce } = input;
  const revealed = {}; for (const i of revealedIdx) revealed[i] = scalars[i];
  for (let attempt = 1; attempt <= 64; attempt++) {
    const a = bbs.proveHiddenCommit(sig, scalars, revealedIdx); // fresh Leg A nonces every attempt
    const cC = proveCommitB(ms, a.rhoMs, { kMs: hooks.kMs ? (i) => hooks.kMs(attempt, i) : undefined });
    const tr = transcriptB({ ctx, issuerPk: pk, domainHash, revealed, legAcommits: a.commitments, legCBytes: cC.commitBytes, pseudonym, nullifier, sessionNonce });
    const c = fsc(tr);
    hooks.onAttempt?.({ attempt, legAcommits: a.commitments.map((p) => p.toHex(true)), legC: Buffer.from(cC.commitBytes).toString('hex'), c });
    const legC = proveFinishB(cC.state, c);
    if (!legC) {
      // Abort: Leg A's state answered no challenge; drop it so it can never answer one.
      a.state.finished = true; a.state.eT = a.state.r2T = a.state.r3T = a.state.sT = 0n;
      for (const k of Object.keys(a.state.mT)) a.state.mT[k] = 0n;
      continue;
    }
    const aFin = bbs.proveHiddenFinish(a.state, c);
    const pkg = {
      challengeId: ctx.challengeId, purpose: ctx.purpose, legA: aFin.proof, legC,
      commitmentX: hex64(cC.Cbj.x), commitmentY: hex64(cC.Cbj.y),
      pseudonym: hex64(pseudonym), nullifier: hex64(nullifier), domainHash: hex64(domainHash), sessionNonce: hex64(sessionNonce),
      revealedScalars: Object.fromEntries(revealedIdx.map((i) => [i, hex64(scalars[i])])),
    };
    const circuit = {
      pseudonym: pseudonym.toString(), nullifier: nullifier.toString(), commitmentX: cC.Cbj.x.toString(), commitmentY: cC.Cbj.y.toString(),
      challenge: snarkBind(tr).toString(), domainHash: domainHash.toString(), sessionNonce: sessionNonce.toString(),
      masterSecret: ms.toString(), blindingFactor: cC.r.toString(),
    };
    return { pkg, circuit, attempts: attempt };
  }
  throw new Error('64 restarts in a row: the abort probability is 2^-57 per attempt, so something is wrong');
}

/** Verifier: mirrors ao.verifyLogin (domain, publics == package, C_bj == SNARK, ch, Legs A + C). Groth16 stays with snarkjs. */
export function verifyLoginB(pk, pkg, publicSignals, expected) {
  const SIG = Object.fromEntries(ao.PUBLIC_SIGNAL_ORDER.map((n, i) => [n, i]));
  if (!Array.isArray(publicSignals) || publicSignals.length !== 7) return { ok: false, reason: 'publicSignals-shape' };
  let ps; try { ps = publicSignals.map((x) => { if (!/^[0-9]+$/.test(x)) throw 0; return BigInt(x); }); } catch { return { ok: false, reason: 'publicSignals-shape' }; }
  if (ps.some((x) => x >= Q)) return { ok: false, reason: 'publicSignals-range' };
  const H = (h) => BigInt('0x' + h);
  if (H(pkg.domainHash) !== expected.domainHash) return { ok: false, reason: 'domain-transcript' };
  if (ps[SIG.domainHash] !== expected.domainHash) return { ok: false, reason: 'domain-snark' };
  if (ps[SIG.pseudonym] !== H(pkg.pseudonym)) return { ok: false, reason: 'pseudonym' };
  if (ps[SIG.nullifier] !== H(pkg.nullifier)) return { ok: false, reason: 'nullifier' };
  if (ps[SIG.sessionNonce] !== H(pkg.sessionNonce)) return { ok: false, reason: 'sessionNonce' };
  if (ps[SIG.commitmentX] !== pkg.legC.Cbj.x || ps[SIG.commitmentY] !== pkg.legC.Cbj.y) return { ok: false, reason: 'Cbj-snark' };
  if (H(pkg.commitmentX) !== pkg.legC.Cbj.x || H(pkg.commitmentY) !== pkg.legC.Cbj.y) return { ok: false, reason: 'Cbj-package' };
  if (pkg.challengeId !== expected.challengeId) return { ok: false, reason: 'context' };
  if (pkg.purpose !== expected.purpose) return { ok: false, reason: 'purpose' };
  const revealed = {}; for (const [k, v] of Object.entries(pkg.revealedScalars)) revealed[Number(k)] = H(v);
  const a = pkg.legA;
  const tr = transcriptB({ ctx: expected, issuerPk: pk, domainHash: H(pkg.domainHash), revealed, legAcommits: [a.Aprime, a.Abar, a.d, a.C1, a.C2],
    legCBytes: legCBytes(pkg.legC.Pbls, pkg.legC.Cbj, pkg.legC.Tlink, pkg.legC.reps), pseudonym: H(pkg.pseudonym), nullifier: H(pkg.nullifier), sessionNonce: H(pkg.sessionNonce) });
  if (ps[SIG.challenge] !== snarkBind(tr)) return { ok: false, reason: 'snark-challenge' };
  const c = fsc(tr);
  const vh = bbs.verifyHidden(pk, a, revealed, c);
  if (!vh.ok) return { ok: false, reason: 'legA' };
  if (!verifyCrossGroupB(pkg.legC, c, vh.sMs)) return { ok: false, reason: 'legC' };
  return { ok: true };
}

/** Wire bytes of Leg C (B): header P_bls 48 ‖ C_bj 32 ‖ T_link 48 ‖ z_t 32, per rep T_bls 48 ‖ T_bj 32 ‖ z 32 ‖ z_ρ 32 ‖ z_τ 32. */
export const legCSizeB = () => 160 + PARAMS_B.R * (48 + 32 + 32 + 32 + 32);
export function serializeLegCB(p) {
  const be = (x, n) => Uint8Array.from(Buffer.from(x.toString(16).padStart(2 * n, '0'), 'hex'));
  const parts = [p.Pbls.toBytes(true), jj.pack(jj.fromPt(p.Cbj)), p.Tlink.toBytes(true), be(p.zt, 32)];
  for (const r of p.reps) parts.push(r.Tbls.toBytes(true), jj.pack(jj.fromPt(r.Tbj)), be(r.zMs, 32), be(r.zRho, 32), be(r.zTau, 32));
  return concat(parts);
}
export const _b = { LO, HI, transcriptB, legCBytes, fsc, blsCommit, randL, randR };
