"use strict";
/**
 * bbs-noble.ts — Hand-rolled BBS+ over BLS12-381 (@noble/curves)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists
 * ---------------
 * HALP "Option 1" (see option1_hidden_ms_link_proof.md) binds a BBS+ credential
 * to a Groth16 SNARK via a cross-group equality proof on the master secret `ms`.
 * That binding needs two capabilities that `@mattrglobal/bbs-signatures` (sealed
 * WASM) does NOT expose:
 *   1. Blind issuance  — sign `message[0] = ms` without the issuer learning `ms`.
 *   2. A signature proof-of-knowledge that (a) accepts an EXTERNAL Fiat–Shamir
 *      challenge `c` and (b) RETURNS the hidden-`ms` response `s_ms = ρ_ms + c·ms`
 *      and its nonce `ρ_ms`, so the cross-group module can share `(c, ρ_ms, s_ms)`.
 * This module provides exactly those, on the BLS12-381 curve already in the stack.
 *
 * Scheme: classic BBS+ with signature (A, e, s) — the `h₀^s` blinding variant
 * (additive notation here; points are additive in @noble/curves). The `s` term is
 * required because blind issuance splits it as s = s' + s''.
 *
 *   B = g1 + s·h0 + Σ_{i=1..L} m_i·h_i        A = (1/(x+e))·B
 *   verify:  e(A, w + e·g2) = e(B, g2),  where w = x·g2 (public key)
 *
 * Index convention (keep consistent everywhere):
 *   code message index j (0-based) ↔ math m_{j+1} ↔ generator h_{j+1}
 *   h0 is the signature-blinding generator. ms lives at code index 0 (→ h_1).
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.curve = exports.ser = exports.ORDER = void 0;
exports.randScalar = randScalar;
exports.getGenerators = getGenerators;
exports.messageToScalar = messageToScalar;
exports.messagesToScalars = messagesToScalars;
exports.keyGen = keyGen;
exports.sign = sign;
exports.verify = verify;
exports.blindCommit = blindCommit;
exports.verifyBlindCommit = verifyBlindCommit;
exports.blindSign = blindSign;
exports.unblind = unblind;
exports.proveHiddenCommit = proveHiddenCommit;
exports.proveHiddenFinish = proveHiddenFinish;
exports.proveHidden = proveHidden;
exports.verifyHidden = verifyHidden;
const bls12_381_js_1 = require("@noble/curves/bls12-381.js");
const sha2_js_1 = require("@noble/hashes/sha2.js");
const utils_js_1 = require("@noble/hashes/utils.js");
// ─────────────────────────────────────────────────────────────────────────────
// Field & group primitives
// ─────────────────────────────────────────────────────────────────────────────
const Fr = bls12_381_js_1.bls12_381.fields.Fr;
const Fp12 = bls12_381_js_1.bls12_381.fields.Fp12;
/** BLS12-381 scalar field order (r_BLS). */
exports.ORDER = Fr.ORDER;
const G1 = bls12_381_js_1.bls12_381.G1.Point;
const G2 = bls12_381_js_1.bls12_381.G2.Point;
const g1 = G1.BASE;
const g2 = G2.BASE;
const GEN_DST = 'HALP_BBS_GENERATORS_V1';
// Field helpers (all reduce into [0, ORDER))
const fc = (x) => Fr.create(x);
const fAdd = (a, b) => Fr.add(fc(a), fc(b));
const fSub = (a, b) => Fr.sub(fc(a), fc(b));
const fMul = (a, b) => Fr.mul(fc(a), fc(b));
const fNeg = (a) => Fr.neg(fc(a));
const fInv = (a) => Fr.inv(fc(a));
const bytesToBig = (b) => {
    let x = 0n;
    for (const v of b)
        x = (x << 8n) | BigInt(v);
    return x;
};
/** Uniform-ish scalar in [0, ORDER): wide (48-byte) reduction to avoid 32-byte bias. */
function randScalar() {
    return fc(bytesToBig((0, utils_js_1.randomBytes)(48)));
}
function randNonzero() {
    let x = randScalar();
    while (x === 0n)
        x = randScalar();
    return x;
}
/** Scalar·G1 that tolerates a zero scalar (noble's multiply throws on 0). */
function mulG1(P, s) {
    const r = fc(s);
    return r === 0n ? G1.ZERO : P.multiply(r);
}
function mulG2(P, s) {
    const r = fc(s);
    return r === 0n ? G2.ZERO : P.multiply(r);
}
// ─────────────────────────────────────────────────────────────────────────────
// Deterministic generators  (h0, h1, …, hL)
// ─────────────────────────────────────────────────────────────────────────────
const _genCache = new Map();
/**
 * Returns [h0, h1, …, hn] derived deterministically via hash-to-curve.
 * Both signer and verifier call this with the same n → identical generators,
 * so no shared parameter file is needed.
 */
function getGenerators(n) {
    const cached = _genCache.get(n);
    if (cached)
        return cached;
    const hs = [];
    for (let i = 0; i <= n; i++) {
        const label = new TextEncoder().encode(`HALP_BBS_H_${i}`);
        hs.push(bls12_381_js_1.bls12_381.G1.hashToCurve(label, { DST: GEN_DST }));
    }
    _genCache.set(n, hs);
    return hs;
}
/**
 * Map message bytes → scalar (deterministic). Prototype mapping:
 * sha256(domainSep ‖ msg) reduced mod ORDER. Signer & verifier agree byte-for-byte.
 */
function messageToScalar(msg) {
    const tag = new TextEncoder().encode('HALP_BBS_MSG_V1');
    const h = (0, sha2_js_1.sha256)(concatBytes(tag, msg));
    return fc(bytesToBig(h));
}
function messagesToScalars(msgs) {
    return msgs.map(messageToScalar);
}
function concatBytes(...arrs) {
    let len = 0;
    for (const a of arrs)
        len += a.length;
    const out = new Uint8Array(len);
    let off = 0;
    for (const a of arrs) {
        out.set(a, off);
        off += a.length;
    }
    return out;
}
// ─────────────────────────────────────────────────────────────────────────────
// Key generation, signing, verification
// ─────────────────────────────────────────────────────────────────────────────
function keyGen() {
    const sk = randNonzero();
    return { sk, pk: mulG2(g2, sk) };
}
/** B = g1 + s·h0 + Σ_{i=1..L} scalars[i-1]·h_i */
function computeB(scalars, s) {
    const H = getGenerators(scalars.length);
    let B = g1.add(mulG1(H[0], s));
    for (let i = 0; i < scalars.length; i++) {
        B = B.add(mulG1(H[i + 1], scalars[i]));
    }
    return B;
}
function sign(sk, scalars) {
    const e = randScalar();
    const s = randScalar();
    const B = computeB(scalars, s);
    const A = mulG1(B, fInv(fAdd(sk, e)));
    return { A, e, s };
}
function verify(pk, sig, scalars) {
    if (sig.A.is0())
        return false;
    const B = computeB(scalars, sig.s);
    // e(A, w + e·g2) == e(B, g2)
    const lhs = bls12_381_js_1.bls12_381.pairing(sig.A, pk.add(mulG2(g2, sig.e)), true);
    const rhs = bls12_381_js_1.bls12_381.pairing(B, g2, true);
    return Fp12.eql(lhs, rhs);
}
// ─────────────────────────────────────────────────────────────────────────────
// Blind issuance  (design §3.2.1)
// ─────────────────────────────────────────────────────────────────────────────
function pokChallenge(C, T) {
    const tag = new TextEncoder().encode('HALP_BBS_BLINDCOMMIT_V1');
    return fc(bytesToBig((0, sha2_js_1.sha256)(concatBytes(tag, C.toBytes(true), T.toBytes(true)))));
}
/**
 * Holder step 1+2: C = sPrime·h0 + ms·h1, with a Schnorr PoK of (sPrime, ms).
 * The issuer never learns `ms` (C is perfectly hiding via sPrime).
 */
function blindCommit(ms) {
    const H = getGenerators(1); // need h0, h1
    const sPrime = randScalar();
    const C = mulG1(H[0], sPrime).add(mulG1(H[1], ms));
    // Schnorr PoK of (sPrime, ms): T = k0·h0 + k1·h1
    const k0 = randScalar();
    const k1 = randScalar();
    const T = mulG1(H[0], k0).add(mulG1(H[1], k1));
    const c = pokChallenge(C, T);
    const z0 = fAdd(k0, fMul(c, sPrime));
    const z1 = fAdd(k1, fMul(c, ms));
    return { C, sPrime, pok: { T, z0, z1 } };
}
/** Issuer-side check that the holder knows (sPrime, ms) opening C. */
function verifyBlindCommit(C, pok) {
    const H = getGenerators(1);
    const c = pokChallenge(C, pok.T);
    // z0·h0 + z1·h1 == T + c·C
    const lhs = mulG1(H[0], pok.z0).add(mulG1(H[1], pok.z1));
    const rhs = pok.T.add(mulG1(C, c));
    return lhs.equals(rhs);
}
/**
 * Issuer step 3: blind-sign. Folds in g1, the issuer's own messages, and the
 * issuer blinding s'', WITHOUT learning ms.
 *   B = C + g1 + sPP·h0 + Σ_{i≥2} issuerScalars·h_i
 *   A = (1/(x+e))·B
 * `issuerScalars` are messages m_2…m_L (code indices 1…L-1); ms is m_1 (index 0).
 */
function blindSign(sk, C, pok, issuerScalars) {
    if (!verifyBlindCommit(C, pok)) {
        throw new Error('blindSign: invalid commitment PoK');
    }
    const L = 1 + issuerScalars.length;
    const H = getGenerators(L);
    const e = randScalar();
    const sPP = randScalar();
    let B = C.add(g1).add(mulG1(H[0], sPP));
    for (let i = 0; i < issuerScalars.length; i++) {
        // issuer message k (0-based) → m_{k+2} → generator H[k+2]
        B = B.add(mulG1(H[i + 2], issuerScalars[i]));
    }
    const A = mulG1(B, fInv(fAdd(sk, e)));
    return { A, e, sPP };
}
/**
 * Holder step 4: unblind. s = sPrime + s''; reconstruct σ = (A, e, s) over the
 * FULL message vector [ms, ...issuerScalars] and verify it is a valid signature.
 */
function unblind(pk, partial, sPrime, allScalars) {
    const s = fAdd(sPrime, partial.sPP);
    const sig = { A: partial.A, e: partial.e, s };
    if (!verify(pk, sig, allScalars)) {
        throw new Error('unblind: reconstructed signature failed verification');
    }
    return sig;
}
/** Phase 1: produce first-round commitments (must be hashed into `c`). */
function proveHiddenCommit(sig, scalars, revealedIdx) {
    const L = scalars.length;
    const H = getGenerators(L);
    const revealedSet = new Set(revealedIdx);
    const hidden = [...Array(L).keys()].filter((i) => !revealedSet.has(i));
    const b = computeB(scalars, sig.s);
    const r1 = randNonzero();
    const r2 = randScalar();
    const r3 = fInv(r1);
    const Aprime = mulG1(sig.A, r1);
    const Abar = mulG1(b, r1).subtract(mulG1(Aprime, sig.e));
    const d = mulG1(b, r1).subtract(mulG1(H[0], r2));
    const sP = fSub(sig.s, fMul(r2, r3));
    // nonces
    const eT = randScalar();
    const r2T = randScalar();
    const r3T = randScalar();
    const sT = randScalar();
    const mT = {};
    for (const i of hidden)
        mT[i] = randScalar();
    // C1 = −eT·A' + r2T·h0
    const C1 = mulG1(Aprime, fNeg(eT)).add(mulG1(H[0], r2T));
    // C2 = r3T·d − sT·h0 − Σ_{i∈H} mT[i]·h_{i+1}
    let C2 = mulG1(d, r3T).subtract(mulG1(H[0], sT));
    for (const i of hidden)
        C2 = C2.subtract(mulG1(H[i + 1], mT[i]));
    const state = {
        Aprime, Abar, d, C1, C2,
        e: sig.e, r2, r3, sP,
        scalars, hidden, revealedIdx,
        eT, r2T, r3T, sT, mT,
    };
    // rhoMs = the ms-nonce (mT for code index 0); Leg C reuses it for link ① (only if ms is hidden).
    const rhoMs = mT[0] ?? 0n;
    return { commitments: [Aprime, Abar, d, C1, C2], state, rhoMs };
}
/** Phase 2: with external challenge `c`, produce responses + exposed (ρ_ms, sMs). */
function proveHiddenFinish(state, c) {
    const eHat = fAdd(state.eT, fMul(c, state.e));
    const r2Hat = fAdd(state.r2T, fMul(c, state.r2));
    const r3Hat = fAdd(state.r3T, fMul(c, state.r3));
    const sHat = fAdd(state.sT, fMul(c, state.sP));
    const mHat = {};
    for (const i of state.hidden) {
        mHat[i] = fAdd(state.mT[i], fMul(c, state.scalars[i]));
    }
    const proof = {
        Aprime: state.Aprime, Abar: state.Abar, d: state.d, C1: state.C1, C2: state.C2,
        eHat, r2Hat, r3Hat, sHat, mHat,
        revealedIdx: [...state.revealedIdx], L: state.scalars.length,
    };
    // ms is code index 0 (must be hidden for the cross-group binding)
    if (state.mT[0] === undefined) {
        throw new Error('proveHiddenFinish: ms (index 0) must be hidden to expose sMs');
    }
    return { proof, sMs: mHat[0], rhoMs: state.mT[0] };
}
/** Convenience single-shot: caller supplies the external challenge `c`. */
function proveHidden(sig, scalars, revealedIdx, c) {
    const { state } = proveHiddenCommit(sig, scalars, revealedIdx);
    return proveHiddenFinish(state, c);
}
/**
 * Verify a HiddenProof against external challenge `c` and the revealed scalars
 * (map: code-index → scalar). Returns the exposed `sMs` on success so a caller
 * can cross-check the cross-group binding.
 */
function verifyHidden(pk, proof, revealedScalars, c) {
    const L = proof.L;
    const H = getGenerators(L);
    const revealedSet = new Set(proof.revealedIdx);
    const hidden = [...Array(L).keys()].filter((i) => !revealedSet.has(i));
    // P1: A' ≠ 0 and e(A', w) == e(Abar, g2)
    if (proof.Aprime.is0())
        return { ok: false };
    const pA = bls12_381_js_1.bls12_381.pairing(proof.Aprime, pk, true);
    const pAbar = bls12_381_js_1.bls12_381.pairing(proof.Abar, g2, true);
    if (!Fp12.eql(pA, pAbar))
        return { ok: false };
    // R1: −eHat·A' + r2Hat·h0 == C1 + c·(Abar − d)
    const lhs1 = mulG1(proof.Aprime, fNeg(proof.eHat)).add(mulG1(H[0], proof.r2Hat));
    const rhs1 = proof.C1.add(mulG1(proof.Abar.subtract(proof.d), c));
    if (!lhs1.equals(rhs1))
        return { ok: false };
    // R2: T = g1 + Σ_{i∈R} m_i·h_{i+1}
    let T = g1;
    for (const i of proof.revealedIdx) {
        const mi = revealedScalars[i];
        if (mi === undefined)
            throw new Error(`verifyHidden: missing revealed scalar ${i}`);
        T = T.add(mulG1(H[i + 1], mi));
    }
    // lhs2 = r3Hat·d − sHat·h0 − Σ_{i∈H} mHat[i]·h_{i+1}
    let lhs2 = mulG1(proof.d, proof.r3Hat).subtract(mulG1(H[0], proof.sHat));
    for (const i of hidden) {
        const mh = proof.mHat[i];
        if (mh === undefined)
            return { ok: false };
        lhs2 = lhs2.subtract(mulG1(H[i + 1], mh));
    }
    const rhs2 = proof.C2.add(mulG1(T, c));
    if (!lhs2.equals(rhs2))
        return { ok: false };
    return { ok: true, sMs: proof.mHat[0] };
}
// ─────────────────────────────────────────────────────────────────────────────
// Minimal serialization helpers (compressed points + hex scalars)
// ─────────────────────────────────────────────────────────────────────────────
exports.ser = {
    g1ToHex: (p) => p.toHex(true),
    g1FromHex: (h) => G1.fromHex(h),
    g2ToHex: (p) => p.toHex(true),
    g2FromHex: (h) => G2.fromHex(h),
    scalarToHex: (x) => fc(x).toString(16).padStart(64, '0'),
    scalarFromHex: (h) => fc(BigInt('0x' + h)),
};
// Re-export the curve handles the cross-group module (Stage 2) will reuse,
// so Leg C commits on the SAME G1 / generators as Leg A.
exports.curve = { bls: bls12_381_js_1.bls12_381, G1, G2, g1, g2, Fr, Fp12, mulG1, mulG2, fAdd, fMul, fSub, fNeg, fInv, fc };
