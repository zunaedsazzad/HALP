"use strict";
/**
 * auth-orchestrator.ts — HALP Option 1 authentication-time binding (Stage 4)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Ties the three legs together under ONE Fiat–Shamir challenge (design §3.5):
 *
 *   Leg A — bbs-noble hidden-ms proof of the credential signature (hides ms)
 *   Leg B — Groth16 SNARK: opens C_bj and derives pseudonym/nullifier (EXISTING circuit)
 *   Leg C — cross-group equality: proves Leg A's ms == Leg B's C_bj ms
 *
 *   c = H( legA first-round commitments ‖ legC commit bytes ‖ pseudonym ‖ nullifier
 *          ‖ domainHash ‖ sessionNonce ) mod ℓ
 *
 * This module owns Legs A + C and the shared challenge, and surfaces (C_bj, r) so
 * the caller can drive the existing SNARK (Leg B) with commitmentX/Y = C_bj and
 * blindingFactor = r. The verifier here checks A + C + the shared challenge and the
 * C_bj↔SNARK-public-input consistency; the Groth16 verification itself stays in the
 * existing verifier service.
 *
 * Leg C has two interchangeable backends, selected per call by `LegCConfig`:
 *
 *   'bounded' (default) — crossgroup-bounded.ts. One sigma protocol with a
 *                         range-checked response, given ms < 2^t. ~12 ms / 844 B.
 *   'bits'              — crossgroup-eq-bits.ts. The original Chase–Ganesh–Mohassel
 *                         bit decomposition, kept as the measured baseline for the
 *                         evaluation. ~13.7 s / 97.8 KiB. Requires `await bits.init()`
 *                         before use.
 *
 * The two are wire-incompatible by construction, and the choice is verifier policy:
 * `verifyAuth` uses its own config, never anything read off the proof.
 */
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.PARAMS_CONSERVATIVE_CG = exports.PARAMS_BALANCED_CG = exports.PARAMS_DEFAULT_CG = exports.LEGC_DEFAULT = void 0;
exports.proveAuth = proveAuth;
exports.snarkLegBInputs = snarkLegBInputs;
exports.verifyAuth = verifyAuth;
const bbs = __importStar(require("./bbs-noble"));
const bounded = __importStar(require("./crossgroup-bounded"));
const bits = __importStar(require("./crossgroup-eq-bits"));
const sha2_js_1 = require("@noble/hashes/sha2.js");
const cL = bounded._internals.cL;
exports.LEGC_DEFAULT = { kind: 'bounded' };
// Re-exported so callers can name a parameter set without importing the Leg C module.
exports.PARAMS_DEFAULT_CG = bounded.PARAMS_DEFAULT;
exports.PARAMS_BALANCED_CG = bounded.PARAMS_BALANCED;
exports.PARAMS_CONSERVATIVE_CG = bounded.PARAMS_CONSERVATIVE;
function legCBackend(cfg) {
    if (cfg.kind === 'bounded') {
        const p = cfg.params ?? bounded.PARAMS_DEFAULT;
        return {
            proveCommit: (ms, rhoMs) => bounded.proveCommit(ms, rhoMs, p),
            proveFinish: (st, c, sMs) => bounded.proveFinish(st, c, sMs),
            verify: (pf, c, sMs) => bounded.verifyCrossGroup(pf, c, sMs, p),
            transcriptFromProof: (pf) => bounded.transcriptFromProof(pf, p),
        };
    }
    const nbits = cfg.nbits ?? bits.NBITS;
    return {
        proveCommit: (ms, rhoMs) => bits.proveCommit(ms, rhoMs, nbits),
        proveFinish: (st, c, sMs) => bits.proveFinish(st, c, sMs),
        verify: (pf, c, sMs) => {
            const p = pf;
            // The bits backend derives nbits from the proof, so pin it to policy here.
            if (p.bits.length !== nbits)
                return false;
            return bits.verifyCrossGroup(p, c, sMs);
        },
        transcriptFromProof: (pf) => bits.transcriptFromProof(pf),
    };
}
// ── Challenge ─────────────────────────────────────────────────────────────────
const g1b = (p) => p.toBytes(true);
// 32-byte big-endian. All scalars here are reduced into [0, r_BLS) < 2^256.
const s32 = (x) => Uint8Array.from(Buffer.from(x.toString(16).padStart(64, '0'), 'hex'));
function authChallenge(legAcommits, legCBytes, pseudonym, nullifier, domainHash, sessionNonce) {
    const parts = [new TextEncoder().encode('HALP_AUTH_V1')];
    for (const p of legAcommits)
        parts.push(g1b(p));
    parts.push(legCBytes, s32(pseudonym), s32(nullifier), s32(domainHash), s32(sessionNonce));
    let len = 0;
    for (const p of parts)
        len += p.length;
    const buf = new Uint8Array(len);
    let o = 0;
    for (const p of parts) {
        buf.set(p, o);
        o += p.length;
    }
    return cL(BigInt('0x' + Buffer.from((0, sha2_js_1.sha256)(buf)).toString('hex')));
}
// ── Prover (wallet) ───────────────────────────────────────────────────────────
function proveAuth(input) {
    const legC = legCBackend(input.legC ?? exports.LEGC_DEFAULT);
    if (input.revealedIdx.includes(0))
        throw new Error('proveAuth: ms (index 0) must stay hidden');
    // Phase 1: first-round commitments for Legs A and C (C shares Leg A's ms-nonce).
    const a = bbs.proveHiddenCommit(input.sig, input.scalars, input.revealedIdx);
    const cC = legC.proveCommit(input.ms, a.rhoMs);
    // Single challenge over everything.
    const c = authChallenge(a.commitments, cC.commitBytes, input.pseudonym, input.nullifier, input.domainHash, input.sessionNonce);
    // Phase 2: responses. Leg C reuses Leg A's sMs for link ①.
    const aFin = bbs.proveHiddenFinish(a.state, c);
    const cFin = legC.proveFinish(cC.state, c, aFin.sMs);
    const revealedScalars = {};
    for (const i of input.revealedIdx)
        revealedScalars[i] = bbs.ser.scalarToHex(input.scalars[i]);
    return {
        legA: aFin.proof,
        legC: cFin,
        commitmentX: cC.Cbj.x.toString(16).padStart(64, '0'),
        commitmentY: cC.Cbj.y.toString(16).padStart(64, '0'),
        blindingFactorHex: bbs.ser.scalarToHex(cC.r),
        pseudonym: bbs.ser.scalarToHex(input.pseudonym),
        nullifier: bbs.ser.scalarToHex(input.nullifier),
        domainHash: bbs.ser.scalarToHex(input.domainHash),
        sessionNonce: bbs.ser.scalarToHex(input.sessionNonce),
        revealedScalars,
    };
}
/** Inputs to feed the existing Groth16 generator (Leg B). C_bj is per-session fresh. */
function snarkLegBInputs(pkg) {
    return {
        commitmentX: pkg.commitmentX,
        commitmentY: pkg.commitmentY,
        blindingFactor: pkg.blindingFactorHex,
        pseudonym: pkg.pseudonym,
        nullifier: pkg.nullifier,
        domainHash: pkg.domainHash,
        sessionNonce: pkg.sessionNonce,
    };
}
/**
 * Verify Legs A + C and the shared challenge. (Leg B Groth16 verification is done
 * by the existing verifier; pass its public commitment via `snarkCommitment` to
 * enforce C_bj consistency — design §3.4 ③.)
 */
function verifyAuth(pk, pkg, snarkCommitment, legCConfig = exports.LEGC_DEFAULT) {
    const legC = legCBackend(legCConfig);
    const pseudonym = bbs.ser.scalarFromHex(pkg.pseudonym);
    const nullifier = bbs.ser.scalarFromHex(pkg.nullifier);
    const domainHash = bbs.ser.scalarFromHex(pkg.domainHash);
    const sessionNonce = bbs.ser.scalarFromHex(pkg.sessionNonce);
    // Recompute the shared challenge from the proof objects.
    const legAcommits = [pkg.legA.Aprime, pkg.legA.Abar, pkg.legA.d, pkg.legA.C1, pkg.legA.C2];
    // Fails closed if the package's Leg C is not the shape this verifier's policy expects.
    let legCBytes;
    try {
        legCBytes = legC.transcriptFromProof(pkg.legC);
    }
    catch {
        return { ok: false, reason: 'legC' };
    }
    const c = authChallenge(legAcommits, legCBytes, pseudonym, nullifier, domainHash, sessionNonce);
    // Leg A: hidden-ms credential proof.
    const revealed = {};
    for (const [k, v] of Object.entries(pkg.revealedScalars))
        revealed[Number(k)] = bbs.ser.scalarFromHex(v);
    const vh = bbs.verifyHidden(pk, pkg.legA, revealed, c);
    if (!vh.ok || vh.sMs === undefined)
        return { ok: false, reason: 'legA' };
    // Leg C: cross-group equality, bound to Leg A's sMs.
    if (!legC.verify(pkg.legC, c, vh.sMs))
        return { ok: false, reason: 'legC' };
    // C_bj consistency: the cross-group commitment must equal the package's declared
    // SNARK commitment (and, when provided, the SNARK's actual public input).
    const cx = pkg.legC.Cbj.x.toString(16).padStart(64, '0');
    const cy = pkg.legC.Cbj.y.toString(16).padStart(64, '0');
    if (cx !== pkg.commitmentX || cy !== pkg.commitmentY)
        return { ok: false, reason: 'Cbj-package' };
    if (snarkCommitment && (snarkCommitment.commitmentX !== cx || snarkCommitment.commitmentY !== cy)) {
        return { ok: false, reason: 'Cbj-snark' };
    }
    return { ok: true, sMs: vh.sMs };
}
