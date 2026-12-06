"use strict";
/**
 * blind-issuance.ts — HALP Option 1 blind BBS+ issuance (wallet ↔ issuer)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Replaces the old Baby JubJub commitment + @mattrglobal plaintext signing with
 * blind BBS+ over bbs-noble (design §3.2.1 / §4.3). The issuer signs the holder's
 * master secret `ms` as message[0] WITHOUT learning it, plus the credential
 * attributes as messages[1..L]. The holder unblinds into an ordinary BBS+
 * signature that later hides `ms` at presentation time (Leg A).
 *
 * Message layout (must stay consistent across signer / prover / verifier):
 *   scalar index 0   = ms          (hidden secret, generator h_1)
 *   scalar index 1.. = attributes  (from the W3C VC fields, generators h_2..)
 *
 * All cross-process values are hex/JSON so they survive the HTTP hop.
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
exports.credentialAttributesToScalars = credentialAttributesToScalars;
exports.fullScalars = fullScalars;
exports.issuerKeyGen = issuerKeyGen;
exports.holderCommit = holderCommit;
exports.issuerBlindSign = issuerBlindSign;
exports.holderUnblind = holderUnblind;
exports.deserializeSig = deserializeSig;
exports.verifyCredentialSig = verifyCredentialSig;
const bbs = __importStar(require("./bbs-noble"));
const bbs_proof_utils_1 = require("./bbs-proof-utils");
// ── Canonical attribute → scalar encoding ─────────────────────────────────────
/**
 * Map a W3C VC's fields to issuer attribute scalars (messages[1..L]).
 * Reuses the canonical byte serialization, then hashes each to a BLS12-381 scalar.
 * Signer and verifier MUST call this on a byte-identical credential object.
 */
function credentialAttributesToScalars(credential) {
    return (0, bbs_proof_utils_1.credentialToMessages)(credential).map((m) => bbs.messageToScalar(m));
}
/** Full signed message vector: [ms, ...attributes]. */
function fullScalars(ms, credential) {
    return [ms, ...credentialAttributesToScalars(credential)];
}
// ── Issuer key ────────────────────────────────────────────────────────────────
function issuerKeyGen() {
    const { sk, pk } = bbs.keyGen();
    return { skHex: bbs.ser.scalarToHex(sk), pkHex: bbs.ser.g2ToHex(pk) };
}
// ── Holder: step 1+2 (commit + PoK) ───────────────────────────────────────────
/** Holder builds C = h0^{sPrime}·h1^{ms} + PoK. Returns the wire message and the secret sPrime. */
function holderCommit(ms) {
    const bc = bbs.blindCommit(ms);
    return {
        msg: {
            C: bbs.ser.g1ToHex(bc.C),
            pok: {
                T: bbs.ser.g1ToHex(bc.pok.T),
                z0: bbs.ser.scalarToHex(bc.pok.z0),
                z1: bbs.ser.scalarToHex(bc.pok.z1),
            },
        },
        sPrimeHex: bbs.ser.scalarToHex(bc.sPrime),
    };
}
// ── Issuer: step 3 (verify PoK + blind sign) ──────────────────────────────────
/**
 * Issuer verifies the holder's PoK and blind-signs over [ms(hidden), ...attrs].
 * Throws if the PoK is invalid. Never learns `ms`.
 */
function issuerBlindSign(skHex, msg, credential) {
    const sk = bbs.ser.scalarFromHex(skHex);
    const C = bbs.ser.g1FromHex(msg.C);
    const pok = {
        T: bbs.ser.g1FromHex(msg.pok.T),
        z0: bbs.ser.scalarFromHex(msg.pok.z0),
        z1: bbs.ser.scalarFromHex(msg.pok.z1),
    };
    const attrScalars = credentialAttributesToScalars(credential);
    const partial = bbs.blindSign(sk, C, pok, attrScalars); // throws on bad PoK
    const pk = bbs.curve.G2.BASE.multiply(sk);
    return {
        partial: {
            A: bbs.ser.g1ToHex(partial.A),
            e: bbs.ser.scalarToHex(partial.e),
            sPP: bbs.ser.scalarToHex(partial.sPP),
        },
        pkHex: bbs.ser.g2ToHex(pk),
    };
}
// ── Holder: step 4 (unblind + verify) ─────────────────────────────────────────
/**
 * Holder reconstructs s = sPrime + s'' and verifies the full signature over
 * [ms, ...attrs]. Throws if verification fails. Returns the stored signature.
 */
function holderUnblind(pkHex, partial, sPrimeHex, ms, credential) {
    const pk = bbs.ser.g2FromHex(pkHex);
    const part = {
        A: bbs.ser.g1FromHex(partial.A),
        e: bbs.ser.scalarFromHex(partial.e),
        sPP: bbs.ser.scalarFromHex(partial.sPP),
    };
    const sPrime = bbs.ser.scalarFromHex(sPrimeHex);
    const sig = bbs.unblind(pk, part, sPrime, fullScalars(ms, credential)); // throws on failure
    return { A: bbs.ser.g1ToHex(sig.A), e: bbs.ser.scalarToHex(sig.e), s: bbs.ser.scalarToHex(sig.s) };
}
// ── Helpers for later stages (auth / verify) ──────────────────────────────────
/** Deserialize a stored signature back into bbs-noble's in-memory form. */
function deserializeSig(sig) {
    return {
        A: bbs.ser.g1FromHex(sig.A),
        e: bbs.ser.scalarFromHex(sig.e),
        s: bbs.ser.scalarFromHex(sig.s),
    };
}
/** Convenience: verify a stored credential signature over [ms, ...attrs]. */
function verifyCredentialSig(pkHex, sig, ms, credential) {
    return bbs.verify(bbs.ser.g2FromHex(pkHex), deserializeSig(sig), fullScalars(ms, credential));
}
