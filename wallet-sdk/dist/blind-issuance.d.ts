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
import * as bbs from './bbs-noble';
/** Holder → Issuer: the blinding commitment to ms and its PoK (sPrime stays secret). */
export interface BlindCommitMsg {
    C: string;
    pok: {
        T: string;
        z0: string;
        z1: string;
    };
}
/** Issuer → Holder: partial signature (A, e, s''). */
export interface PartialSigMsg {
    A: string;
    e: string;
    sPP: string;
}
/** Stored BBS+ signature (A, e, s) over [ms, ...attrs]. */
export interface CredentialSignature {
    A: string;
    e: string;
    s: string;
}
/**
 * Map a W3C VC's fields to issuer attribute scalars (messages[1..L]).
 * Reuses the canonical byte serialization, then hashes each to a BLS12-381 scalar.
 * Signer and verifier MUST call this on a byte-identical credential object.
 */
export declare function credentialAttributesToScalars(credential: any): bigint[];
/** Full signed message vector: [ms, ...attributes]. */
export declare function fullScalars(ms: bigint, credential: any): bigint[];
export declare function issuerKeyGen(): {
    skHex: string;
    pkHex: string;
};
/** Holder builds C = h0^{sPrime}·h1^{ms} + PoK. Returns the wire message and the secret sPrime. */
export declare function holderCommit(ms: bigint): {
    msg: BlindCommitMsg;
    sPrimeHex: string;
};
/**
 * Issuer verifies the holder's PoK and blind-signs over [ms(hidden), ...attrs].
 * Throws if the PoK is invalid. Never learns `ms`.
 */
export declare function issuerBlindSign(skHex: string, msg: BlindCommitMsg, credential: any): {
    partial: PartialSigMsg;
    pkHex: string;
};
/**
 * Holder reconstructs s = sPrime + s'' and verifies the full signature over
 * [ms, ...attrs]. Throws if verification fails. Returns the stored signature.
 */
export declare function holderUnblind(pkHex: string, partial: PartialSigMsg, sPrimeHex: string, ms: bigint, credential: any): CredentialSignature;
/** Deserialize a stored signature back into bbs-noble's in-memory form. */
export declare function deserializeSig(sig: CredentialSignature): bbs.Signature;
/** Convenience: verify a stored credential signature over [ms, ...attrs]. */
export declare function verifyCredentialSig(pkHex: string, sig: CredentialSignature, ms: bigint, credential: any): boolean;
