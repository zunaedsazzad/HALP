/**
 * BBS+ Proof Utilities
 *
 * Shared message serialization for BBS+ signing and proof generation.
 * CRITICAL: The message array produced here MUST be byte-for-byte identical
 * to what bbs-plus-signer.ts uses at signing time. Any mismatch will cause
 * blsCreateProof() or blsVerifyProof() to fail.
 */
/**
 * Convert a W3C VC to an array of messages for BBS+ operations.
 * Each credential field becomes a separate message to enable selective disclosure.
 *
 * This is the canonical serialization — it MUST match the issuer's
 * credentialToMessages() in bbs-plus-signer.ts exactly.
 *
 * Message layout:
 *   [0] @context (JSON stringified)
 *   [1] id
 *   [2] type (JSON stringified)
 *   [3] issuer (JSON stringified)
 *   [4] validFrom
 *   [5] validUntil (if present)
 *   [5/6] credentialSubject.id (if present)
 *   [6/7+] each credentialSubject field as "key:value"
 */
export declare function credentialToMessages(credential: any): Uint8Array[];
/**
 * Convert a W3C VC to messages WITH the commitment prepended as message[0].
 * This is the format used for anonymous/commitment-bound credentials.
 *
 * Message layout:
 *   [0] commitment (raw hex bytes)
 *   [1] @context
 *   [2] id
 *   ... etc
 */
export declare function credentialToMessagesWithCommitment(credential: any, commitmentHex: string): Uint8Array[];
/**
 * Get human-readable labels for each message index.
 * Useful for understanding what each BBS+ message slot represents.
 */
export declare function getMessageLabels(credential: any, hasCommitment?: boolean): string[];
