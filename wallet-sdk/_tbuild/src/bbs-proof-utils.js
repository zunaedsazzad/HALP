"use strict";
/**
 * BBS+ Proof Utilities
 *
 * Shared message serialization for BBS+ signing and proof generation.
 * CRITICAL: The message array produced here MUST be byte-for-byte identical
 * to what bbs-plus-signer.ts uses at signing time. Any mismatch will cause
 * blsCreateProof() or blsVerifyProof() to fail.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.credentialToMessages = credentialToMessages;
exports.credentialToMessagesWithCommitment = credentialToMessagesWithCommitment;
exports.getMessageLabels = getMessageLabels;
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
function credentialToMessages(credential) {
    const messages = [];
    // Message 0: @context
    messages.push(Uint8Array.from(Buffer.from(JSON.stringify(credential['@context']), 'utf-8')));
    // Message 1: id
    messages.push(Uint8Array.from(Buffer.from(credential.id, 'utf-8')));
    // Message 2: type
    messages.push(Uint8Array.from(Buffer.from(JSON.stringify(credential.type), 'utf-8')));
    // Message 3: issuer
    messages.push(Uint8Array.from(Buffer.from(JSON.stringify(credential.issuer), 'utf-8')));
    // Message 4: validFrom
    messages.push(Uint8Array.from(Buffer.from(credential.validFrom, 'utf-8')));
    // Message 5: validUntil (if present)
    if (credential.validUntil) {
        messages.push(Uint8Array.from(Buffer.from(credential.validUntil, 'utf-8')));
    }
    // credentialSubject fields
    const subject = credential.credentialSubject;
    // Subject ID
    if (subject.id) {
        messages.push(Uint8Array.from(Buffer.from(subject.id, 'utf-8')));
    }
    // Each claim as a separate message
    Object.keys(subject).forEach(key => {
        if (key !== 'id') {
            const value = typeof subject[key] === 'object'
                ? JSON.stringify(subject[key])
                : String(subject[key]);
            messages.push(Uint8Array.from(Buffer.from(`${key}:${value}`, 'utf-8')));
        }
    });
    return messages;
}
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
function credentialToMessagesWithCommitment(credential, commitmentHex) {
    const commitmentBytes = Uint8Array.from(Buffer.from(commitmentHex, 'hex'));
    const credentialMessages = credentialToMessages(credential);
    return [commitmentBytes, ...credentialMessages];
}
/**
 * Get human-readable labels for each message index.
 * Useful for understanding what each BBS+ message slot represents.
 */
function getMessageLabels(credential, hasCommitment = false) {
    const labels = [];
    if (hasCommitment) {
        labels.push('commitment');
    }
    labels.push('@context', 'id', 'type', 'issuer', 'validFrom');
    if (credential.validUntil) {
        labels.push('validUntil');
    }
    if (credential.credentialSubject?.id) {
        labels.push('credentialSubject.id');
    }
    Object.keys(credential.credentialSubject || {}).forEach(key => {
        if (key !== 'id') {
            labels.push(`credentialSubject.${key}`);
        }
    });
    return labels;
}
