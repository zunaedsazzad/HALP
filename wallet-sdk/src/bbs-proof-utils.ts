/**
 * BBS+ Proof Utilities
 * 
 * Canonical VC → BBS+ message serialization, shared by the issuer (blind signing),
 * the wallet (Leg A proof) and the verifier (revealed attributes). Any mismatch between
 * the three breaks signature verification.
 *
 * BBS+ scalar layout (blind-issuance.ts): scalar 0 = ms (always hidden),
 * scalar i+1 = messageToScalar(credentialToMessages(VC)[i]).
 */

/**
 * Convert a W3C VC to an array of messages for BBS+ operations.
 * Each credential field becomes a separate message to enable selective disclosure.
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
export function credentialToMessages(credential: any): Uint8Array[] {
  const messages: Uint8Array[] = [];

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
 * Human-readable label for each entry of credentialToMessages(VC): labels[i] describes
 * message i, i.e. BBS+ scalar i+1 (scalar 0 is the hidden master secret).
 */
export function getMessageLabels(credential: any): string[] {
  const labels: string[] = [];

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
