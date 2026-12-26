import { FastifyPluginAsync } from 'fastify';
import ids from '../services/intrusion-detection';
import { checkClientDomain } from '../services/verifier-domain';

/**
 * Proof verification routes.
 *
 * Stack L (mattr BBS+ verification, static-commitment binding, bbsFingerprint, and the
 * W3C `/proof/verify` path) was removed; see git tag `stack-l-final`.
 *
 * Stage 6 wires POST /proof/verify/hybrid to Stack N. Steps 2–6 are DONE in one function:
 *   1. IDS block checks                                                      (below, kept)
 *   2–6. verifyLoginRequest(body, { challenges: getSharedChallengeManager(), nonces: getSharedNonceGuard(),
 *          issuers: loadTrustedIssuers(), key: snarkVerifier.getCommittedKey(), domain: verifierDomain(),
 *          purpose: 'login', idScope: verifierIdScope() })       (services/auth-checks.ts; G-5, G-11, G-12)
 *        — consumes the challenge FIRST, checks its domain and ID type, parses { challengeId, package } strictly (a
 *          request with publicSignals → 400), nonce single-use, verifyLogin (Leg A, D-link, committed-input
 *          Groth16) against the PINNED issuer keys, the PINNED key (VK_SHA256_D1) and the verifier's own
 *          challenge record, ban list (the verified package's nullifier not revoked)
 *      On failure feed ids.recordFailedProof / recordReplayAttempt (see routes/revocation.ts self-revoke).
 *   7. sessionTracker.recordSession(pseudonym, nullifier, domain, result.day)
 *        + jwtManager.sign({ sub: pseudonym }) → session token                                 (Stage 6)
 *      The day (daily IDs) must be recorded: a ban by pseudonym goes to that day's list.
 * Until then the route answers 501 without consuming the challenge.
 */
const proofRoutes: FastifyPluginAsync = async (fastify) => {
  fastify.post('/verify/hybrid', async (request, reply) => {
    const pkg = (request.body as any) || {};
    const sourceIp = (request.ip || request.socket?.remoteAddress || 'unknown') as string;

    if (pkg.pseudonym && ids.shouldBlockPseudonym(pkg.pseudonym)) {
      return reply.status(403).send({ success: false, error: 'Pseudonym is temporarily blocked due to malicious activity.' });
    }
    if (ids.shouldBlockIp(sourceIp)) {
      return reply.status(403).send({ success: false, error: 'IP is temporarily blocked due to malicious activity.' });
    }
    if (!pkg.challengeId || !pkg.challenge) {
      return reply.status(400).send({ success: false, error: 'Missing challengeId or challenge' });
    }
    // G-12: the login domain is VERIFIER_DOMAIN. A client-supplied domain may only confirm it.
    const d = checkClientDomain(pkg.domain);
    if (!d.ok) {
      return reply.status(400).send({ success: false, error: d.error });
    }

    // Step 2 (Stage 6): const cv = getSharedChallengeManager().validateAndConsume(pkg.challengeId, pkg.challenge);
    //   reject if !cv.valid or cv.challenge.domain !== verifierDomain(). Not called yet, so a 501 does not burn the challenge.
    return reply.status(501).send({
      success: false,
      error: 'Not implemented: Stack N verification (verifyLoginRequest) is pending integration',
    });
  });

  fastify.get('/verify/hybrid/status', async () => ({
    ready: false,
    stack: 'N',
    supportedProofs: ['bbs-noble Leg A', 'Groth16 Leg B (ms as a committed public input)', 'D-link (shared Schnorr response)'],
    circuitId: 'halp-auth',
    note: 'pending Stage 6 integration',
  }));
};

export default proofRoutes;
