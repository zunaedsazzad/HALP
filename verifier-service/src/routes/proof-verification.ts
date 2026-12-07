import { FastifyPluginAsync } from 'fastify';
import ids from '../services/intrusion-detection';
import { checkClientDomain } from '../services/verifier-domain';

/**
 * Proof verification routes.
 *
 * Stack L (mattr BBS+ verification, static-commitment binding, bbsFingerprint, and the
 * W3C `/proof/verify` path) was removed; see git tag `stack-l-final`.
 *
 * Stage 6 wires POST /proof/verify/hybrid to Stack N:
 *   1. IDS block checks                                   (below, kept)
 *   2. challengeManager.validateAndConsume; require cv.challenge.domain === verifierDomain()
 *      (a client `domain` field is only checked, below, never used; G-12)
 *   3. NonceReplayGuard.checkAndRecord(sessionNonce)      (services/auth-checks)
 *   4. AuthOrchestrator.verifyLogin(issuerPk, pkg, publicSignals,
 *        await expectedDomainHash())                                         (Legs A + C, G-11/12)
 *      — checks the transcript AND public domainHash against Poseidon(VERIFIER_DOMAIN),
 *        publicSignals == package fields, C_bj and the SNARK challenge, then verifyAuth.
 *      — the issuer pk comes from the verifier's trust store, never from the request
 *   5. groth16.verify(vk, publicSignals in PUBLIC_SIGNAL_ORDER, proof)          (Leg B)
 *   6. atomicNullifierAndRootCheck(publicSignals[nullifier], publicSignals[registryRoot])
 *   7. sessionTracker.recordSession + jwtManager.sign → session token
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
      error: 'Not implemented: Stack N verification (verifyAuth + groth16.verify) is pending integration',
    });
  });

  fastify.get('/verify/hybrid/status', async () => ({
    ready: false,
    stack: 'N',
    supportedProofs: ['bbs-noble Leg A', 'Groth16 Leg B', 'cross-group Leg C (bounded)'],
    circuitId: 'halp-auth',
    note: 'pending Stage 6 integration',
  }));
};

export default proofRoutes;
