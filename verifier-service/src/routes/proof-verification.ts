import { FastifyPluginAsync } from 'fastify';
import ids from '../services/intrusion-detection';

/**
 * Proof verification routes.
 *
 * Stack L (mattr BBS+ verification, static-commitment binding, bbsFingerprint, and the
 * W3C `/proof/verify` path) was removed; see git tag `stack-l-final`.
 *
 * Stage 6 wires POST /proof/verify/hybrid to Stack N:
 *   1. IDS block checks                                   (below, kept)
 *   2. challengeManager.validateAndConsume + domain match  (below, kept)
 *   3. NonceReplayGuard.checkAndRecord(sessionNonce)      (services/auth-checks)
 *   4. AuthOrchestrator.verifyAuth(issuerPk, pkg, {commitmentX, commitmentY})  (Legs A + C)
 *      — the issuer pk comes from the verifier's trust store, never from the request
 *   5. groth16.verify(vk, publicSignals in PUBLIC_SIGNAL_ORDER, proof)          (Leg B)
 *   6. atomicNullifierAndRootCheck(nullifier, registryRoot)                     (registry)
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
    if (!pkg.challengeId || !pkg.challenge || !pkg.domain) {
      return reply.status(400).send({ success: false, error: 'Missing challengeId, challenge or domain' });
    }

    // Step 2 (Stage 6): const cv = getSharedChallengeManager().validateAndConsume(pkg.challengeId, pkg.challenge);
    //   reject if !cv.valid or cv.challenge.domain !== pkg.domain. Not called yet, so a 501 does not burn the challenge.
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
