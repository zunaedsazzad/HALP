import { FastifyPluginAsync } from 'fastify';
import ChallengeManager, { ChallengeRequest, AuthChallenge, getSharedChallengeManager } from '../services/challenge-manager';
import { checkClientDomain, verifierIdScope } from '../services/verifier-domain';

function challengeError(reply: any, error: unknown) {
  console.error('[Auth] Challenge generation failed:', error);
  return reply.status(500).send({ error: 'Challenge generation failed' });
}

// The shared singleton (visible across routes), fetched per request so app.ts can configure the
// persistent stores before it is created (G-4).
const challengeManager = { generateChallenge: (r: ChallengeRequest) => getSharedChallengeManager().generateChallenge(r) };

/** Daily IDs only: tells the wallet the ID type and the day. A permanent verifier's answer is unchanged. */
const scopeFields = (c: AuthChallenge) => (c.idScope === 'daily' ? { idScope: c.idScope, day: c.day } : {});

// Request/Response schemas for validation
interface ChallengeRequestBody {
  /** Optional, and only checked: the challenge is always for VERIFIER_DOMAIN (G-12). */
  domain?: string;
  credentialType?: string;
}


const authRoutes: FastifyPluginAsync = async (fastify) => {
  /**
   * POST /auth/challenge
   * Phase 1: Generate authentication challenge
   * 
   * The holder requests a challenge. The domain is ALWAYS this verifier's VERIFIER_DOMAIN
   * (G-12); a `domain` in the body is optional and must canonicalize to it (else 400).
   * The wallet derives the domain from this verifier's origin and cross-checks the echoed
   * `domain` (wallet-sdk loginDomain). Verifier responds with:
   * - Random challenge from BLS12-381 scalar field
   * - Circuit identifier
   * - Expiration time
   * - With VERIFIER_ID_SCOPE=daily: idScope "daily" and the day (UTC). The wallet checks the day
   *   against its own clock and pins the ID type (wallet-sdk loginTarget)
   */
  fastify.post<{ Body: ChallengeRequestBody }>('/challenge', async (request, reply) => {
    const { domain: requested, credentialType } = request.body || {};
    const d = checkClientDomain(requested);
    if (!d.ok) {
      return reply.status(400).send({ error: d.error });
    }
    const domain = d.domain;

    console.log(`\n[Auth] Challenge requested for domain: ${domain}`);
    
    try {
      const challenge = await challengeManager.generateChallenge({
        domain,
        credentialType,
        idScope: verifierIdScope()
      });
      
      return {
        success: true,
        challenge: {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          domain: challenge.domain,
          circuitId: challenge.circuitId,
          expiresAt: challenge.expiresAt,
          ...scopeFields(challenge)
        }
      };
    } catch (error) {
      return challengeError(reply, error);
    }
  });

  /* POST /auth/verify (Stack L, trusted client publicSignals) removed — Stack N verification
   * lands in POST /proof/verify/hybrid (verifyLoginRequest: Leg A, D-link, committed-input Groth16). */

  /**
   * GET /auth/challenge (legacy compatibility)
   * Same as POST: always for VERIFIER_DOMAIN. (It used to hard-code 'default', which gave
   * every site that used it the same domainHash and the same nullifier.) A `?domain=` query
   * is checked like the POST body.
   */
  fastify.get('/challenge', async (request, reply) => {
    const d = checkClientDomain((request.query as any)?.domain);
    if (!d.ok) {
      return reply.status(400).send({ error: d.error });
    }
    const domain = d.domain;

    try {
      const challenge = await challengeManager.generateChallenge({ domain, idScope: verifierIdScope() });
      return {
        success: true,
        challenge: challenge.challenge,
        challengeId: challenge.challengeId,
        domain: challenge.domain,
        expiresAt: challenge.expiresAt,
        ...scopeFields(challenge)
      };
    } catch (error) {
      return challengeError(reply, error);
    }
  });
};

export default authRoutes;
