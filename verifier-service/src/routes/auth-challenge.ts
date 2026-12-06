import { FastifyPluginAsync } from 'fastify';
import ChallengeManager, { ChallengeRequest, AuthChallenge, getSharedChallengeManager } from '../services/challenge-manager';

// Use the shared singleton so challenges are visible across routes
const challengeManager = getSharedChallengeManager();

// Request/Response schemas for validation
interface ChallengeRequestBody {
  domain: string;
  credentialType?: string;
}


const authRoutes: FastifyPluginAsync = async (fastify) => {
  /**
   * POST /auth/challenge
   * Phase 1: Generate authentication challenge
   * 
   * The holder requests a challenge for a specific domain.
   * Verifier responds with:
   * - Random challenge from BLS12-381 scalar field
   * - Current registry Merkle root
   * - Circuit identifier
   * - Expiration time
   */
  fastify.post<{ Body: ChallengeRequestBody }>('/challenge', async (request, reply) => {
    const { domain, credentialType } = request.body || {};
    
    if (!domain) {
      return reply.status(400).send({
        error: 'Missing required field: domain'
      });
    }
    
    console.log(`\n[Auth] Challenge requested for domain: ${domain}`);
    
    try {
      const challenge = await challengeManager.generateChallenge({
        domain,
        credentialType
      });
      
      return {
        success: true,
        challenge: {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          domain: challenge.domain,
          registryRoot: challenge.registryRoot,
          circuitId: challenge.circuitId,
          expiresAt: challenge.expiresAt
        }
      };
    } catch (error) {
      console.error('[Auth] Challenge generation failed:', error);
      return reply.status(500).send({
        error: 'Challenge generation failed',
        message: error instanceof Error ? error.message : 'Unknown error'
      });
    }
  });

  /* POST /auth/verify (Stack L, trusted client publicSignals) removed — Stack N verification
   * lands in POST /proof/verify/hybrid (verifyAuth + groth16.verify). */

  /**
   * GET /auth/challenge (legacy compatibility)
   * Simple challenge generation with default domain
   */
  fastify.get('/challenge', async (request, reply) => {
    const domain = 'default';
    
    try {
      const challenge = await challengeManager.generateChallenge({ domain });
      return {
        success: true,
        challenge: challenge.challenge,
        challengeId: challenge.challengeId,
        registryRoot: challenge.registryRoot,
        expiresAt: challenge.expiresAt
      };
    } catch (error) {
      return reply.status(500).send({
        error: 'Challenge generation failed'
      });
    }
  });
};

export default authRoutes;
