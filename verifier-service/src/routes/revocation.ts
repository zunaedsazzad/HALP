import { FastifyPluginAsync } from 'fastify';
import revocationManager, { RevocationType } from '../services/revocation-manager';
import sessionTracker from '../services/session-tracker';
import ids from '../services/intrusion-detection';

const ADMIN_API_KEY = process.env.ADMIN_API_KEY || 'halp-admin-dev-key';

interface ManualRevokeBody {
  nullifier?: string;
  pseudonym?: string;
  domain: string;
  reason: string;
}

interface SelfRevokeBody {
  nullifier: string;
  domain: string;
  // In a real system, there would be a cryptographic proof of knowledge 
  // of the master secret here to authorize the self-ban
  proofOfKnowledge?: string; 
}

const revocationRoutes: FastifyPluginAsync = async (fastify) => {
  
  // Middleware to check admin API key
  const requireAdmin = async (request: any, reply: any) => {
    const apiKey = request.headers['x-admin-key'];
    if (apiKey !== ADMIN_API_KEY) {
      return reply.status(401).send({ error: 'Unauthorized. Invalid Admin API Key.' });
    }
  };

  /**
   * POST /admin/revoke
   * Manually revoke a user by their pseudonym OR nullifier
   */
  fastify.post<{ Body: ManualRevokeBody }>('/admin/revoke', { preHandler: [requireAdmin] }, async (request, reply) => {
    const { nullifier, pseudonym, domain, reason } = request.body || {};

    if (!domain || (!nullifier && !pseudonym)) {
      return reply.status(400).send({ error: 'Must provide domain and either nullifier or pseudonym.' });
    }

    if (pseudonym) {
      const record = await revocationManager.revokeByPseudonym(
        pseudonym, 
        'MANUAL_ADMIN', 
        reason || 'Manual admin revocation by pseudonym', 
        'admin'
      );

      if (!record) {
        return reply.status(404).send({ error: 'Pseudonym not found in active sessions. Cannot map to nullifier.' });
      }

      return reply.send({ success: true, record });
    } else {
       // revoke by nullifier directly
      const record = await revocationManager.revoke(
        nullifier!,
        nullifier!, // we don't know the pseudonym
        domain,
        'MANUAL_ADMIN',
        reason || 'Manual admin revocation by nullifier',
        'admin'
      );
      return reply.send({ success: true, record });
    }
  });

  /**
   * POST /admin/self-revoke
   * Allow a user to self-revoke (Threat Vector C: Credential Compromise)
   */
  fastify.post<{ Body: SelfRevokeBody }>('/admin/self-revoke', async (request, reply) => {
    const { nullifier, domain, proofOfKnowledge } = request.body || {};

    if (!nullifier || !domain) {
      return reply.status(400).send({ error: 'Missing required fields: nullifier, domain' });
    }

    // SECURITY CHECK: In a real implementation, 'proofOfKnowledge' would be a 
    // ZKP proving knowledge of the MasterSecret corresponding to this nullifier.
    // For this demonstration, we accept the request.

    const record = await revocationManager.revoke(
      nullifier,
      null, // pseudonym is usually session-specific, we don't strictly need it here
      domain,
      'SELF_REVOKE',
      'User requested self-ban due to credential compromise',
      'self'
    );

    return reply.send({ success: true, record });
  });

  /**
   * GET /admin/revocations
   * List all revocation records
   */
  fastify.get('/admin/revocations', { preHandler: [requireAdmin] }, async (request, reply) => {
    const history = revocationManager.getRevocationHistory();
    return reply.send({ success: true, count: history.length, revocations: history });
  });

  /**
   * GET /admin/revocations/:id
   * Get specific revocation record
   */
  fastify.get<{ Params: { id: string } }>('/admin/revocations/:id', { preHandler: [requireAdmin] }, async (request, reply) => {
    const record = revocationManager.getRevocationById(request.params.id);
    if (!record) {
      return reply.status(404).send({ error: 'Revocation record not found' });
    }
    return reply.send({ success: true, record });
  });

  /**
   * GET /admin/sessions
   * View active pseudonym -> nullifier map
   */
  fastify.get('/admin/sessions', { preHandler: [requireAdmin] }, async (request, reply) => {
    const sessions = sessionTracker.getAllSessions();
    return reply.send({ success: true, count: sessions.length, sessions });
  });

  /**
   * GET /admin/ids/stats
   * Get IDS stats
   */
  fastify.get('/admin/ids/stats', { preHandler: [requireAdmin] }, async (request, reply) => {
    const stats = ids.getStats();
    return reply.send({ success: true, stats });
  });
};

export default revocationRoutes;
