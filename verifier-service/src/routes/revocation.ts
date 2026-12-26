import { FastifyPluginAsync } from 'fastify';
import revocationManager, { RevocationRecord, banHolds } from '../services/revocation-manager';
import sessionTracker from '../services/session-tracker';
import ids from '../services/intrusion-detection';
import { adminApiKey, secretsEqual } from '../services/secrets';
import { verifyLoginRequest, loadTrustedIssuers, getSharedNonceGuard, IssuerKey } from '../services/auth-checks';
import { getSharedChallengeManager } from '../services/challenge-manager';
import { verifierDomain, verifierIdScope, checkClientDomain } from '../services/verifier-domain';
import { canonicalNullifier, utcDay } from 'wallet-sdk';
import snarkVerifier from '../services/snark-verifier';

interface ManualRevokeBody {
  nullifier?: string;
  pseudonym?: string;
  domain: string;
  reason: string;
}

/**
 * Self-revocation (G-2): a fresh proof of possession under purpose "self-revoke", exactly as a
 * login: { challengeId, package (AuthOrchestrator.toWire) }. The nullifier that gets revoked is the
 * one of the VERIFIED package; the client cannot name one.
 */
interface SelfRevokeBody {
  challengeId: string;
  package: unknown;
}

/**
 * The answer to a ban. Success only when the ban is in the list logins are checked against (G-2):
 * the registry for permanent IDs, this verifier's own list for daily ones. A daily ban always says
 * when it ends.
 */
function answerBan(reply: any, record: RevocationRecord) {
  const { daily } = record;
  if (!banHolds(record)) {
    if (daily?.dayEnded) return reply.status(409).send({ success: false, error: `Nothing was revoked: ${daily.error}`, record });
    const error = daily ? 'Daily ban could not be written; nothing was revoked' : 'Registry write failed; nothing was revoked';
    return reply.status(502).send({ success: false, error, record });
  }
  if (!daily) return reply.send({ success: true, record });
  return reply.send({
    success: true,
    record,
    banEndsAt: daily.endsAt,
    note: `This website uses daily IDs. The ban lasts until the end of the day (UTC), ${daily.endsAt}. ` +
      'After that the same holder has a new ID and can log in again.',
  });
}

const revocationRoutes: FastifyPluginAsync = async (fastify) => {
  
  // Middleware to check the admin API key: required, ≥ 32 bytes, constant-time compare (G-2).
  const requireAdmin = async (request: any, reply: any) => {
    const apiKey = request.headers['x-admin-key'];
    if (!secretsEqual(apiKey, adminApiKey())) {
      return reply.status(401).send({ error: 'Unauthorized. Invalid Admin API Key.' });
    }
  };

  /**
   * POST /admin/revoke
   * Manually revoke a user by their pseudonym OR nullifier. With daily IDs the ban lasts until the
   * end of the ID's day: the session's day for a pseudonym, today for a nullifier.
   */
  fastify.post<{ Body: ManualRevokeBody }>('/admin/revoke', { preHandler: [requireAdmin] }, async (request, reply) => {
    const { nullifier, pseudonym, domain, reason } = request.body || {};

    if (!nullifier && !pseudonym) {
      return reply.status(400).send({ error: 'Must provide either nullifier or pseudonym.' });
    }
    // G-1b: this verifier can only ban in its own domain's tree.
    const d = checkClientDomain(domain);
    if (!d.ok) return reply.status(400).send({ error: d.error });
    if (nullifier) {
      try { canonicalNullifier(nullifier); } catch (e) { return reply.status(400).send({ error: (e as Error).message }); }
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

      return answerBan(reply, record);
    } else {
       // revoke by nullifier directly
      const record = await revocationManager.revoke(
        nullifier!,
        nullifier!, // we don't know the pseudonym
        d.domain,
        'MANUAL_ADMIN',
        reason || 'Manual admin revocation by nullifier',
        'admin',
        verifierIdScope() === 'daily' ? utcDay() : undefined
      );
      return answerBan(reply, record);
    }
  });

  /**
   * POST /admin/self-revoke
   * A holder bans their own nullifier on this domain (credential compromise). Requires a fresh
   * proof with purpose "self-revoke" under a challenge from POST /auth/challenge; it runs the same
   * verifier pipeline as a login (verifyLoginRequest: challenge consumed first, pinned issuer key,
   * own domain, Groth16, registry). Before G-2 any client could revoke any nullifier here.
   * With daily IDs only the ID of the challenge's day is banned; the answer says when that ends.
   */
  fastify.post<{ Body: SelfRevokeBody }>('/admin/self-revoke', async (request, reply) => {
    const ip = (request.ip || request.socket?.remoteAddress || 'unknown') as string;
    if (ids.shouldBlockIp(ip)) return reply.status(403).send({ success: false, error: 'IP is temporarily blocked' });

    let issuers: IssuerKey[];
    try {
      issuers = loadTrustedIssuers();
    } catch (e) {
      return reply.status(503).send({ success: false, error: (e as Error).message });
    }
    const key = snarkVerifier.getCommittedKey();
    if (!key) return reply.status(503).send({ success: false, error: 'Verification key not loaded' });

    const result = await verifyLoginRequest(request.body, {
      challenges: getSharedChallengeManager(),
      nonces: getSharedNonceGuard(),
      issuers, key,
      domain: verifierDomain(),
      purpose: 'self-revoke',
      idScope: verifierIdScope(),
    });
    if (!result.ok) {
      if (result.reason === 'replay' || result.reason === 'challenge') ids.recordReplayAttempt(ip);
      else if (result.status === 401) ids.recordFailedProof(ip);
      return reply.status(result.status).send({ success: false, error: `Self-revocation refused: ${result.reason}` });
    }

    const record = await revocationManager.revoke(
      result.nullifier,
      result.pseudonym,
      verifierDomain(),
      'SELF_REVOKE',
      'Holder proved possession and requested a self-ban (credential compromise)',
      'self',
      result.day
    );
    return answerBan(reply, record);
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
