/**
 * Nullifier registry routes (per domain, G-1b).
 *
 *   POST /nullifiers/check     {nullifier, domainHash}                 → {used, currentRoot}
 *   POST /nullifiers/register  signed write (wallet-sdk registry-auth)  → 200 | 400 | 401 | 403 | 409
 *   GET  /nullifiers/stats
 *
 * A nullifier is keyed by value (G-1a) inside its domain's tree. Writes need the Ed25519
 * signature of the verifier that owns the domain; there is no unauthenticated write path.
 */
import { FastifyPluginAsync } from 'fastify';
import { canonicalNullifier, InvalidNullifierError } from '../services/indexed-merkle-tree';
import { getRegistry, parseDomainHash, RegistryAuthError, RegistryConflictError, RegistryForbiddenError } from '../services/domain-registry';

const nullifierRoutes: FastifyPluginAsync = async (fastify) => {
  fastify.post('/check', async (request, reply) => {
    const body = (request.body as any) || {};
    let nullifier: string, domainHash: string;
    try {
      nullifier = canonicalNullifier(body.nullifier);
      domainHash = parseDomainHash(body.domainHash);
    } catch (e) {
      return reply.status(400).send({ error: (e as Error).message });
    }
    const reg = getRegistry();
    return { used: reg.has(domainHash, nullifier), currentRoot: reg.root(domainHash) };
  });

  fastify.post('/register', async (request, reply) => {
    try {
      const entry = await getRegistry().register(request.body);
      console.log(`[Registry] ${entry.domain}: banned ${entry.nullifier.slice(0, 16)}… (seq ${entry.seq}, key ${entry.keyId})`);
      return { success: true, seq: entry.seq, newRoot: entry.root };
    } catch (e) {
      if (e instanceof RegistryForbiddenError) return reply.status(403).send({ error: e.message });
      if (e instanceof RegistryAuthError) return reply.status(401).send({ error: e.message });
      if (e instanceof InvalidNullifierError) return reply.status(400).send({ error: e.message });
      if (e instanceof RegistryConflictError) return reply.status(409).send({ error: e.message, used: true });
      console.error('[Registry] write failed:', e);
      return reply.status(500).send({ error: 'Registry write failed' });
    }
  });

  fastify.get('/stats', async () => getRegistry().stats());
};

export default nullifierRoutes;
