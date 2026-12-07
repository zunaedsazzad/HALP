/**
 * Merkle routes (per domain, G-1b).
 *
 *   GET  /merkle/root?domainHash=<64 hex>          → {root}   (the empty-tree root for a domain with no bans)
 *   POST /merkle/proof {leaf, domainHash, proofType?: 'non-membership' | 'membership'}
 *
 * The wallet proves non-membership against ITS VERIFIER's domain tree; the verifier copies that
 * domain's root into the challenge (registryRoot is a public SNARK input, so no circuit change).
 */
import { FastifyPluginAsync } from 'fastify';
import { getRegistry, parseDomainHash } from '../services/domain-registry';

const merkleRoutes: FastifyPluginAsync = async (fastify) => {
  fastify.get('/root', async (request, reply) => {
    try {
      const dh = parseDomainHash((request.query as any)?.domainHash);
      return { domainHash: dh, root: getRegistry().root(dh) };
    } catch (e) {
      return reply.status(400).send({ error: (e as Error).message });
    }
  });

  fastify.post('/proof', async (request, reply) => {
    const { leaf, domainHash, proofType = 'non-membership' } = (request.body as any) || {};
    try {
      const dh = parseDomainHash(domainHash);
      if (proofType === 'membership') {
        const proof = await getRegistry().membershipProof(dh, leaf);
        if (!proof) return reply.status(404).send({ success: false, error: 'Leaf not found in this domain\'s tree' });
        return { success: true, proofType, proof };
      }
      return { success: true, proofType: 'non-membership', proof: await getRegistry().nonMembershipProof(dh, leaf) };
    } catch (e) {
      return reply.status(400).send({ success: false, error: (e as Error).message });
    }
  });

  fastify.get('/stats', async () => getRegistry().stats());
};

export default merkleRoutes;
