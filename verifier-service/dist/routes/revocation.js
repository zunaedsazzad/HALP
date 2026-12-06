"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const revocation_manager_1 = __importDefault(require("../services/revocation-manager"));
const session_tracker_1 = __importDefault(require("../services/session-tracker"));
const intrusion_detection_1 = __importDefault(require("../services/intrusion-detection"));
const ADMIN_API_KEY = process.env.ADMIN_API_KEY || 'halp-admin-dev-key';
const revocationRoutes = async (fastify) => {
    // Middleware to check admin API key
    const requireAdmin = async (request, reply) => {
        const apiKey = request.headers['x-admin-key'];
        if (apiKey !== ADMIN_API_KEY) {
            return reply.status(401).send({ error: 'Unauthorized. Invalid Admin API Key.' });
        }
    };
    /**
     * POST /admin/revoke
     * Manually revoke a user by their pseudonym OR nullifier
     */
    fastify.post('/admin/revoke', { preHandler: [requireAdmin] }, async (request, reply) => {
        const { nullifier, pseudonym, domain, reason } = request.body || {};
        if (!domain || (!nullifier && !pseudonym)) {
            return reply.status(400).send({ error: 'Must provide domain and either nullifier or pseudonym.' });
        }
        if (pseudonym) {
            const record = await revocation_manager_1.default.revokeByPseudonym(pseudonym, 'MANUAL_ADMIN', reason || 'Manual admin revocation by pseudonym', 'admin');
            if (!record) {
                return reply.status(404).send({ error: 'Pseudonym not found in active sessions. Cannot map to nullifier.' });
            }
            return reply.send({ success: true, record });
        }
        else {
            // revoke by nullifier directly
            const record = await revocation_manager_1.default.revoke(nullifier, nullifier, // we don't know the pseudonym
            domain, 'MANUAL_ADMIN', reason || 'Manual admin revocation by nullifier', 'admin');
            return reply.send({ success: true, record });
        }
    });
    /**
     * POST /admin/self-revoke
     * Allow a user to self-revoke (Threat Vector C: Credential Compromise)
     */
    fastify.post('/admin/self-revoke', async (request, reply) => {
        const { nullifier, domain, proofOfKnowledge } = request.body || {};
        if (!nullifier || !domain) {
            return reply.status(400).send({ error: 'Missing required fields: nullifier, domain' });
        }
        // SECURITY CHECK: In a real implementation, 'proofOfKnowledge' would be a 
        // ZKP proving knowledge of the MasterSecret corresponding to this nullifier.
        // For this demonstration, we accept the request.
        const record = await revocation_manager_1.default.revoke(nullifier, null, // pseudonym is usually session-specific, we don't strictly need it here
        domain, 'SELF_REVOKE', 'User requested self-ban due to credential compromise', 'self');
        return reply.send({ success: true, record });
    });
    /**
     * GET /admin/revocations
     * List all revocation records
     */
    fastify.get('/admin/revocations', { preHandler: [requireAdmin] }, async (request, reply) => {
        const history = revocation_manager_1.default.getRevocationHistory();
        return reply.send({ success: true, count: history.length, revocations: history });
    });
    /**
     * GET /admin/revocations/:id
     * Get specific revocation record
     */
    fastify.get('/admin/revocations/:id', { preHandler: [requireAdmin] }, async (request, reply) => {
        const record = revocation_manager_1.default.getRevocationById(request.params.id);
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
        const sessions = session_tracker_1.default.getAllSessions();
        return reply.send({ success: true, count: sessions.length, sessions });
    });
    /**
     * GET /admin/ids/stats
     * Get IDS stats
     */
    fastify.get('/admin/ids/stats', { preHandler: [requireAdmin] }, async (request, reply) => {
        const stats = intrusion_detection_1.default.getStats();
        return reply.send({ success: true, stats });
    });
};
exports.default = revocationRoutes;
