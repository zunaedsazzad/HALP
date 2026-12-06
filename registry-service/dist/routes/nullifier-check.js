"use strict";
/**
 * Nullifier Registry Routes
 *
 * Provides endpoints for:
 * - Checking if a nullifier has been used
 * - Registering new nullifiers
 * - Getting registry statistics
 */
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const indexed_merkle_tree_1 = __importDefault(require("../services/indexed-merkle-tree"));
const nullifierRecords = new Map();
const nullifierRoutes = async (fastify) => {
    /**
     * POST /nullifiers/check
     * Check if a nullifier has been used before
     */
    fastify.post('/check', async (request, reply) => {
        const { nullifier } = request.body || {};
        if (!nullifier) {
            return reply.status(400).send({
                error: 'Missing required field: nullifier'
            });
        }
        console.log(`\n[Nullifier] Checking: ${nullifier.substring(0, 24)}...`);
        const used = indexed_merkle_tree_1.default.hasNullifier(nullifier);
        const record = nullifierRecords.get(nullifier);
        console.log(`  Result: ${used ? 'USED' : 'NOT USED'}`);
        return {
            nullifier: nullifier.substring(0, 32) + '...',
            used,
            usedAt: record?.timestamp,
            domain: record?.domain
        };
    });
    /**
     * POST /nullifiers/register
     * Register a new nullifier (called after successful authentication)
     */
    fastify.post('/register', async (request, reply) => {
        const { nullifier, domain, pseudonym, timestamp } = request.body || {};
        if (!nullifier || !domain || !pseudonym) {
            return reply.status(400).send({
                error: 'Missing required fields',
                required: ['nullifier', 'domain', 'pseudonym']
            });
        }
        console.log(`\n[Nullifier] Registering: ${nullifier.substring(0, 24)}...`);
        // Check if already registered
        if (indexed_merkle_tree_1.default.hasNullifier(nullifier)) {
            console.log('  Already registered');
            return reply.status(409).send({
                error: 'Nullifier already registered',
                used: true
            });
        }
        // Add to Merkle tree
        const treeIndex = await indexed_merkle_tree_1.default.addLeaf(nullifier);
        // Store metadata
        const record = {
            nullifier,
            domain,
            pseudonym,
            timestamp: timestamp || Date.now(),
            treeIndex
        };
        nullifierRecords.set(nullifier, record);
        console.log(`  Registered at index: ${treeIndex}`);
        console.log(`  New tree root: ${indexed_merkle_tree_1.default.getRoot().substring(0, 24)}...`);
        return {
            success: true,
            nullifier: nullifier.substring(0, 32) + '...',
            treeIndex,
            newRoot: indexed_merkle_tree_1.default.getRoot()
        };
    });
    /**
     * GET /nullifiers/stats
     * Get nullifier registry statistics
     */
    fastify.get('/stats', async (request, reply) => {
        const stats = indexed_merkle_tree_1.default.getStats();
        return {
            totalNullifiers: stats.leafCount,
            treeHeight: stats.height,
            currentRoot: stats.root,
            lastUpdated: stats.updatedAt
        };
    });
};
exports.default = nullifierRoutes;
