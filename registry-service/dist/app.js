"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const fastify_1 = __importDefault(require("fastify"));
const nullifier_check_1 = __importDefault(require("./routes/nullifier-check"));
const merkle_proof_1 = __importDefault(require("./routes/merkle-proof"));
const indexed_merkle_tree_1 = __importDefault(require("./services/indexed-merkle-tree"));
console.log('\n╔════════════════════════════════════════╗');
console.log('║   HALP REGISTRY SERVICE STARTING...   ║');
console.log('╚════════════════════════════════════════╝\n');
const server = (0, fastify_1.default)({ logger: false });
// Enable CORS for development
server.addHook('onRequest', async (request, reply) => {
    reply.header('Access-Control-Allow-Origin', '*');
    reply.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    reply.header('Access-Control-Allow-Headers', 'Content-Type');
    if (request.method === 'OPTIONS') {
        reply.status(204).send();
    }
});
server.register(nullifier_check_1.default, { prefix: '/nullifiers' });
server.register(merkle_proof_1.default, { prefix: '/merkle' });
const port = process.env.PORT ? Number(process.env.PORT) : 3003;
// Initialize the Merkle tree with Poseidon, then start the server
async function start() {
    try {
        console.log('  Initializing Merkle tree with Poseidon hash...');
        await indexed_merkle_tree_1.default.initialize();
        console.log('  ✔ Merkle tree initialized');
        await server.listen({ port, host: '0.0.0.0' });
        console.log('\n╔════════════════════════════════════════╗');
        console.log('║   REGISTRY SERVICE READY              ║');
        console.log('╚════════════════════════════════════════╝');
        console.log(`\n🚀 Server listening at http://localhost:${port}`);
        console.log('\nNullifier Registry Endpoints:');
        console.log('  POST /nullifiers/check     - Check if nullifier used');
        console.log('  POST /nullifiers/register  - Register new nullifier');
        console.log('  GET  /nullifiers/stats     - Registry statistics');
        console.log('\nMerkle Tree Endpoints:');
        console.log('  GET  /merkle/root          - Get current Merkle root');
        console.log('  POST /merkle/proof         - Generate membership/non-membership proof');
        console.log('  POST /merkle/verify        - Verify a Merkle proof');
        console.log('  GET  /merkle/stats         - Tree statistics');
        console.log('\nReady to process requests...\n');
    }
    catch (err) {
        console.error('Failed to start registry service:', err);
        process.exit(1);
    }
}
start();
