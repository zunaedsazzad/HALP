import Fastify from 'fastify';
import fastifyStatic from '@fastify/static';
import path from 'path';
import nullifierRoutes from './routes/nullifier-check';
import merkleRoutes from './routes/merkle-proof';
import { openLog } from 'wallet-sdk';
import { DomainRegistry, parseVerifierConfig, setRegistry } from './services/domain-registry';

console.log('\n╔════════════════════════════════════════╗');
console.log('║   HALP REGISTRY SERVICE STARTING...   ║');
console.log('╚════════════════════════════════════════╝\n');

const server = Fastify({ logger: false });

// Serve static files from public folder
server.register(fastifyStatic, {
  root: path.join(__dirname, '..', 'public'),
  prefix: '/'
});

// Enable CORS for development
server.addHook('onRequest', async (request, reply) => {
  reply.header('Access-Control-Allow-Origin', '*');
  reply.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  reply.header('Access-Control-Allow-Headers', 'Content-Type');
  if (request.method === 'OPTIONS') {
    reply.status(204).send();
  }
});

server.register(nullifierRoutes, { prefix: '/nullifiers' });
server.register(merkleRoutes, { prefix: '/merkle' });

const port = process.env.PORT ? Number(process.env.PORT) : 3003;

// Open the registry (keys, audit log replay, root checks), then start the server. Any error
// — a broken audit chain, a root mismatch, bad REGISTRY_VERIFIERS, no HALP_DATA_DIR outside
// development — stops the service (fail closed, G-1b / G-4).
async function start() {
  try {
    const verifiers = parseVerifierConfig(process.env.REGISTRY_VERIFIERS);
    if (verifiers.length === 0) {
      if (process.env.NODE_ENV !== 'development') {
        throw new Error('REGISTRY_VERIFIERS is required: [{"domain":"bank.example","publicKey":"<base64 Ed25519>"}] (no verifier could write otherwise)');
      }
      console.warn('!! REGISTRY_VERIFIERS is empty (NODE_ENV=development): every write will be refused with 403.');
    }
    const registry = await DomainRegistry.open({ log: openLog('registry-audit'), verifiers });
    setRegistry(registry);
    const st = registry.stats();
    console.log(`  ✔ Registry opened from ${registry.location}: ${st.nullifiers} nullifier(s) in ${st.domains} domain(s)`);
    console.log(`  ✔ Verifier keys: ${st.registeredVerifiers.join(', ') || '(none)'}`);
    
    await server.listen({ port, host: '0.0.0.0' });
    console.log('\n╔════════════════════════════════════════╗');
    console.log('║   REGISTRY SERVICE READY              ║');
    console.log('╚════════════════════════════════════════╝');
    console.log(`\n🚀 Server listening at http://localhost:${port}`);
    console.log(`🌳 Merkle Tree UI: http://localhost:${port}`);
    console.log('\nNullifier Registry Endpoints:');
    console.log('  POST /nullifiers/check     - {nullifier, domainHash} → used, currentRoot');
    console.log('  POST /nullifiers/register  - signed by the domain\'s verifier key (Ed25519)');
    console.log('  GET  /nullifiers/stats     - Registry statistics');
    console.log('\nMerkle Tree Endpoints (per domain):');
    console.log('  GET  /merkle/root?domainHash=…  - Current root of that domain\'s tree');
    console.log('  POST /merkle/proof         - {leaf, domainHash} non-membership proof');
    console.log('  GET  /merkle/stats         - Statistics');
    console.log('\nReady to process requests...\n');
  } catch (err) {
    console.error('Failed to start registry service:', err);
    process.exit(1);
  }
}

start();
