import Fastify from 'fastify';
import fastifyStatic from '@fastify/static';
import fastifyCors from '@fastify/cors';
import path from 'path';
import authRoutes from './routes/auth-challenge';
import proofRoutes from './routes/proof-verification';
import revocationRoutes from './routes/revocation';
import { verifierDomain } from './services/verifier-domain';

console.log('\n╔════════════════════════════════════════╗');
console.log('║   HALP VERIFIER SERVICE STARTING...   ║');
console.log('╚════════════════════════════════════════╝\n');

// G-12: this verifier's login domain is configuration, never a client value. Refuse to
// start without it (NODE_ENV=development falls back to "localhost" with a loud warning).
let VERIFIER_DOMAIN: string;
try {
  VERIFIER_DOMAIN = verifierDomain();
} catch (e) {
  console.error(`\n✗ ${(e as Error).message}\n`);
  process.exit(1);
}

const server = Fastify({ logger: false });

// Enable CORS
server.register(fastifyCors, { origin: true });

// Serve static files from public directory
server.register(fastifyStatic, {
  root: path.join(__dirname, '../public'),
  prefix: '/',
});

// Health check endpoint
server.get('/health', async () => {
  return { status: 'ok', service: 'verifier', timestamp: Date.now() };
});

server.register(authRoutes, { prefix: '/auth' });
server.register(proofRoutes, { prefix: '/proof' });  // Changed from /proofs to /proof
server.register(revocationRoutes);

// Serve UI on root
server.get('/', async (request, reply) => {
  return reply.sendFile('index.html');
});

const port = process.env.PORT ? Number(process.env.PORT) : 3002;

server.listen({ port, host: '0.0.0.0' })
  .then(() => {
    console.log('\n╔════════════════════════════════════════╗');
    console.log('║   VERIFIER SERVICE READY              ║');
    console.log('╚════════════════════════════════════════╝');
    console.log(`\n🚀 Server listening at http://localhost:${port}`);
    console.log(`\n🌐 Web UI: http://localhost:${port}`);
    console.log(`\n🔒 Login domain (VERIFIER_DOMAIN): ${VERIFIER_DOMAIN}`);
    console.log('\nAuthentication Endpoints (HALP Protocol):');
    console.log('  POST /auth/challenge       - Generate auth challenge for VERIFIER_DOMAIN');
    console.log('  GET  /auth/challenge       - Same, legacy GET form');
    console.log('\nProof Verification Endpoints:');
    console.log('  POST /proof/verify/hybrid  - Stack N login verification (501 until Stage 6)');
    console.log('  GET  /proof/verify/hybrid/status - Get verifier status');
    console.log('\nRevocation Endpoints:');
    console.log('  POST /admin/revoke         - Revoke user manually');
    console.log('  POST /admin/self-revoke    - Self-ban for compromise');
    console.log('  GET  /admin/revocations    - View revocation history');
    console.log('\nReady to process requests...\n');
  })
  .catch(err => {
    console.error('Failed to start verifier service:', err);
    process.exit(1);
  });
