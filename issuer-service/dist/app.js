"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const fastify_1 = __importDefault(require("fastify"));
const static_1 = __importDefault(require("@fastify/static"));
const cors_1 = __importDefault(require("@fastify/cors"));
const path_1 = __importDefault(require("path"));
const credential_issuance_1 = __importDefault(require("./routes/credential-issuance"));
const did_management_1 = __importDefault(require("./routes/did-management"));
console.log('\n╔════════════════════════════════════════╗');
console.log('║   HALP ISSUER SERVICE STARTING...     ║');
console.log('╚════════════════════════════════════════╝\n');
const server = (0, fastify_1.default)({ logger: false });
// Enable CORS for frontend access
server.register(cors_1.default, {
    origin: true
});
// Serve static files (issuer UI)
server.register(static_1.default, {
    root: path_1.default.join(__dirname, '../public'),
    prefix: '/',
});
server.register(credential_issuance_1.default, { prefix: '/credentials' });
server.register(did_management_1.default, { prefix: '/did' });
// Serve issuer UI on root
server.get('/', async (request, reply) => {
    return reply.sendFile('index.html');
});
const port = process.env.PORT ? Number(process.env.PORT) : 3001;
server.listen({ port, host: '0.0.0.0' })
    .then(() => {
    console.log('\n╔════════════════════════════════════════╗');
    console.log('║   ISSUER SERVICE READY                ║');
    console.log('╚════════════════════════════════════════╝');
    console.log(`\n🚀 Server listening at http://localhost:${port}`);
    console.log('\nAvailable endpoints:');
    console.log('  POST /credentials/request  - Submit credential request (pending approval)');
    console.log('  GET  /credentials/pending  - Get pending requests');
    console.log('  POST /credentials/approve  - Approve and sign a request');
    console.log('  POST /credentials/reject   - Reject a request');
    console.log('  GET  /credentials/status/:id - Check credential status');
    console.log('  POST /did/create           - Create new DID');
    console.log('  GET  /did/resolve/:did     - Resolve DID document');
    console.log('\n🖥️  Issuer UI available at: http://localhost:' + port);
    console.log('\nReady to process requests...\n');
})
    .catch(err => {
    console.error('Failed to start issuer service:', err);
    process.exit(1);
});
