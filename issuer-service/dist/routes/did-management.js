"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const did_manager_1 = __importDefault(require("../services/did-manager"));
const didRoutes = async (fastify) => {
    fastify.post('/create', async (request, reply) => {
        console.log('\n========== DID CREATION REQUEST ==========');
        const { did, doc } = await did_manager_1.default.createDid();
        console.log('========== DID CREATED ==========\n');
        return { did, doc };
    });
    fastify.get('/resolve/:did', async (request, reply) => {
        console.log('\n========== DID RESOLUTION REQUEST ==========');
        const { did } = request.params;
        console.log('Requested DID:', did);
        const doc = await did_manager_1.default.resolve(did);
        if (!doc) {
            console.log('❌ DID not found');
            console.log('========== RESOLUTION FAILED ==========\n');
            return reply.status(404).send({ error: 'not found' });
        }
        console.log('✓ DID document returned');
        console.log('========== RESOLUTION COMPLETE ==========\n');
        return doc;
    });
};
exports.default = didRoutes;
