"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const did_manager_1 = __importDefault(require("../services/did-manager"));
const bbs_plus_signer_1 = __importDefault(require("../services/bbs-plus-signer"));
const pendingRequests = new Map();
const processedRequests = new Map(); // Stores approved credentials
const credentialRoutes = async (fastify) => {
    // Submit a credential request (user wallet submits this)
    fastify.post('/request', async (request, reply) => {
        console.log('\n========== NEW CREDENTIAL REQUEST ==========');
        console.log('Timestamp:', new Date().toISOString());
        const body = request.body || {};
        const requestId = `req-${generateUUID()}`;
        const pendingRequest = {
            id: requestId,
            subject: body.subject || 'did:example:unknown',
            type: body.type || 'ExampleCredential',
            claim: body.claim || {},
            requestedAt: new Date().toISOString(),
            requesterInfo: body.requesterInfo || {},
            status: 'pending'
        };
        pendingRequests.set(requestId, pendingRequest);
        console.log('Request ID:', requestId);
        console.log('Subject:', pendingRequest.subject);
        console.log('Type:', pendingRequest.type);
        console.log('Status: PENDING APPROVAL');
        console.log('========== REQUEST QUEUED ==========\n');
        return {
            success: true,
            requestId,
            message: 'Credential request submitted. Waiting for issuer approval.',
            status: 'pending'
        };
    });
    // Get all pending requests (for issuer UI)
    fastify.get('/pending', async (request, reply) => {
        const pending = Array.from(pendingRequests.values())
            .filter(req => req.status === 'pending')
            .sort((a, b) => new Date(b.requestedAt).getTime() - new Date(a.requestedAt).getTime());
        console.log(`\n📋 Fetching pending requests: ${pending.length} found\n`);
        return {
            success: true,
            count: pending.length,
            requests: pending
        };
    });
    // Approve and sign a credential request (issuer action)
    fastify.post('/approve', async (request, reply) => {
        console.log('\n========== APPROVING CREDENTIAL REQUEST ==========');
        const body = request.body || {};
        const requestId = body.requestId;
        const pendingReq = pendingRequests.get(requestId);
        if (!pendingReq) {
            console.log('❌ Request not found:', requestId);
            return reply.code(404).send({ success: false, error: 'Request not found' });
        }
        if (pendingReq.status !== 'pending') {
            console.log('❌ Request already processed:', pendingReq.status);
            return reply.code(400).send({ success: false, error: 'Request already processed' });
        }
        console.log('Request ID:', requestId);
        console.log('Subject:', pendingReq.subject);
        console.log('Type:', pendingReq.type);
        console.log('\n[Step 1] Resolving issuer DID...');
        const { did: issuerDid } = await did_manager_1.default.getOrCreateDefaultDid();
        console.log('Issuer DID:', issuerDid);
        console.log('\n[Step 2] Creating W3C Verifiable Credential...');
        const credentialId = `urn:uuid:${generateUUID()}`;
        const verifiableCredential = {
            '@context': [
                'https://www.w3.org/ns/credentials/v2',
                'https://www.w3.org/ns/credentials/examples/v2',
                'https://w3id.org/security/bbs/v1'
            ],
            id: credentialId,
            type: ['VerifiableCredential', pendingReq.type],
            issuer: {
                id: issuerDid,
                name: body.issuerName || 'HALP Issuer'
            },
            validFrom: new Date().toISOString(),
            credentialSubject: {
                id: pendingReq.subject,
                ...pendingReq.claim
            }
        };
        console.log('✓ Created VC ID:', credentialId);
        console.log('✓ VC Type:', verifiableCredential.type);
        console.log('✓ Subject:', verifiableCredential.credentialSubject.id);
        console.log('\n[Step 3] Signing credential with BBS+...');
        // Initialize BBS+ key pair if not already done
        let bbsKeyPair = bbs_plus_signer_1.default.getKeyPair();
        if (!bbsKeyPair) {
            bbsKeyPair = await bbs_plus_signer_1.default.generateKeyPair();
        }
        // Create BBS+ signature
        const bbsSignature = await bbs_plus_signer_1.default.signCredential(verifiableCredential);
        const messageLabels = bbs_plus_signer_1.default.getMessageLabels(verifiableCredential);
        console.log('✓ BBS+ signature created');
        console.log('  Message structure:');
        messageLabels.forEach((label, idx) => {
            console.log(`    [${idx}] ${label}`);
        });
        // Create credential with BBS+ proof
        const credentialWithProof = {
            ...verifiableCredential,
            proof: {
                type: 'BbsBlsSignature2020',
                created: new Date().toISOString(),
                proofPurpose: 'assertionMethod',
                verificationMethod: `${issuerDid}#bbs-key-1`,
                proofValue: bbsSignature
            }
        };
        // Update request status
        pendingReq.status = 'approved';
        processedRequests.set(credentialId, {
            requestId,
            verifiableCredential: credentialWithProof,
            bbsSignature,
            bbsPublicKey: Buffer.from(bbsKeyPair.publicKey).toString('base64'),
            messageLabels,
            approvedAt: new Date().toISOString()
        });
        console.log('\n✅ CREDENTIAL APPROVED AND SIGNED');
        console.log('Format: W3C-VC-v2.0 + BBS+');
        console.log('Signing: BBS+ (selective disclosure)');
        console.log('========== APPROVAL COMPLETE ==========\n');
        return {
            success: true,
            issued: true,
            verifiableCredential: credentialWithProof,
            bbsSignature,
            bbsPublicKey: Buffer.from(bbsKeyPair.publicKey).toString('base64'),
            messageLabels,
            format: 'W3C-VC-v2.0-BBS+',
            requestId
        };
    });
    // Reject a credential request (issuer action)
    fastify.post('/reject', async (request, reply) => {
        console.log('\n========== REJECTING CREDENTIAL REQUEST ==========');
        const body = request.body || {};
        const requestId = body.requestId;
        const reason = body.reason || 'No reason provided';
        const pendingReq = pendingRequests.get(requestId);
        if (!pendingReq) {
            console.log('❌ Request not found:', requestId);
            return reply.code(404).send({ success: false, error: 'Request not found' });
        }
        if (pendingReq.status !== 'pending') {
            console.log('❌ Request already processed:', pendingReq.status);
            return reply.code(400).send({ success: false, error: 'Request already processed' });
        }
        pendingReq.status = 'rejected';
        console.log('Request ID:', requestId);
        console.log('Subject:', pendingReq.subject);
        console.log('Reason:', reason);
        console.log('❌ REQUEST REJECTED');
        console.log('========== REJECTION COMPLETE ==========\n');
        return {
            success: true,
            requestId,
            message: 'Request rejected',
            reason
        };
    });
    // Check request status (for wallet polling)
    fastify.get('/request-status/:id', async (request, reply) => {
        const { id } = request.params;
        console.log('\n========== REQUEST STATUS CHECK ==========');
        console.log('Request ID:', id);
        console.log('Total pending requests:', pendingRequests.size);
        console.log('Total processed requests:', processedRequests.size);
        const pendingReq = pendingRequests.get(id);
        if (!pendingReq) {
            console.log('❌ Request not found');
            console.log('Available request IDs:', Array.from(pendingRequests.keys()));
            console.log('========== STATUS CHECK COMPLETE ==========\n');
            return reply.code(404).send({ success: false, error: 'Request not found' });
        }
        console.log('✓ Request found');
        console.log('Status:', pendingReq.status);
        const response = {
            success: true,
            requestId: id,
            status: pendingReq.status,
            requestedAt: pendingReq.requestedAt
        };
        // If approved, include the credential
        if (pendingReq.status === 'approved') {
            const processed = Array.from(processedRequests.values())
                .find(p => p.requestId === id);
            if (processed) {
                console.log('✓ Including approved credential');
                response.verifiableCredential = processed.verifiableCredential;
                response.bbsSignature = processed.bbsSignature;
                response.bbsPublicKey = processed.bbsPublicKey;
                response.messageLabels = processed.messageLabels;
                response.format = 'W3C-VC-v2.0-BBS+';
            }
        }
        console.log('========== STATUS CHECK COMPLETE ==========\n');
        return response;
    });
    // Legacy direct issue endpoint (for backward compatibility)
    fastify.post('/issue', async (request, reply) => {
        console.log('\n========== DIRECT CREDENTIAL ISSUANCE (LEGACY) ==========');
        console.log('⚠️  Using legacy direct issuance - consider using /request flow');
        console.log('Timestamp:', new Date().toISOString());
        console.log('Request body:', JSON.stringify(request.body, null, 2));
        const body = request.body || {};
        console.log('\n[Step 1] Resolving issuer DID...');
        const { did: issuerDid } = await did_manager_1.default.getOrCreateDefaultDid();
        console.log('Issuer DID:', issuerDid);
        console.log('\n[Step 2] Creating W3C Verifiable Credential...');
        const credentialId = `urn:uuid:${generateUUID()}`;
        const verifiableCredential = {
            '@context': [
                'https://www.w3.org/ns/credentials/v2',
                'https://www.w3.org/ns/credentials/examples/v2',
                'https://w3id.org/security/bbs/v1'
            ],
            id: credentialId,
            type: ['VerifiableCredential', body.type || 'ExampleCredential'],
            issuer: {
                id: issuerDid,
                name: body.issuerName || 'HALP Issuer'
            },
            validFrom: new Date().toISOString(),
            credentialSubject: {
                id: body.subject || 'did:example:holder',
                ...(body.claim || {})
            }
        };
        console.log('Created VC ID:', credentialId);
        console.log('VC Type:', verifiableCredential.type);
        console.log('Subject:', verifiableCredential.credentialSubject.id);
        console.log('Valid From:', verifiableCredential.validFrom);
        console.log('\n[Step 3] Signing credential with BBS+...');
        // Initialize BBS+ key pair if not already done
        let bbsKeyPair = bbs_plus_signer_1.default.getKeyPair();
        if (!bbsKeyPair) {
            bbsKeyPair = await bbs_plus_signer_1.default.generateKeyPair();
        }
        // Create BBS+ signature
        const bbsSignature = await bbs_plus_signer_1.default.signCredential(verifiableCredential);
        const messageLabels = bbs_plus_signer_1.default.getMessageLabels(verifiableCredential);
        console.log('✓ BBS+ signature created');
        // Create credential with BBS+ proof
        const credentialWithProof = {
            ...verifiableCredential,
            proof: {
                type: 'BbsBlsSignature2020',
                created: new Date().toISOString(),
                proofPurpose: 'assertionMethod',
                verificationMethod: `${issuerDid}#bbs-key-1`,
                proofValue: bbsSignature
            }
        };
        console.log('\n[Step 4] Credential issued successfully!');
        console.log('Format: W3C-VC-v2.0 + BBS+');
        console.log('Signing: BBS+ (selective disclosure)');
        console.log('========== ISSUANCE COMPLETE ==========\n');
        return {
            issued: true,
            verifiableCredential: credentialWithProof,
            bbsSignature,
            bbsPublicKey: Buffer.from(bbsKeyPair.publicKey).toString('base64'),
            messageLabels,
            format: 'W3C-VC-v2.0-BBS+'
        };
    });
    fastify.get('/status/:id', async (request, reply) => {
        const { id } = request.params;
        console.log('\n========== CREDENTIAL STATUS CHECK ==========');
        console.log('Credential ID:', id);
        console.log('Status: stub (not implemented)');
        console.log('========== STATUS CHECK COMPLETE ==========\n');
        return { id, status: 'stub' };
    });
};
// Helper function to generate UUIDs for W3C VC IDs
function generateUUID() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
        const r = Math.random() * 16 | 0;
        const v = c === 'x' ? r : (r & 0x3 | 0x8);
        return v.toString(16);
    });
}
exports.default = credentialRoutes;
