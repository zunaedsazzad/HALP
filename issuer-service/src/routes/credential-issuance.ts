import { FastifyPluginAsync } from 'fastify';
import { issuancePolicy } from '../services/issuance-policy';

/**
 * Credential issuance routes.
 *
 * Stack L (mattr BBS+ signing over a static Baby JubJub commitment, /request-anonymous,
 * /issue) was removed; see git tag `stack-l-final`. The request queue below is kept.
 * Signing moves to Stack N blind issuance (wallet-sdk BlindIssuance):
 *   /request carries a BlindCommitMsg (holderCommit), /approve returns a PartialSigMsg
 *   (issuerBlindSign), and the wallet unblinds (holderUnblind). Until that is wired,
 *   /approve answers 501.
 */

// In-memory storage for pending credential requests
interface PendingRequest {
  id: string;
  subject: string;
  type: string;
  claim: any;
  requestedAt: string;
  requesterInfo?: any;
  status: 'pending' | 'approved' | 'rejected';
  /** HMAC of the vetted identity (R-2 issuance policy); never the identity itself */
  idKey: string;
}

const pendingRequests = new Map<string, PendingRequest>();
const processedRequests = new Map<string, any>(); // approved credentials (filled once /approve is wired)

const credentialRoutes: FastifyPluginAsync = async (fastify) => {
  // Submit a credential request (user wallet submits this)
  fastify.post('/request', async (request, reply) => {
    console.log('\n╔══════════════════════════════════════════════════════════════════╗');
    console.log('║     API CALL RECEIVED: CREDENTIAL REQUEST (Wallet → Issuer)     ║');
    console.log('╚══════════════════════════════════════════════════════════════════╝');
    console.log('\n[Teacher Demo] Issuer Receiving Credential Request\n');
    console.log('📥 INCOMING HTTP REQUEST');
    console.log('  Method: POST');
    console.log('  Endpoint: /credentials/request');
    console.log('  Timestamp:', new Date().toISOString());
    
    const body = request.body as any || {};
    console.log('\n  Request Body:');
    console.log(JSON.stringify(body, null, 4).split('\n').map(l => '    ' + l).join('\n'));
    
 
    // R-2: one live credential (or pending request) per vetted identity; cool-down after revocation.
    const policy = issuancePolicy();
    const identity = policy.identityOf(body);
    if (!identity) {
      return reply.code(400).send({ success: false, error: `The request must carry the vetted identity (${policy.identityAttribute})` });
    }
    const idKey = policy.idKey(identity);
    const decision = policy.check(idKey);
    if (!decision.ok) {
      if (decision.retryAfterSeconds) reply.header('Retry-After', String(decision.retryAfterSeconds));
      return reply.code(decision.status).send({ success: false, error: decision.message, reason: decision.reason });
    }

    const requestId = `req-${generateUUID()}`;
    
    const pendingRequest: PendingRequest = {
      id: requestId,
      subject: body.subject || 'did:example:unknown',
      type: body.type || 'ExampleCredential',
      claim: body.claim || {},
      requestedAt: new Date().toISOString(),
      requesterInfo: body.requesterInfo || {},
      status: 'pending',
      idKey,
    };
    
    policy.recordRequested(idKey, requestId);
    pendingRequests.set(requestId, pendingRequest);
    
    console.log('\n═══════════════════════════════════════════════════════════════════');
    console.log('✅ REQUEST QUEUED FOR APPROVAL');
    console.log('   Request ID:', requestId);
    console.log('   Subject DID:', pendingRequest.subject);
    console.log('   Credential Type:', pendingRequest.type);
    console.log('   Status: PENDING (waiting for issuer approval)');
    console.log('   Queue Position:', pendingRequests.size);
    console.log('═══════════════════════════════════════════════════════════════════\n');
    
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
    
    console.log(`\n📋 Fetching pending requests: ${pending.length} found`);
    console.log('');
    
    return {
      success: true,
      count: pending.length,
      requests: pending
    };
  });
  

  // Approve a credential request (issuer action). Pending Stack N blind issuance.
  fastify.post('/approve', async (request, reply) => {
    const body = (request.body as any) || {};
    const pendingReq = pendingRequests.get(body.requestId);
    if (!pendingReq) return reply.code(404).send({ success: false, error: 'Request not found' });
    if (pendingReq.status !== 'pending') {
      return reply.code(400).send({ success: false, error: 'Request already processed' });
    }
    return reply.code(501).send({
      success: false,
      error: 'Not implemented: BBS+ signing is pending Stack N blind-issuance integration (BlindIssuance.issuerBlindSign)',
    });
  });
  
  // Reject a credential request (issuer action)
  fastify.post('/reject', async (request, reply) => {
    console.log('\n========== REJECTING CREDENTIAL REQUEST ==========');
    const body = request.body as any || {};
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
    issuancePolicy().recordRejected(pendingReq.idKey, requestId);
    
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
    const { id } = (request.params as any);
    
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
    
    const response: any = {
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


  fastify.get('/status/:id', async (request, reply) => {
    const { id } = (request.params as any);
    console.log('\n========== CREDENTIAL STATUS CHECK ==========');
    console.log('Credential ID:', id);
    console.log('Status: stub (not implemented)');
    console.log('========== STATUS CHECK COMPLETE ==========\n');
    return { id, status: 'stub' };
  });
};

// Helper function to generate UUIDs for W3C VC IDs
function generateUUID(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = Math.random() * 16 | 0;
    const v = c === 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

export default credentialRoutes;
