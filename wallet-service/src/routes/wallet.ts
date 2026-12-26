import { Router, Request, Response } from 'express';
import { CredentialStore } from '../credential-store';

/**
 * Wallet routes.
 *
 * Stack L (AnonymousCredentialRequester, HybridProofGenerator, static Baby JubJub
 * commitment, /request-credential-anonymous, /check-request, /verify) was removed;
 * see git tag `stack-l-final`. Credential storage is kept.
 *
 * Stage 5/6 brings back, on Stack N (wallet-sdk):
 *   POST /request-credential : BlindIssuance.holderCommit → issuer /credentials/request,
 *                              then holderUnblind on the issuer's PartialSigMsg
 *   POST /authenticate       : verifier /auth/challenge → loginTarget(verifierUrl, challenge, pins), which
 *                              decides the domain, the ID type and the day or refuses (docs/daily-ids.md;
 *                              pins = new IdScopePins(openLog('id-scopes')), one per process; no HTTP
 *                              route may reset a pin while this service has no authentication)
 *                              → AuthOrchestrator.proveAuth (Leg A, D-link and
 *                              Groth16 with ms committed, one call; Groth16Committed.openCommittedProver
 *                              under VK_SHA256_D1) → verifier /proof/verify/hybrid with
 *                              { challengeId, package: AuthOrchestrator.toWire(pkg) } (ms, v, C never leave)
 * Until then both answer 501. The master secret stays in wallet-sdk MasterSecretManager.
 */

const router = Router();

// In-memory credential store (in production, use a database)
interface StoredCredential {
  id: string;
  credential: any;
  signature?: any;          // Stack N: BlindIssuance.CredentialSignature (after holderUnblind)
  issuerPublicKey?: string; // Stack N: issuer BBS+ pk (hex), from the verifier/wallet trust store
  storedAt: string;
}

/** Persistent (G-4): app.ts opens it on the 'credentials' log before listening. */
export const credentialStore = new CredentialStore<StoredCredential>();

const notImplemented = (what: string) => (_req: Request, res: Response) =>
  res.status(501).json({ success: false, error: `Not implemented: ${what} is pending Stack N integration` });

router.post('/request-credential', notImplemented('blind credential issuance (BlindIssuance)'));
router.post('/authenticate', notImplemented('authentication (AuthOrchestrator.proveAuth + Groth16)'));

// Store credential manually
router.post('/store', async (req: Request, res: Response) => {
  try {
    const { credential } = req.body;

    if (!credential || !credential.id) {
      return res.status(400).json({ 
        success: false, 
        error: 'Invalid credential: missing id' 
      });
    }

    console.log('\n========== STORING CREDENTIAL ==========');
    console.log('Credential ID:', credential.id);

    const stored: StoredCredential = {
      id: credential.id,
      credential,
      storedAt: new Date().toISOString(),
    };

    credentialStore.set(stored.id, stored);
    console.log('✓ Credential stored successfully');
    console.log('Total credentials in wallet:', credentialStore.size);
    console.log('========== STORE COMPLETE ==========\n');

    res.json({ 
      success: true, 
      id: stored.id,
      storedAt: stored.storedAt,
    });
  } catch (error: any) {
    console.error('✗ Error storing credential:', error.message);
    res.status(500).json({ 
      success: false, 
      error: error.message 
    });
  }
});

// Get all credentials
router.get('/credentials', async (req: Request, res: Response) => {
  try {
    console.log('\n========== RETRIEVING ALL CREDENTIALS ==========');
    const credentials = Array.from(credentialStore.values());
    console.log('Total credentials:', credentials.length);
    console.log('========== RETRIEVAL COMPLETE ==========\n');

    res.json({ 
      success: true, 
      count: credentials.length,
      credentials 
    });
  } catch (error: any) {
    console.error('✗ Error retrieving credentials:', error.message);
    res.status(500).json({ 
      success: false, 
      error: error.message 
    });
  }
});

// Get specific credential
router.get('/credentials/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const stored = credentialStore.get(id);

    if (!stored) {
      return res.status(404).json({ 
        success: false, 
        error: 'Credential not found' 
      });
    }

    console.log('\n========== RETRIEVING CREDENTIAL ==========');
    console.log('Credential ID:', id);
    console.log('✓ Credential found');
    console.log('========== RETRIEVAL COMPLETE ==========\n');

    res.json({ 
      success: true, 
      ...stored 
    });
  } catch (error: any) {
    console.error('✗ Error retrieving credential:', error.message);
    res.status(500).json({ 
      success: false, 
      error: error.message 
    });
  }
});

// Delete credential
router.delete('/credentials/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    
    if (!credentialStore.has(id)) {
      return res.status(404).json({ 
        success: false, 
        error: 'Credential not found' 
      });
    }

    console.log('\n========== DELETING CREDENTIAL ==========');
    console.log('Credential ID:', id);
    
    credentialStore.delete(id);
    console.log('✓ Credential deleted');
    console.log('Remaining credentials:', credentialStore.size);
    console.log('========== DELETION COMPLETE ==========\n');

    res.json({ 
      success: true, 
      message: 'Credential deleted successfully' 
    });
  } catch (error: any) {
    console.error('✗ Error deleting credential:', error.message);
    res.status(500).json({ 
      success: false, 
      error: error.message 
    });
  }
});

router.get('/authenticate/status', (_req: Request, res: Response) => {
  res.json({ success: true, ready: false, stack: 'N', credentialsCount: credentialStore.size });
});

export default router;
