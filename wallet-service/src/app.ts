import express, { Request, Response } from 'express';
import cors from 'cors';
import path from 'path';
import walletRoutes, { credentialStore } from './routes/wallet';
import { openLog } from 'wallet-sdk';

// G-4: credentials survive restarts (HALP_DATA_DIR; memory only with NODE_ENV=development).
try {
  credentialStore.open(openLog('credentials'));
  console.log(`Credential store: ${credentialStore.size} credential(s) loaded`);
} catch (e) {
  console.error(`\n✗ ${(e as Error).message}\n`);
  process.exit(1);
}

const app = express();
const PORT = process.env.PORT || 3004;

// Middleware
app.use(cors());
app.use(express.json());

// Serve static files (frontend)
app.use(express.static(path.join(__dirname, '../public')));

// API Routes
app.use('/api/wallet', walletRoutes);

// Serve frontend for all non-API routes
app.get('*', (req: Request, res: Response) => {
  if (!req.path.startsWith('/api')) {
    res.sendFile(path.join(__dirname, '../public/index.html'));
  }
});

app.listen(PORT, () => {
  console.log('\n┌──────────────────────────────────────────┐');
  console.log('│   HALP WALLET SERVICE STARTING...        │');
  console.log('└──────────────────────────────────────────┘\n');
  console.log('🎒 Wallet Service Ready');
  console.log(`🚀 Server listening at http://localhost:${PORT}`);
  console.log('\nAvailable endpoints:');
  console.log('  POST /api/wallet/request-credential  - (501) blind issuance, pending Stack N');
  console.log('  POST /api/wallet/authenticate        - (501) Stack N login, pending');
  console.log('  POST /api/wallet/store               - Store a credential');
  console.log('  GET  /api/wallet/credentials         - Get all stored credentials');
  console.log('  GET  /api/wallet/credentials/:id     - Get specific credential');
  console.log('  DELETE /api/wallet/credentials/:id   - Delete a credential');
  console.log('\nFrontend UI available at: http://localhost:3004');
  console.log('\nReady to manage credentials...\n');
});
