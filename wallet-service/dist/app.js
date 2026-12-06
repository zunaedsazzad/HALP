"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = __importDefault(require("express"));
const cors_1 = __importDefault(require("cors"));
const path_1 = __importDefault(require("path"));
const wallet_1 = __importDefault(require("./routes/wallet"));
const app = (0, express_1.default)();
const PORT = process.env.PORT || 3004;
// Middleware
app.use((0, cors_1.default)());
app.use(express_1.default.json());
// Serve static files (frontend)
app.use(express_1.default.static(path_1.default.join(__dirname, '../public')));
// API Routes
app.use('/api/wallet', wallet_1.default);
// Serve frontend for all non-API routes
app.get('*', (req, res) => {
    if (!req.path.startsWith('/api')) {
        res.sendFile(path_1.default.join(__dirname, '../public/index.html'));
    }
});
app.listen(PORT, () => {
    console.log('\n┌──────────────────────────────────────────┐');
    console.log('│   HALP WALLET SERVICE STARTING...        │');
    console.log('└──────────────────────────────────────────┘\n');
    console.log('🎒 Wallet Service Ready');
    console.log(`🚀 Server listening at http://localhost:${PORT}`);
    console.log('\nAvailable endpoints:');
    console.log('  POST /api/wallet/request-credential  - Request credential from issuer');
    console.log('  POST /api/wallet/store               - Store a credential');
    console.log('  GET  /api/wallet/credentials         - Get all stored credentials');
    console.log('  GET  /api/wallet/credentials/:id     - Get specific credential');
    console.log('  POST /api/wallet/verify              - Verify a credential');
    console.log('  DELETE /api/wallet/credentials/:id   - Delete a credential');
    console.log('\nFrontend UI available at: http://localhost:3004');
    console.log('\nReady to manage credentials...\n');
});
