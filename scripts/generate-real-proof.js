/**
 * Real SNARK Proof Generator for HALP System (Baby JubJub Commitment)
 * 
 * This script generates real Groth16 proofs using the halp-auth circuit.
 * Updated for the Baby JubJub Pedersen commitment scheme:
 *   C = ms·G_jub + r·H_jub
 * 
 * Circuit public inputs (8 total):
 *   pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge, bbsFingerprint, sessionNonce
 * 
 * Usage: node generate-real-proof.js <challenge> <domain> [outputFile]
 */

// Resolve modules from the circuits directory where snarkjs is installed
const path = require('path');
const circuitsDir = path.join(__dirname, '..', 'circuits');
const walletSdkDir = path.join(__dirname, '..', 'wallet-sdk');

// Try to load from circuits first, then wallet-sdk
let snarkjs, buildPoseidon, buildBabyjub;
try {
    snarkjs = require(path.join(circuitsDir, 'node_modules', 'snarkjs'));
} catch (e) {
    try {
        snarkjs = require(path.join(walletSdkDir, 'node_modules', 'snarkjs'));
    } catch (e2) {
        snarkjs = require('snarkjs');
    }
}

try {
    const circomlibjs = require(path.join(walletSdkDir, 'node_modules', 'circomlibjs'));
    buildPoseidon = circomlibjs.buildPoseidon;
    buildBabyjub = circomlibjs.buildBabyjub;
} catch (e) {
    try {
        const circomlibjs = require(path.join(circuitsDir, 'node_modules', 'circomlibjs'));
        buildPoseidon = circomlibjs.buildPoseidon;
        buildBabyjub = circomlibjs.buildBabyjub;
    } catch (e2) {
        const circomlibjs = require('circomlibjs');
        buildPoseidon = circomlibjs.buildPoseidon;
        buildBabyjub = circomlibjs.buildBabyjub;
    }
}

const crypto = require('crypto');
const fs = require('fs');

// Circuit files
const CIRCUITS_DIR = path.join(__dirname, '..', 'circuits', 'build');
const CIRCUIT_WASM = path.join(CIRCUITS_DIR, 'halp-auth_js', 'halp-auth.wasm');
const CIRCUIT_ZKEY = path.join(CIRCUITS_DIR, 'halp-auth_final.zkey');
const VERIFICATION_KEY = path.join(CIRCUITS_DIR, 'verification_key.json');

const MERKLE_LEVELS = 20;

// BN254 scalar field order
const FIELD_ORDER = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');

// Baby JubJub subgroup order
const BABYJUB_SUBGROUP_ORDER = BigInt('2736030358979909402780800718157159386076813972158567259200215660948447373041');

// Helper to generate random field element
function randomFieldElement() {
    const bytes = crypto.randomBytes(32);
    const value = BigInt('0x' + bytes.toString('hex'));
    return value % FIELD_ORDER;
}

// Helper to generate random Baby JubJub scalar
function randomBabyJubScalar() {
    const bytes = crypto.randomBytes(32);
    const value = BigInt('0x' + bytes.toString('hex'));
    return value % BABYJUB_SUBGROUP_ORDER;
}

// Helper to convert bigint to hex string
function toHex(value) {
    const hex = value.toString(16);
    return '0x' + hex.padStart(64, '0');
}

// Poseidon hash wrapper
class PoseidonWrapper {
    constructor(poseidon) {
        this.poseidon = poseidon;
        this.F = poseidon.F;
    }

    hash2(a, b) {
        const result = this.poseidon([this.F.e(a), this.F.e(b)]);
        return this.F.toObject(result);
    }

    hash3(a, b, c) {
        const result = this.poseidon([this.F.e(a), this.F.e(b), this.F.e(c)]);
        return this.F.toObject(result);
    }

    hashString(str) {
        const bytes = Buffer.from(str, 'utf8');
        const chunks = [];
        for (let i = 0; i < bytes.length; i += 31) {
            const chunk = bytes.slice(i, Math.min(i + 31, bytes.length));
            chunks.push(BigInt('0x' + chunk.toString('hex')));
        }
        
        if (chunks.length === 0) {
            return this.hash2(BigInt(0), BigInt(0));
        } else if (chunks.length === 1) {
            return this.hash2(chunks[0], BigInt(0));
        } else {
            let acc = this.hash2(chunks[0], chunks[1]);
            for (let i = 2; i < chunks.length; i++) {
                acc = this.hash2(acc, chunks[i]);
            }
            return acc;
        }
    }
}

// Generate indexed Merkle tree for non-membership proof
function generateEmptyIndexedMerkleTree(poseidon, levels) {
    const sentinelLeafHash = poseidon.hash3(BigInt(0), BigInt(0), BigInt(0));
    
    const siblings = [];
    const pathIndices = [];
    
    let currentHash = sentinelLeafHash;
    
    for (let i = 0; i < levels; i++) {
        pathIndices.push(0);
        siblings.push(BigInt(0));
        currentHash = poseidon.hash2(currentHash, BigInt(0));
    }
    
    return {
        root: currentHash,
        lowNullifier: BigInt(0),
        lowNullifierNextValue: BigInt(0),
        lowNullifierNextIdx: BigInt(0),
        siblings,
        pathIndices
    };
}

async function generateRealProof(challengeHex, domain) {
    console.log('\n╔════════════════════════════════════════════════════════════════════╗');
    console.log('║    REAL zk-SNARK PROOF GENERATION (Baby JubJub + Groth16)         ║');
    console.log('╚════════════════════════════════════════════════════════════════════╝\n');

    // Check circuit files exist
    if (!fs.existsSync(CIRCUIT_WASM)) {
        throw new Error(`Circuit WASM not found: ${CIRCUIT_WASM}`);
    }
    if (!fs.existsSync(CIRCUIT_ZKEY)) {
        throw new Error(`Circuit zkey not found: ${CIRCUIT_ZKEY}`);
    }

    console.log('[1/9] Initializing Poseidon hash + Baby JubJub...');
    const poseidonRaw = await buildPoseidon();
    const poseidon = new PoseidonWrapper(poseidonRaw);
    const babyjub = await buildBabyjub();
    const F = babyjub.F;
    console.log('      ✓ Poseidon initialized (BN254 curve)');
    console.log('      ✓ Baby JubJub initialized\n');

    // Baby JubJub generators (must match circuit constants)
    const G_jub = [
        F.e(BigInt('5299619240641551281634865583518297030282874472190772894086521144482721001553')),
        F.e(BigInt('16950150798460657717958625567821834550301663161624707787222815936182638968203'))
    ];
    const H_jub = [
        F.e(BigInt('17777552123799933955779906779655732241715742912184938656739573121738514868268')),
        F.e(BigInt('2626589144620713026669568689430873010625803728049924121243784502389097019475'))
    ];

    console.log('[2/9] Generating cryptographic secrets...');
    
    let masterSecret, blindingFactor, sessionNonce;
    let domainHash;
    let pseudonymRaw, nullifierRaw;
    
    const MAX_252_BIT = 2n ** 252n;
    const fitsIn252Bits = (val) => BigInt(val) < MAX_252_BIT;
    
    let attempts = 0;
    const MAX_ATTEMPTS = 100;
    
    while (attempts < MAX_ATTEMPTS) {
        attempts++;
        masterSecret = randomBabyJubScalar();
        blindingFactor = randomBabyJubScalar();
        sessionNonce = randomFieldElement();
        
        domainHash = poseidon.hashString(domain);
        
        // Updated formulas matching the circuit:
        // pseudonym = Poseidon(masterSecret, sessionNonce, domainHash)
        pseudonymRaw = poseidon.hash3(masterSecret, sessionNonce, domainHash);
        // nullifier = Poseidon(masterSecret, domainHash)  — STATIC per domain
        nullifierRaw = poseidon.hash2(masterSecret, domainHash);
        
        if (fitsIn252Bits(pseudonymRaw) && fitsIn252Bits(nullifierRaw)) {
            console.log(`      ✓ Found valid values on attempt ${attempts}`);
            break;
        }
    }
    
    if (attempts >= MAX_ATTEMPTS) {
        throw new Error('Could not generate values that fit in 252 bits after ' + MAX_ATTEMPTS + ' attempts');
    }
    
    console.log('      ✓ Master secret generated (Baby JubJub scalar)');
    console.log('      ✓ Blinding factor generated');
    console.log('      ✓ Session nonce generated\n');

    console.log('[3/9] Computing domain hash...');
    console.log(`      ✓ Domain hash: ${toHex(domainHash).substring(0, 24)}...\n`);

    console.log('[4/9] Computing pseudonym...');
    console.log('      Formula: P = Poseidon(masterSecret, sessionNonce, domainHash)');
    const pseudonym = toHex(pseudonymRaw);
    console.log(`      ✓ Pseudonym: ${pseudonym.substring(0, 40)}...\n`);

    console.log('[5/9] Computing nullifier...');
    console.log('      Formula: Nf = Poseidon(masterSecret, domainHash) — STATIC per domain');
    const nullifier = toHex(nullifierRaw);
    console.log(`      ✓ Nullifier: ${nullifier.substring(0, 40)}...\n`);

    console.log('[6/9] Computing Baby JubJub Pedersen commitment...');
    console.log('      Formula: C = ms·G_jub + r·H_jub');
    
    // Compute C = ms·G + r·H on Baby JubJub
    const msG = babyjub.mulPointEscalar(G_jub, masterSecret);
    const rH = babyjub.mulPointEscalar(H_jub, blindingFactor);
    const C = babyjub.addPoint(msG, rH);
    const commitmentX_big = F.toObject(C[0]);
    const commitmentY_big = F.toObject(C[1]);
    const commitmentX = toHex(commitmentX_big);
    const commitmentY = toHex(commitmentY_big);
    
    console.log(`      ✓ Commitment X: ${commitmentX.substring(0, 40)}...`);
    console.log(`      ✓ Commitment Y: ${commitmentY.substring(0, 40)}...`);
    console.log(`      ✓ On curve: ${babyjub.inCurve(C)}\n`);

    console.log('[7/9] Building indexed Merkle tree for non-membership proof...');
    const merkleTree = generateEmptyIndexedMerkleTree(poseidon, MERKLE_LEVELS);
    const registryRoot = toHex(merkleTree.root);
    console.log(`      ✓ Tree root: ${registryRoot.substring(0, 40)}...`);
    console.log(`      ✓ Tree levels: ${MERKLE_LEVELS}`);
    console.log(`      ✓ Low nullifier: 0 (sentinel node)\n`);

    // BBS fingerprint — for standalone test, use a sentinel (all zeros)
    const bbsFingerprintRaw = BigInt(0);
    const bbsFingerprint = toHex(bbsFingerprintRaw);
    console.log('[8/9] BBS fingerprint: 0x00...00 (standalone test — no BBS+ proof)\n');

    // Parse challenge
    const challenge = challengeHex.startsWith('0x') ? challengeHex : '0x' + challengeHex;

    // Prepare circuit inputs
    const hexToDecimal = (hex) => {
        const cleanHex = hex.startsWith('0x') ? hex.slice(2) : hex;
        return BigInt('0x' + cleanHex).toString();
    };

    const circuitInputs = {
        // Public inputs (8 total)
        pseudonym: hexToDecimal(pseudonym),
        nullifier: hexToDecimal(nullifier),
        commitmentX: hexToDecimal(commitmentX),
        commitmentY: hexToDecimal(commitmentY),
        registryRoot: hexToDecimal(registryRoot),
        challenge: hexToDecimal(challenge),
        bbsFingerprint: hexToDecimal(bbsFingerprint),
        sessionNonce: hexToDecimal(toHex(sessionNonce)),
        // Private inputs
        masterSecret: masterSecret.toString(),
        domainHash: domainHash.toString(),
        blindingFactor: blindingFactor.toString(),
        lowNullifier: merkleTree.lowNullifier.toString(),
        lowNullifierNextValue: merkleTree.lowNullifierNextValue.toString(),
        lowNullifierNextIdx: merkleTree.lowNullifierNextIdx.toString(),
        merkleSiblings: merkleTree.siblings.map(s => s.toString()),
        merklePathIndices: merkleTree.pathIndices
    };

    console.log('[9/9] Generating Groth16 proof with snarkjs...');
    console.log('      ⏳ This may take 10-30 seconds (Baby JubJub scalar mul is heavy)...\n');
    
    const startTime = Date.now();

    console.log('      ┌─────────────────────────────────────────────────────┐');
    console.log('      │  CIRCUIT INPUTS (PUBLIC — 8 total)                  │');
    console.log('      ├─────────────────────────────────────────────────────┤');
    console.log(`      │  Pseudonym:     ${pseudonym.substring(0, 28)}...  │`);
    console.log(`      │  Nullifier:     ${nullifier.substring(0, 28)}...  │`);
    console.log(`      │  Commitment X:  ${commitmentX.substring(0, 28)}...  │`);
    console.log(`      │  Commitment Y:  ${commitmentY.substring(0, 28)}...  │`);
    console.log(`      │  Registry Root: ${registryRoot.substring(0, 28)}...  │`);
    console.log(`      │  Challenge:     ${challenge.substring(0, 28)}...  │`);
    console.log(`      │  BBS Fingerpr.: ${bbsFingerprint.substring(0, 28)}...  │`);
    console.log(`      │  Session Nonce: ${toHex(sessionNonce).substring(0, 28)}...  │`);
    console.log('      └─────────────────────────────────────────────────────┘\n');

    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
        circuitInputs,
        CIRCUIT_WASM,
        CIRCUIT_ZKEY
    );

    const proofTime = Date.now() - startTime;

    console.log('      ┌─────────────────────────────────────────────────────┐');
    console.log('      │  GROTH16 PROOF GENERATED                            │');
    console.log('      ├─────────────────────────────────────────────────────┤');
    console.log(`      │  π_a[0]: ${proof.pi_a[0].substring(0, 30)}...   │`);
    console.log(`      │  π_a[1]: ${proof.pi_a[1].substring(0, 30)}...   │`);
    console.log(`      │  π_b[0][0]: ${proof.pi_b[0][0].substring(0, 26)}... │`);
    console.log(`      │  π_b[0][1]: ${proof.pi_b[0][1].substring(0, 26)}... │`);
    console.log(`      │  π_c[0]: ${proof.pi_c[0].substring(0, 30)}...   │`);
    console.log(`      │  π_c[1]: ${proof.pi_c[1].substring(0, 30)}...   │`);
    console.log('      ├─────────────────────────────────────────────────────┤');
    console.log(`      │  Time: ${proofTime}ms                              │`);
    console.log(`      │  Public signals: ${publicSignals.length}                          │`);
    console.log('      └─────────────────────────────────────────────────────┘\n');

    // Verify the proof locally
    console.log('[VERIFY] Verifying proof locally with verification key...');
    const vKey = JSON.parse(fs.readFileSync(VERIFICATION_KEY, 'utf8'));
    const isValid = await snarkjs.groth16.verify(vKey, publicSignals, proof);
    
    if (isValid) {
        console.log('         ✅ LOCAL VERIFICATION PASSED!\n');
    } else {
        console.log('         ❌ LOCAL VERIFICATION FAILED!\n');
    }

    // Prepare output
    const result = {
        success: true,
        proofGenerated: true,
        proofTime: proofTime,
        localVerification: isValid,
        proof: {
            pi_a: proof.pi_a,
            pi_b: proof.pi_b,
            pi_c: proof.pi_c,
            protocol: proof.protocol || 'groth16',
            curve: proof.curve || 'bn128'
        },
        publicSignals: publicSignals,
        publicInputs: {
            pseudonym: pseudonym,
            nullifier: nullifier,
            commitmentX: commitmentX,
            commitmentY: commitmentY,
            registryRoot: registryRoot,
            challenge: challenge,
            bbsFingerprint: bbsFingerprint,
            sessionNonce: toHex(sessionNonce)
        },
        metadata: {
            domain: domain,
            timestamp: Date.now(),
            circuitFile: 'halp-auth.circom',
            provingSystem: 'Groth16',
            curve: 'BN254 (alt_bn128)',
            commitmentScheme: 'Baby JubJub Pedersen (C = ms·G + r·H)'
        }
    };

    console.log('╔════════════════════════════════════════════════════════════════════╗');
    console.log('║                ✅ PROOF GENERATION COMPLETE                       ║');
    console.log('╠════════════════════════════════════════════════════════════════════╣');
    console.log(`║  Proof Time:        ${proofTime}ms`);
    console.log(`║  Local Verified:    ${isValid ? 'YES ✓' : 'NO ✗'}`);
    console.log(`║  Public Signals:    ${publicSignals.length}`);
    console.log(`║  Domain:            ${domain}`);
    console.log(`║  Commitment:        Baby JubJub Pedersen`);
    console.log('╚════════════════════════════════════════════════════════════════════╝\n');

    return result;
}

// Main execution
async function main() {
    const args = process.argv.slice(2);
    
    if (args.length < 2) {
        console.log('Usage: node generate-real-proof.js <challenge> <domain> [outputFile]');
        console.log('\nExample:');
        console.log('  node generate-real-proof.js 0x1234... test.halp.local proof-output.json');
        process.exit(1);
    }

    const challenge = args[0];
    const domain = args[1];
    const outputFile = args[2];

    try {
        const result = await generateRealProof(challenge, domain);
        
        if (outputFile) {
            fs.writeFileSync(outputFile, JSON.stringify(result, null, 2));
            console.log(`Proof saved to: ${outputFile}`);
        }
        
        // Output JSON for PowerShell to parse
        console.log('\n--- JSON OUTPUT START ---');
        console.log(JSON.stringify(result));
        console.log('--- JSON OUTPUT END ---');
        
        process.exit(0);
    } catch (error) {
        console.error('Error generating proof:', error.message);
        if (process.env.DEBUG) console.error(error.stack);
        console.log('\n--- JSON OUTPUT START ---');
        console.log(JSON.stringify({ success: false, error: error.message }));
        console.log('--- JSON OUTPUT END ---');
        process.exit(1);
    }
}

main();
