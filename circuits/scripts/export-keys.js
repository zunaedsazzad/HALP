/**
 * Export Keys Script for HALP Circuit
 * 
 * Copies the generated circuit files to wallet-sdk and verifier-service
 * so they can generate and verify SNARK proofs.
 * 
 * Files distributed:
 * - wallet-sdk: halp-auth.wasm (witness), halp-auth_final.zkey (proving), verification_key.json,
 *   verification_key_with_delta1.json, setup-provenance.json (who made the key; DEV-ONLY until the
 *   R-3 ceremony)
 * - verifier-service: verification_key.json, verification_key_with_delta1.json (the key the
 *   verifier loads since A1, 2026-12-26), setup-provenance.json
 * - next to every copy: verification_key.sha256 (VK_SHA256) and verification_key_with_delta1.sha256
 *   (VK_SHA256_D1, the pin of the committed-input method: it covers δ1, which snarkjs's vk lacks)
 *
 * Nothing is copied unless the build verifies first (verifyBuild):
 * - the key is a BLS12-381 key (the circuit is compiled with --prime bls12381 since the 2026-12
 *   port off BN254; docs/leg-b-curve-migration.md);
 * - R-3: the zkey embeds the same verification key as verification_key.json;
 * - Phase 1b: the zkey is well-formed (δ1, δ2 valid, non-identity, e(δ1,g2) = e(g1,δ2)),
 *   so the proofs it makes hide the witness;
 * - Phase 1b: snarkjs.zKey.verifyFromR1cs(r1cs, ptau, zkey) — the key belongs to THIS circuit and
 *   THIS powers-of-tau file (PTAU=<path>, else build/pot_bls12381_dev-only.ptau from
 *   trusted-setup.js; no ptau → refuse). The Hermez ptau is BN254-only and cannot verify this key.
 * - A1: δ1 read by vk-pin.readZkeyDeltas equals δ1 from snarkjs's zKey.exportJson
 *   (`snarkjs zkey export json`); the vk with δ1 passes the committed-input key checks
 *   (γ2 = G2 generator, δ1 valid with e(δ1,g2) = e(g1,δ2), IC_ms ≠ 0; groth16-committed.ts).
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const BUILD_DIR = path.join(__dirname, '..', 'build');
const WALLET_SDK_DIR = path.join(__dirname, '..', '..', 'wallet-sdk', 'circuits');
const VERIFIER_SERVICE_DIR = path.join(__dirname, '..', '..', 'verifier-service', 'circuits');
const PTAU_CANDIDATES = [
    path.join(BUILD_DIR, 'pot_bls12381_dev-only.ptau'), // trusted-setup.js (single party, dev only)
];

// Files needed for proof generation (wallet-sdk)
const FILES_FOR_WALLET = [
    { src: 'halp-auth_js/halp-auth.wasm', desc: 'WASM witness calculator' },
    { src: 'halp-auth_final.zkey', desc: 'Proving key (Groth16)' },
    { src: 'verification_key.json', desc: 'Verification key (for local testing)' },
    { src: 'verification_key_with_delta1.json', desc: 'Verification key with δ1 (pinned by VK_SHA256_D1)' },
    { src: 'setup-provenance.json', desc: 'Setup provenance (dev-only flag, hashes)', optional: true }
];

// Files needed for proof verification (verifier-service)
const FILES_FOR_VERIFIER = [
    { src: 'verification_key.json', desc: 'Verification key' },
    { src: 'verification_key_with_delta1.json', desc: 'Verification key with δ1 (the key the verifier loads)' },
    { src: 'setup-provenance.json', desc: 'Setup provenance (dev-only flag, hashes)', optional: true }
];

function ensureDir(dir) {
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
        console.log(`  Created directory: ${dir}`);
    }
}

function copyFile(src, dest, desc, optional = false) {
    if (!fs.existsSync(src)) {
        if (optional) {
            console.log(`  – ${path.basename(dest)} not in the build (optional, skipped)`);
            return true;
        }
        console.error(`  ✗ Source file not found: ${src}`);
        return false;
    }
    
    fs.copyFileSync(src, dest);
    const stats = fs.statSync(dest);
    const sizeStr = stats.size > 1024 * 1024 
        ? `${(stats.size / 1024 / 1024).toFixed(2)} MB`
        : `${(stats.size / 1024).toFixed(1)} KB`;
    console.log(`  ✓ ${path.basename(dest)} (${sizeStr}) - ${desc}`);
    return true;
}

/**
 * Verify a build before anything is exported. Returns { hash: VK_SHA256, hashD1: VK_SHA256_D1,
 * vkD1: the vk with δ1 }; throws on any failure. `files` defaults to the build directory; `pin`
 * is wallet-sdk/dist/vk-pin.js, `gc` wallet-sdk/dist/groth16-committed.js.
 */
async function verifyBuild(files = {}, log = console.log) {
    let pin, gc;
    try {
        pin = require(path.join(__dirname, '..', '..', 'wallet-sdk', 'dist', 'vk-pin.js'));
        gc = require(path.join(__dirname, '..', '..', 'wallet-sdk', 'dist', 'groth16-committed.js'));
    } catch {
        throw new Error('wallet-sdk is not built: run `cd wallet-sdk && npm run build`, then export-keys again');
    }
    const snarkjs = require('snarkjs');
    const zkey = files.zkey || path.join(BUILD_DIR, 'halp-auth_final.zkey');
    const vkFile = files.vk || path.join(BUILD_DIR, 'verification_key.json');
    const r1cs = files.r1cs || path.join(BUILD_DIR, 'halp-auth.r1cs');
    const ptau = files.ptau || process.env.PTAU || PTAU_CANDIDATES.find((f) => fs.existsSync(f));
    for (const [what, f] of [['zkey', zkey], ['verification key', vkFile], ['r1cs', r1cs]]) {
        if (typeof f === 'string' && !fs.existsSync(f)) throw new Error(`${what} not found: ${f}`);
    }
    if (!ptau || !fs.existsSync(ptau)) {
        throw new Error(`no powers-of-tau file (set PTAU=<path>, or put one at ${PTAU_CANDIDATES.join(' or ')}); refusing to export an unverified key`);
    }

    // The curve: BLS12-381 only (a BN254 key cannot verify proofs of this circuit).
    const vk = JSON.parse(fs.readFileSync(vkFile, 'utf8'));
    if (vk.curve !== 'bls12381') {
        throw new Error(`${path.basename(vkFile)} is a ${vk.curve} key, not a BLS12-381 (bls12381) key`);
    }

    // R-3: the zkey and the vk belong together.
    const hash = pin.vkHash(vk);
    const zkeyHash = await pin.zkeyVkHash(zkey);
    if (zkeyHash !== hash) {
        throw new Error(`${path.basename(String(zkey))} (${zkeyHash.slice(0, 16)}…) does not match ${path.basename(vkFile)} (${hash.slice(0, 16)}…)`);
    }
    log(`  ✓ zkey and verification key match (VK_SHA256 ${hash.slice(0, 16)}…)`);

    // Phase 1b: privacy — δ1, δ2 well-formed.
    pin.assertZkeyWellFormed(zkey);
    log('  ✓ proving key well-formed: δ1, δ2 valid, non-identity, e(δ1,g2) = e(g1,δ2)');

    // Phase 1b: the key is the one this circuit and this ptau produce.
    log(`  … verifyFromR1cs against ${path.basename(ptau)} (takes a while)`);
    const ok = await snarkjs.zKey.verifyFromR1cs(r1cs, ptau, zkey, { info() {}, debug() {}, warn() {}, error: console.error });
    if (ok !== true) throw new Error('snarkjs.zKey.verifyFromR1cs failed: the zkey does not belong to this circuit and ptau');
    log('  ✓ verifyFromR1cs: the zkey belongs to this circuit and this powers of tau');

    // A1: δ1 (in the zkey only) — two independent readers must agree, then the vk with δ1 must
    // pass the committed-input key checks. Its hash is VK_SHA256_D1.
    const zkeyData = typeof zkey === 'string' ? new Uint8Array(fs.readFileSync(zkey)) : zkey.data;
    const d1Header = pin.readZkeyDeltas(zkeyData).delta1;
    const d1Snarkjs = await gc.delta1ViaSnarkjs(typeof zkey === 'string' ? zkey : { type: 'mem', data: zkeyData });
    if (d1Header.x !== d1Snarkjs.x || d1Header.y !== d1Snarkjs.y) {
        throw new Error('δ1 from vk-pin.readZkeyDeltas differs from δ1 of snarkjs zkey export json');
    }
    const vkD1 = gc.vkWithDelta1(vk, d1Header);
    const hashD1 = pin.vkHash(vkD1);
    gc.loadVerifierKey(vkD1, hashD1); // γ2 = generator, δ1 valid and tied to δ2, IC_ms ≠ 0
    log(`  ✓ δ1: readZkeyDeltas = snarkjs export json; committed-input key checks pass (VK_SHA256_D1 ${hashD1.slice(0, 16)}…)`);
    return { hash, hashD1, vkD1 };
}

async function main() {
    console.log('='.repeat(70));
    console.log('Exporting Circuit Files to Services');
    console.log('='.repeat(70));
    
    // Check build directory exists
    if (!fs.existsSync(BUILD_DIR)) {
        console.error(`\n✗ Build directory not found: ${BUILD_DIR}`);
        console.error('  Run the circuit build first: .\\build-circuit.ps1');
        process.exit(1);
    }
    
    // Verify before copying anything (a failed check must not leave a half-exported key behind).
    console.log('\n[verify build]');
    let hash, hashD1;
    try {
        const v = await verifyBuild();
        hash = v.hash;
        hashD1 = v.hashD1;
        fs.writeFileSync(path.join(BUILD_DIR, 'verification_key_with_delta1.json'), JSON.stringify(v.vkD1, null, 2));
        // Record both pins in the provenance (written by trusted-setup.js) before it is copied.
        const provFile = path.join(BUILD_DIR, 'setup-provenance.json');
        if (fs.existsSync(provFile)) {
            const prov = JSON.parse(fs.readFileSync(provFile, 'utf8'));
            prov.pins = {
                VK_SHA256: hash,
                VK_SHA256_D1: hashD1,
                note: 'VK_SHA256 = vkHash(verification_key.json); VK_SHA256_D1 = vkHash(verification_key_with_delta1.json), ' +
                    'the vk with vk_delta_1 added (committed-input Groth16, wallet-sdk/src/groth16-committed.ts). Pin VK_SHA256_D1.',
            };
            prov.verificationKeyWithDelta1 = {
                file: 'verification_key_with_delta1.json',
                sha256OfFile: crypto.createHash('sha256').update(fs.readFileSync(path.join(BUILD_DIR, 'verification_key_with_delta1.json'))).digest('hex'),
            };
            fs.writeFileSync(provFile, JSON.stringify(prov, null, 2) + '\n');
        }
    } catch (e) {
        console.error(`\n✗ ${e.message}`);
        console.error('  Nothing was exported.');
        process.exit(1);
    }

    // Ensure target directories exist
    ensureDir(WALLET_SDK_DIR);
    ensureDir(VERIFIER_SERVICE_DIR);
    
    let allSuccess = true;
    
    // Copy files to wallet-sdk
    console.log('\n[wallet-sdk/circuits]');
    console.log('  For: SNARK proof generation');
    for (const file of FILES_FOR_WALLET) {
        const src = path.join(BUILD_DIR, file.src);
        const dest = path.join(WALLET_SDK_DIR, path.basename(file.src));
        if (!copyFile(src, dest, file.desc, file.optional)) {
            allSuccess = false;
        }
    }
    
    // Copy files to verifier-service
    console.log('\n[verifier-service/circuits]');
    console.log('  For: SNARK proof verification');
    for (const file of FILES_FOR_VERIFIER) {
        const src = path.join(BUILD_DIR, file.src);
        const dest = path.join(VERIFIER_SERVICE_DIR, path.basename(file.src));
        if (!copyFile(src, dest, file.desc, file.optional)) {
            allSuccess = false;
        }
    }
    
    // R-3: the verification key's fingerprint (VK_SHA256, computed by verifyBuild), written next
    // to every copy so the values can be published and pinned (verifier and wallet: VK_SHA256_D1).
    if (allSuccess) {
        for (const dir of [BUILD_DIR, WALLET_SDK_DIR, VERIFIER_SERVICE_DIR]) {
            fs.writeFileSync(path.join(dir, 'verification_key.sha256'), hash + '\n');
            fs.writeFileSync(path.join(dir, 'verification_key_with_delta1.sha256'), hashD1 + '\n');
        }
        console.log(`\n[R-3] VK_SHA256    = ${hash}`);
        console.log(`[A1]  VK_SHA256_D1 = ${hashD1}`);
        console.log('  written to verification_key.sha256 and verification_key_with_delta1.sha256 (build, wallet-sdk, verifier-service).');
        console.log('  Pin it in the verifier and wallet configuration: VK_SHA256_D1=' + hashD1);
    }

    // Summary
    console.log('\n' + '='.repeat(70));
    if (allSuccess) {
        console.log('✓ Export Complete!');
        console.log('='.repeat(70));
        
        console.log('\nFiles exported to:');
        console.log(`  ${WALLET_SDK_DIR}/`);
        fs.readdirSync(WALLET_SDK_DIR).forEach(f => {
            console.log(`    - ${f}`);
        });
        console.log(`  ${VERIFIER_SERVICE_DIR}/`);
        fs.readdirSync(VERIFIER_SERVICE_DIR).forEach(f => {
            console.log(`    - ${f}`);
        });
        
        console.log('\nNext Steps:');
        console.log('  1. Restart the services to load new circuit files:');
        console.log('     Stop-Job *; Remove-Job *');
        console.log('     .\\scripts\\start-all-services.ps1');
        console.log('  2. Test the full flow:');
        console.log('     .\\scripts\\test-full-flow.ps1');
    } else {
        console.log('✗ Export had errors - some files were not copied');
        console.log('='.repeat(70));
        process.exit(1);
    }
}

module.exports = { verifyBuild };

if (require.main === module) {
    main()
        .then(() => process.exit(0))
        .catch((err) => {
            console.error('Export failed:', err);
            process.exit(1);
        });
}
