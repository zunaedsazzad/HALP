/**
 * Trusted Setup Script for HALP Authentication Circuit — DEVELOPMENT KEYS ONLY
 *
 * The circuit is compiled over the BLS12-381 scalar field (circom --prime bls12381; see
 * docs/leg-b-curve-migration.md). This script makes a SINGLE-PARTY Groth16 setup on bls12381:
 * 1. Powers of Tau (phase 1), generated here: one contribution, then a random beacon
 * 2. Circuit-specific setup (phase 2): one contribution
 * 3. Verification key export, then snarkjs.zKey.verifyFromR1cs
 *
 * ⚠️  DEV-ONLY. Whoever runs this script could keep the toxic waste and forge proofs. Use the
 * result for development, tests and benchmarks, never for a deployment. It is labelled so:
 * - the phase-1 file is build/pot_bls12381_dev-only.ptau;
 * - every contribution recorded inside the ptau and the zkey is named "HALP DEV-ONLY …";
 * - build/setup-provenance.json says so (scripts/export-keys.js copies it next to the keys).
 *
 * Production keys come from the R-3 multi-party ceremony (docs/defect-remediation-plan.md §5).
 * Its phase 1 is HALP's own BLS12-381 Powers of Tau (docs/leg-b-curve-migration.md §6, option A).
 * The Hermez ptau that R-3 used to name is BN254-only and cannot serve this circuit: --hermez
 * is refused.
 *
 * Usage:
 *   node trusted-setup.js              # dev ptau (power 15; the A1 circuit has 1,125 constraints, 2^11 would do) + dev zkey
 *   node trusted-setup.js --skip-ptau  # reuse build/pot_bls12381_dev-only.ptau, or PTAU=<path>
 *   node trusted-setup.js --power=16   # a bigger dev ptau
 */

const snarkjs = require('snarkjs');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const CURVE = 'bls12381';
/** BLS12-381 scalar field order: the prime of an r1cs compiled with --prime bls12381. */
const Q_BLS12381 = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const BUILD_DIR = path.join(__dirname, '..', 'build');
const R1CS_FILE = path.join(BUILD_DIR, 'halp-auth.r1cs');

// Single-party phase 1 made by this script (development only).
const LOCAL_PTAU_FILE = path.join(BUILD_DIR, 'pot_bls12381_dev-only.ptau');

// Output files
const ZKEY_INIT_FILE = path.join(BUILD_DIR, 'halp-auth_0.zkey');
const ZKEY_FINAL_FILE = path.join(BUILD_DIR, 'halp-auth_final.zkey');
const VKEY_FILE = path.join(BUILD_DIR, 'verification_key.json');
const PROVENANCE_FILE = path.join(BUILD_DIR, 'setup-provenance.json');

const PHASE1_NAME = 'HALP DEV-ONLY phase-1 contribution (single party, not a ceremony)';
const PHASE2_NAME = 'HALP DEV-ONLY phase-2 contribution (single party, not a ceremony)';
const BEACON_NAME = 'HALP DEV-ONLY random beacon (not a public beacon)';

// Parse command line arguments
const args = process.argv.slice(2);
const useHermez = args.includes('--hermez') || args.includes('-h');
const skipPtau = args.includes('--skip-ptau') || args.includes('-s');
const ptauPowerArg = args.find(a => a.startsWith('--power='));
const ptauPower = ptauPowerArg ? parseInt(ptauPowerArg.split('=')[1]) : 15;

const sha256File = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const quiet = { info() {}, debug() {}, warn: console.warn, error: console.error };

/**
 * Generate Powers of Tau locally (single party, development only)
 */
async function generateLocalPtau(power) {
    console.log(`\n[Phase 1] Generating a DEV-ONLY Powers of Tau on ${CURVE} (2^${power}), single party`);
    console.log('  ⚠️  Development keys only: production phase 1 comes from the R-3 ceremony.');

    const ptau0 = path.join(BUILD_DIR, 'pot_0.ptau');
    const ptau1 = path.join(BUILD_DIR, 'pot_1.ptau');
    const ptauBeacon = path.join(BUILD_DIR, 'pot_beacon.ptau');

    // NOTE: snarkjs 0.7.x requires a resolved curve object, not a string.
    console.log(`  Resolving ${CURVE} curve...`);
    const curve = await snarkjs.curves.getCurveFromName(CURVE);
    console.log('  Starting new accumulator...');
    await snarkjs.powersOfTau.newAccumulator(curve, power, ptau0, quiet);

    console.log('  Adding contribution (random entropy)...');
    const entropy1 = `halp-dev-${Date.now()}-${crypto.randomBytes(32).toString('hex')}`;
    await snarkjs.powersOfTau.contribute(ptau0, ptau1, PHASE1_NAME, entropy1, quiet);

    console.log('  Applying random beacon...');
    const beaconHash = crypto.randomBytes(32).toString('hex');
    await snarkjs.powersOfTau.beacon(ptau1, ptauBeacon, BEACON_NAME, beaconHash, 10, quiet);

    console.log('  Preparing for phase 2 (several minutes at power 15)...');
    await snarkjs.powersOfTau.preparePhase2(ptauBeacon, LOCAL_PTAU_FILE, quiet);

    console.log('  Cleaning up intermediate files...');
    for (const f of [ptau0, ptau1, ptauBeacon]) if (fs.existsSync(f)) fs.unlinkSync(f);

    console.log(`  ✓ Powers of Tau saved: ${LOCAL_PTAU_FILE}`);
    return LOCAL_PTAU_FILE;
}

/**
 * Run Phase 2 setup (circuit-specific)
 */
async function runPhase2Setup(ptauFile) {
    console.log('\n[Phase 2] Circuit-Specific Setup (Groth16), DEV-ONLY single contribution');

    console.log('  Generating initial zkey from R1CS and PTAU...');
    await snarkjs.zKey.newZKey(R1CS_FILE, ptauFile, ZKEY_INIT_FILE, quiet);
    console.log('  ✓ Initial zkey generated');

    console.log('  Adding phase 2 contribution...');
    const entropy2 = `halp-dev-phase2-${Date.now()}-${crypto.randomBytes(32).toString('hex')}`;
    await snarkjs.zKey.contribute(ZKEY_INIT_FILE, ZKEY_FINAL_FILE, PHASE2_NAME, entropy2, quiet);
    console.log('  ✓ Final zkey generated');

    if (fs.existsSync(ZKEY_INIT_FILE)) fs.unlinkSync(ZKEY_INIT_FILE);
}

/**
 * Export verification key
 */
async function exportVerificationKey() {
    console.log('\n[Phase 3] Exporting Verification Key');

    const vKey = await snarkjs.zKey.exportVerificationKey(ZKEY_FINAL_FILE, quiet);
    if (vKey.curve !== CURVE) throw new Error(`verification key is on ${vKey.curve}, expected ${CURVE}`);
    fs.writeFileSync(VKEY_FILE, JSON.stringify(vKey, null, 2));

    const stats = fs.statSync(VKEY_FILE);
    console.log(`  ✓ Verification key exported: ${(stats.size / 1024).toFixed(1)} KB (curve ${vKey.curve})`);

    return vKey;
}

/**
 * Verify the setup
 */
async function verifySetup(ptauFile) {
    console.log('\n[Phase 4] Verifying Setup');

    console.log('  Verifying zkey against R1CS and PTAU...');
    const isValid = await snarkjs.zKey.verifyFromR1cs(R1CS_FILE, ptauFile, ZKEY_FINAL_FILE, quiet);

    if (isValid) {
        console.log('  ✓ Zkey verification PASSED');
    } else {
        console.log('  ✗ Zkey verification FAILED!');
        throw new Error('Zkey verification failed');
    }

    return isValid;
}

/**
 * Record what made these keys, so nobody mistakes them for ceremony output.
 */
/** snarkjs's version. Its package.json is not in its "exports", so it cannot be require()d. */
function snarkjsVersion() {
    for (let dir = path.dirname(require.resolve('snarkjs')); ; dir = path.dirname(dir)) {
        const f = path.join(dir, 'package.json');
        if (fs.existsSync(f)) {
            const pkg = JSON.parse(fs.readFileSync(f, 'utf8'));
            if (pkg.name === 'snarkjs') return pkg.version;
        }
        if (path.dirname(dir) === dir) return 'unknown';
    }
}

function writeProvenance(ptauFile, generatedPtau, power, r1csInfo) {
    const provenance = {
        devOnly: true,
        warning: 'Single-party Groth16 setup: whoever ran it could forge proofs. Development, tests and ' +
            'benchmarks only. The R-3 multi-party ceremony (docs/defect-remediation-plan.md §5) replaces these keys.',
        created: new Date().toISOString(),
        tool: `circuits/scripts/trusted-setup.js, snarkjs ${snarkjsVersion()}`,
        curve: CURVE,
        r1cs: { file: path.basename(R1CS_FILE), sha256: sha256File(R1CS_FILE), constraints: r1csInfo.nConstraints },
        phase1: {
            file: path.basename(ptauFile),
            sha256: sha256File(ptauFile),
            generatedHere: generatedPtau,
            power: power ?? 'unknown (existing file)',
            contributions: generatedPtau ? [PHASE1_NAME, BEACON_NAME] : 'see the ptau transcript (snarkjs powersoftau verify)',
        },
        phase2: { contributions: [PHASE2_NAME] },
        zkey: { file: path.basename(ZKEY_FINAL_FILE), sha256: sha256File(ZKEY_FINAL_FILE) },
        verificationKey: { file: path.basename(VKEY_FILE), sha256OfFile: sha256File(VKEY_FILE) },
    };
    fs.writeFileSync(PROVENANCE_FILE, JSON.stringify(provenance, null, 2) + '\n');
    console.log(`  ✓ Provenance written: ${path.basename(PROVENANCE_FILE)} (devOnly: true)`);
}

/**
 * Main execution
 */
async function main() {
    console.log('='.repeat(70));
    console.log('HALP Authentication Circuit - Groth16 Setup (DEV-ONLY, single party, bls12381)');
    console.log('='.repeat(70));

    if (useHermez) {
        console.error('\n✗ --hermez is not available: the Hermez Powers of Tau is BN254-only, and the HALP');
        console.error('  circuit runs on BLS12-381 (docs/leg-b-curve-migration.md §6). Production phase 1');
        console.error("  comes from the R-3 ceremony's own BLS12-381 Powers of Tau.");
        process.exit(1);
    }

    console.log('\nConfiguration:');
    console.log(`  Curve:           ${CURVE}`);
    console.log(`  Skip PTAU gen:   ${skipPtau}`);
    console.log(`  PTAU Power:      2^${ptauPower}`);

    if (!fs.existsSync(R1CS_FILE)) {
        console.error(`\n✗ Error: R1CS file not found: ${R1CS_FILE}`);
        console.error('  Run circuit compilation first:');
        console.error('  circom halp-auth.circom --r1cs --wasm --sym --prime bls12381 -o build');
        process.exit(1);
    }

    console.log('\n[Circuit Information]');
    const r1csInfo = await snarkjs.r1cs.info(R1CS_FILE, quiet);
    const r1csCurve = BigInt(r1csInfo.prime) === Q_BLS12381 ? CURVE : `prime ${r1csInfo.prime}`;
    console.log(`  Curve:           ${r1csCurve}`);
    console.log(`  Constraints:     ${r1csInfo.nConstraints.toLocaleString()}`);
    console.log(`  Private inputs:  ${r1csInfo.nPrvInputs}`);
    console.log(`  Public inputs:   ${r1csInfo.nPubInputs}`);
    console.log(`  Total signals:   ${r1csInfo.nVars}`);
    if (r1csCurve !== CURVE) {
        console.error(`\n✗ Error: the r1cs is over ${r1csCurve}, expected ${CURVE} (compile with --prime bls12381).`);
        process.exit(1);
    }

    const requiredPower = Math.ceil(Math.log2(r1csInfo.nConstraints + r1csInfo.nPubInputs + 1));
    console.log(`  Required PTAU:   2^${requiredPower} (minimum for ${r1csInfo.nConstraints} constraints)`);

    // Phase 1: Powers of Tau
    let ptauFile;
    let generatedPtau = false;
    let power = Math.max(ptauPower, requiredPower);

    if (skipPtau) {
        ptauFile = process.env.PTAU || LOCAL_PTAU_FILE;
        if (!fs.existsSync(ptauFile)) {
            console.error(`\n✗ Error: no PTAU file at ${ptauFile}. Remove --skip-ptau, or set PTAU=<path>.`);
            process.exit(1);
        }
        console.log(`\n[Phase 1] Using existing PTAU: ${ptauFile}`);
        power = null; // read it from the file's transcript if needed (snarkjs powersoftau verify)
    } else {
        if (power > ptauPower) {
            console.log(`\n  Note: Increasing PTAU power from ${ptauPower} to ${power} to fit circuit`);
        }
        ptauFile = await generateLocalPtau(power);
        generatedPtau = true;
    }

    // Phase 2: Circuit-specific setup
    await runPhase2Setup(ptauFile);

    // Phase 3: Export verification key
    await exportVerificationKey();

    // Phase 4: Verify everything
    await verifySetup(ptauFile);
    writeProvenance(ptauFile, generatedPtau, power, r1csInfo);

    console.log('\n' + '='.repeat(70));
    console.log('✓ DEV-ONLY SETUP COMPLETE');
    console.log('='.repeat(70));

    console.log('\nGenerated Files:');
    const zkeyStats = fs.statSync(ZKEY_FINAL_FILE);
    const vkeyStats = fs.statSync(VKEY_FILE);
    console.log(`  Proving Key (zkey): ${path.basename(ZKEY_FINAL_FILE)}  ${(zkeyStats.size / 1024 / 1024).toFixed(2)} MB`);
    console.log(`  Verification Key:   ${path.basename(VKEY_FILE)}  ${(vkeyStats.size / 1024).toFixed(2)} KB`);
    console.log(`  Provenance:         ${path.basename(PROVENANCE_FILE)}`);

    console.log('\nNext Steps:');
    console.log('  1. Run "node scripts/export-keys.js" to copy files to services');
    console.log('  2. Restart wallet-service and verifier-service');

    console.log('\n⚠️  SECURITY NOTE:');
    console.log('  These keys come from a single-party setup and are for development only.');
    console.log('  Deployment keys come from the R-3 multi-party ceremony (docs/defect-remediation-plan.md §5).');
}

main()
    .then(() => process.exit(0))
    .catch((err) => {
        console.error('\n✗ Setup failed:', err.message);
        if (process.env.DEBUG) console.error(err.stack);
        process.exit(1);
    });
