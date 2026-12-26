pragma circom 2.1.6;

/**
 * HALP Authentication Circuit
 * 
 * This circuit proves knowledge of:
 * 1. A master secret that derives the public pseudonym and nullifier
 * 2. The opening (masterSecret, blindingFactor) of a public Jubjub Pedersen commitment
 * 
 * Commitment Design (Jubjub Pedersen):
 * C = ms·G_J + r·H_J, where G_J and H_J are fixed Jubjub generators.
 * The circuit is compiled over the BLS12-381 scalar field q (circom --prime bls12381), and
 * the commitment is natively verifiable because Jubjub is the embedded curve whose
 * coordinates are elements of that field. (Until 2026-12 the circuit ran on BN254 with
 * Baby JubJub: docs/leg-b-curve-migration.md.)
 * The same commitment value is signed by the issuer in the BBS+ message array,
 * enabling a single equality check to prevent mix-and-match attacks.
 * 
 * Revocation is NOT checked here (since 2026-12-23):
 * The nullifier Nf = Poseidon(masterSecret, domainHash) is STATIC per domain and PUBLIC. The
 * circuit's job is only to tie it to the certified secret; the VERIFIER looks it up in its
 * domain's ban list (verifier-service auth-checks.ts). Until then the circuit also proved
 * non-membership of Nf in an indexed Merkle tree (12,026 of 19,837 constraints), which hid
 * nothing, because Nf was public anyway.
 * A verifier MUST therefore (a) reject public signals >= q (Nf + q would verify as Nf and
 * miss the ban list) and (b) refuse the login when the ban list cannot be consulted.
 * 
 * Replay Protection:
 * sessionNonce is a PUBLIC INPUT with a dummy constraint. It does NOT enter
 * the nullifier hash. Instead, it is baked into the Groth16 proof itself.
 * If an attacker replays an old proof, the verifier issues a new sessionNonce,
 * and the old proof fails the Groth16 verification equation.
 * 
 * Public Inputs (7 total):
 * - pseudonym: P = Poseidon(masterSecret, sessionNonce, domainHash)
 * - nullifier: Nf = Poseidon(masterSecret, domainHash)
 * - commitmentX: x-coordinate of the Jubjub Pedersen commitment
 * - commitmentY: y-coordinate of the Jubjub Pedersen commitment
 * - challenge: Random challenge from verifier
 * - domainHash: Poseidon hash of the relying party's domain. PUBLIC so the verifier can
 *   pin it to its own domain. As a private input a banned holder could pick any other
 *   value, get a fresh nullifier and bypass revocation (G-11).
 * - sessionNonce: Fresh nonce from the wallet (replay protection)
 * 
 * Private Inputs:
 * - masterSecret: User's master secret
 * - blindingFactor: Blinding factor for commitment
 */

// circomlib 2.0.5 ported to the BLS12-381 scalar field (vendor/circomlib-bls12381/README.md):
// Jubjub's (a, d), 255-bit strict decomposition and alias check, BLS12-381 Poseidon constants.
// Included by relative path, so stock (BN254) circomlib cannot be picked up instead.
include "vendor/circomlib-bls12381/circuits/poseidon.circom";
include "vendor/circomlib-bls12381/circuits/bitify.circom";
include "vendor/circomlib-bls12381/circuits/babyjub.circom";
include "vendor/circomlib-bls12381/circuits/escalarmulfix.circom";

/**
 * Poseidon hash of 2 inputs
 * Uses circomlib's Poseidon with nInputs=2
 */
template Poseidon2() {
    signal input in[2];
    signal output out;
    
    component hasher = Poseidon(2);
    hasher.inputs[0] <== in[0];
    hasher.inputs[1] <== in[1];
    out <== hasher.out;
}

/**
 * Poseidon hash of 3 inputs
 * Uses circomlib's Poseidon with nInputs=3
 */
template Poseidon3() {
    signal input in[3];
    signal output out;
    
    component hasher = Poseidon(3);
    hasher.inputs[0] <== in[0];
    hasher.inputs[1] <== in[1];
    hasher.inputs[2] <== in[2];
    out <== hasher.out;
}

/**
 * Jubjub Pedersen Commitment Verification
 *
 * Verifies that C = ms·G_J + r·H_J where:
 * - G_J and H_J are Jubjub generators of the order-ell_J subgroup, both nothing-up-my-sleeve:
 *   G_J = GroupHash("G"), H_J = GroupHash("H") with
 *   GroupHash(tag) = jubjub_findGroupHash(utf8(tag), utf8("HALP_PC_")), Zcash Sapling's
 *   GroupHash^J (BLAKE2s with an 8-byte personalization, cofactor cleared). Anyone can
 *   recompute both from the two ASCII tags; nobody knows log_G(H).
 * - ms is the master secret (private input)
 * - r is the blinding factor (private input)
 * - (Cx, Cy) is the commitment point (public input)
 *
 * BASE_G / BASE_H below MUST equal wallet-sdk/src/jubjub-noble.ts G_J_COORDS / H_J_COORDS
 * (re-derived there at load; wallet-sdk/test/circuit-bounds.test.mjs compares the two files).
 *
 * The templates come from vendor/circomlib-bls12381: BabyAdd and the Montgomery helpers
 * inside EscalarMulFix use Jubjub's a = -1, d = -10240/10241 (the names are circomlib's).
 */
template JubjubPedersenCommitment(msBitWidth) {
    signal input ms;          // master secret (private)
    signal input r;           // blinding factor (private)
    signal input Cx;          // expected commitment x-coordinate (public)
    signal input Cy;          // expected commitment y-coordinate (public)

    // Jubjub generators, both NUMS: GroupHash("G") and GroupHash("H") (see above).
    var BASE_G[2] = [
        47129452321676890884166195660743329439780233072997490236376334856986402939257,
        46239393566321487931055422701610930696119456803447433319924633562518545994245
    ];

    var BASE_H[2] = [
        48052028316928163968109215887614270754739935414577109764863589940357097897253,
        22351311275035544006326775039188608171252957369252987169831005288575734201532
    ];

    // Step 1: Compute ms·G_J
    //
    // msBitWidth MUST stay below log2(ell_J) ~= 251.86. G_J and H_J both have
    // order ell_J, so ms and ms + k*ell_J yield the IDENTICAL commitment while
    // Poseidon (which is not periodic mod ell_J) yields different pseudonyms and
    // nullifiers. (On Baby JubJub, at an earlier width of 253, 2^253 / ell ~= 5.3, so a malicious
    // holder could emit ~5 distinct nullifiers per domain from one credential and
    // satisfy every constraint in this file — defeating the ban/revocation property.)
    // At 129 bits no such alias exists, and this bound agrees with Leg C's ms < 2^128
    // (FieldOperations.MS_BITS) with one bit of headroom.
    component msBits = Num2Bits(msBitWidth);
    msBits.in <== ms;

    component mulG = EscalarMulFix(msBitWidth, BASE_G);
    for (var i = 0; i < msBitWidth; i++) {
        mulG.e[i] <== msBits.out[i];
    }

    // Step 2: Compute r·H_J
    // The blinding factor spans [0, ell_J) and ell_J < 2^252, so 252 bits cover it.
    component rBits = Num2Bits(252);
    rBits.in <== r;

    component mulH = EscalarMulFix(252, BASE_H);
    for (var i = 0; i < 252; i++) {
        mulH.e[i] <== rBits.out[i];
    }

    // Step 3: Add the two points: C = ms·G + r·H
    component adder = BabyAdd();
    adder.x1 <== mulG.out[0];
    adder.y1 <== mulG.out[1];
    adder.x2 <== mulH.out[0];
    adder.y2 <== mulH.out[1];

    // Step 4: Constrain result to match public commitment
    adder.xout === Cx;
    adder.yout === Cy;
}

/**
 * Main HALP Authentication Circuit
 */
template HalpAuth(msBitWidth) {
    // ========== PUBLIC INPUTS (7 total) ==========
    signal input pseudonym;          // P = Poseidon(ms, nonce, domain)
    signal input nullifier;          // Nf = Poseidon(ms, domain)  — STATIC per domain for revocation
    signal input commitmentX;        // Jubjub Pedersen commitment x-coordinate
    signal input commitmentY;        // Jubjub Pedersen commitment y-coordinate
    signal input challenge;          // Verifier's challenge (for binding)
    signal input domainHash;         // Poseidon(domain chunks) — PUBLIC: the verifier checks it against its own domain
    signal input sessionNonce;       // Fresh nonce — PUBLIC for replay protection (NOT in nullifier)
    
    // ========== PRIVATE INPUTS ==========
    signal input masterSecret;
    signal input blindingFactor;
    
    // ========== CONSTRAINTS ==========
    
    // 1. Verify pseudonym derivation: P = Poseidon(masterSecret, sessionNonce, domainHash)
    //    Pseudonym is session-scoped (changes per nonce) — provides unlinkable identity
    component pseudonymHasher = Poseidon3();
    pseudonymHasher.in[0] <== masterSecret;
    pseudonymHasher.in[1] <== sessionNonce;
    pseudonymHasher.in[2] <== domainHash;
    pseudonymHasher.out === pseudonym;
    
    // 2. Verify nullifier derivation: Nf = Poseidon(masterSecret, domainHash)
    //    Nullifier is STATIC per domain — same user + same domain = same Nf every time, so the
    //    verifier can ban it. sessionNonce is intentionally EXCLUDED from this hash.
    //    (The former low-252-bit mask existed only for the tree's LessThan(252) ordering.)
    component nullifierHasher = Poseidon2();
    nullifierHasher.in[0] <== masterSecret;
    nullifierHasher.in[1] <== domainHash;
    nullifierHasher.out === nullifier;
    
    // 3. Verify the Jubjub Pedersen commitment opening: C = ms·G_J + r·H_J
    //    This proves the holder knows (ms, r) that produce the publicly declared commitment.
    //    The same commitment is signed by the issuer in the BBS+ credential (message[0]),
    //    so the verifier can check: C_from_BBS == C_from_SNARK to prevent mix-and-match.
    component commitmentVerifier = JubjubPedersenCommitment(msBitWidth);
    commitmentVerifier.ms <== masterSecret;
    commitmentVerifier.r <== blindingFactor;
    commitmentVerifier.Cx <== commitmentX;
    commitmentVerifier.Cy <== commitmentY;
    
    // 4. Challenge binding (ensures proof is fresh — server-issued challenge)
    signal challengeSquare;
    challengeSquare <== challenge * challenge; // Dummy constraint to bind challenge into proof
    
    // 5. Domain binding. domainHash already feeds both Poseidon hashes above, so this square
    //    is not needed for soundness; it keeps the same style as the other public inputs.
    signal domainHashSquare;
    domainHashSquare <== domainHash * domainHash;
    
    // 6. Session nonce binding (replay protection)
    //    sessionNonce is a PUBLIC input. It does NOT enter the nullifier hash.
    //    By including it as a public input with a constraint, it is baked into
    //    the Groth16 proof. If an attacker intercepts the proof and replays it,
    //    the server will have issued a new sessionNonce, and the old proof will
    //    fail the Groth16 verification equation.
    signal sessionNonceSquare;
    sessionNonceSquare <== sessionNonce * sessionNonce; // Dummy constraint for replay protection
}

// Instantiate with a 129-bit master secret.
//
// 129 = FieldOperations.MS_BITS (128) + 1 bit of headroom. It must stay strictly below
// log2(ell_J) ~= 251.86 or the commitment aliases mod ell_J — see the comment on
// JubjubPedersenCommitment. Changing it invalidates the proving/verification keys.
//
// 7 public inputs: pseudonym, nullifier, commitmentX, commitmentY, challenge, domainHash, sessionNonce
component main {public [pseudonym, nullifier, commitmentX, commitmentY, challenge, domainHash, sessionNonce]} = HalpAuth(129);
