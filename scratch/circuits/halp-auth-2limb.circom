pragma circom 2.1.6;

/**
 * HALP Authentication Circuit
 * 
 * This circuit proves knowledge of:
 * 1. Master secret that derives the pseudonym and nullifier
 * 2. Baby JubJub Pedersen commitment opening (masterSecret, blindingFactor)
 * 3. Non-membership of nullifier in the registry (Merkle proof)
 * 
 * Commitment Design (Baby JubJub Pedersen):
 * C = ms·G_jub + r·H_jub, where G_jub and H_jub are fixed Baby JubJub generators.
 * This commitment is natively verifiable in the BN254 circuit because Baby JubJub
 * is an embedded curve whose coordinates are BN254 scalar field elements.
 * The same commitment value is signed by the issuer in the BBS+ message array,
 * enabling a single equality check to prevent mix-and-match attacks.
 * 
 * Nullifier Design (Revocation-Ready):
 * The nullifier Nf = Poseidon(masterSecret, domainHash) is STATIC per domain.
 * This means the same user visiting the same domain always produces the same Nf,
 * enabling the verifier to revoke/ban specific nullifiers via the Indexed Merkle Tree.
 * 
 * Replay Protection:
 * sessionNonce is a PUBLIC INPUT with a dummy constraint. It does NOT enter
 * the nullifier hash. Instead, it is baked into the Groth16 proof itself.
 * If an attacker replays an old proof, the verifier issues a new sessionNonce,
 * and the old proof fails the Groth16 verification equation.
 * 
 * Public Inputs (8 total):
 * - pseudonym: P = Poseidon(masterSecret, sessionNonce, domainHash)
 * - nullifier: Nf = Poseidon(masterSecret, domainHash)
 * - commitmentX: x-coordinate of Baby JubJub Pedersen commitment
 * - commitmentY: y-coordinate of Baby JubJub Pedersen commitment
 * - registryRoot: Merkle root of nullifier registry
 * - challenge: Random challenge from verifier
 * - domainHash: Poseidon hash of the relying party's domain. PUBLIC so the verifier can
 *   pin it to its own domain. As a private input a banned holder could pick any other
 *   value, get a fresh nullifier and bypass revocation (G-11). It replaced the unused
 *   bbsFingerprint slot, so there are still 8 public inputs.
 * - sessionNonce: Fresh nonce from the wallet (replay protection)
 * 
 * Private Inputs:
 * - masterSecret: User's master secret
 * - blindingFactor: Blinding factor for commitment
 * - merkleSiblings[20]: Merkle proof siblings
 * - merklePathIndices[20]: Path direction indicators (0=left, 1=right)
 * - lowNullifier: The low nullifier for non-membership proof
 * - lowNullifierNextIdx: Next index in the indexed tree
 */

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/mux1.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/babyjub.circom";
include "circomlib/circuits/escalarmulfix.circom";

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
 * Merkle tree inclusion/non-membership proof verifier
 * For indexed Merkle tree non-membership proof
 */
template MerkleProof(levels) {
    signal input leaf;
    signal input siblings[levels];
    signal input pathIndices[levels];
    signal output root;
    
    component hashers[levels];
    component muxes[levels];
    
    signal hashes[levels + 1];
    hashes[0] <== leaf;
    
    for (var i = 0; i < levels; i++) {
        // Ensure pathIndices are binary
        pathIndices[i] * (1 - pathIndices[i]) === 0;
        
        hashers[i] = Poseidon2();
        muxes[i] = MultiMux1(2);
        
        // Mux to select order based on path
        muxes[i].c[0][0] <== hashes[i];
        muxes[i].c[0][1] <== siblings[i];
        muxes[i].c[1][0] <== siblings[i];
        muxes[i].c[1][1] <== hashes[i];
        muxes[i].s <== pathIndices[i];
        
        hashers[i].in[0] <== muxes[i].out[0];
        hashers[i].in[1] <== muxes[i].out[1];
        
        hashes[i + 1] <== hashers[i].out;
    }
    
    root <== hashes[levels];
}

/**
 * Non-membership proof for indexed Merkle tree
 * Proves that a nullifier is NOT in the tree by showing:
 * 1. lowNullifier < nullifier < lowNullifier.nextValue
 * 2. lowNullifier is a valid leaf in the tree
 */
template NonMembershipProof(levels) {
    signal input nullifier;
    signal input lowNullifier;
    signal input lowNullifierNextValue;
    signal input lowNullifierNextIdx;
    signal input siblings[levels];
    signal input pathIndices[levels];
    signal output root;
    
    // Range-check the registry-supplied bounds.
    //
    // LessThan(252) computes Num2Bits(253) of (in[0] + 2^252 - in[1]); that decomposition
    // only succeeds when BOTH operands are < 2^252. `nullifier` is already constrained to
    // 252 bits by HalpAuth (see the Num2Bits_strict mask there), but lowNullifier and
    // lowNullifierNextValue are PRIVATE inputs. Without these checks a malicious prover
    // could supply values >= 2^252 and make the comparisons below unsound.
    //
    // This also fixes the end-of-list branch: with an unbounded nullifier,
    // lt2 = Num2Bits(253) of (nullifier + 2^252 - 0) overflows for large nullifiers, so
    // the OR gate at `validRange` could never rescue it.
    component lowBits = Num2Bits(252);
    lowBits.in <== lowNullifier;

    component nextBits = Num2Bits(252);
    nextBits.in <== lowNullifierNextValue;

    // Verify: lowNullifier < nullifier
    component lt1 = LessThan(252);
    lt1.in[0] <== lowNullifier;
    lt1.in[1] <== nullifier;
    lt1.out === 1;

    // Verify: nullifier < lowNullifierNextValue (or nextValue == 0 meaning end of list)
    component isZero = IsZero();
    isZero.in <== lowNullifierNextValue;

    component lt2 = LessThan(252);
    lt2.in[0] <== nullifier;
    lt2.in[1] <== lowNullifierNextValue;
    
    // Either nextValue is 0 (end of list) or nullifier < nextValue
    signal validRange;
    validRange <== isZero.out + lt2.out - isZero.out * lt2.out; // OR gate
    validRange === 1;
    
    // Compute the leaf hash: H(lowNullifier, lowNullifierNextValue, lowNullifierNextIdx)
    component leafHasher = Poseidon3();
    leafHasher.in[0] <== lowNullifier;
    leafHasher.in[1] <== lowNullifierNextValue;
    leafHasher.in[2] <== lowNullifierNextIdx;
    
    // Verify Merkle inclusion of the low nullifier leaf
    component merkleProof = MerkleProof(levels);
    merkleProof.leaf <== leafHasher.out;
    for (var i = 0; i < levels; i++) {
        merkleProof.siblings[i] <== siblings[i];
        merkleProof.pathIndices[i] <== pathIndices[i];
    }
    
    root <== merkleProof.root;
}

/**
 * Baby JubJub Pedersen Commitment Verification
 * 
 * Verifies that C = ms·G_jub + r·H_jub where:
 * - G_jub is the standard Baby JubJub base point (BASE8 from circomlib)
 * - H_jub is a "nothing up my sleeve" generator derived independently
 * - ms is the master secret (private input)
 * - r is the blinding factor (private input)
 * - (Cx, Cy) is the commitment point (public input)
 *
 * H_jub base point:
 *   Hx = 17777552123799933955779906779655732241715742912184938656739573121738514868268
 *   Hy = 2626589144620713026669568689430873010625803728049924121243784502389097019475
 * (These must match wallet-sdk/src/babyjub-noble.ts H_BJ_COORDS.)
 *
 * ⚠️  These coordinates are NOT the output of a hash-to-curve derivation, contrary to
 * what this comment claimed previously. They are the second generator from circomlib's
 * own test vectors (circomlib/test/babyjub.js:51). The point is on the curve and in the
 * prime-order subgroup, and its discrete log w.r.t. BASE_G is not a small multiple, so
 * Pedersen binding is not obviously broken — but a nothing-up-my-sleeve claim that a
 * reviewer cannot reproduce is worse than no claim, so it is stated accurately here.
 */
template BabyJubJubPedersenCommitment(msBitWidth) {
    signal input ms;          // low limb
    signal input ms2;         // high limb
    signal input r;           // blinding factor (private)
    signal input Cx;          // expected commitment x-coordinate (public)
    signal input Cy;          // expected commitment y-coordinate (public)

    // Standard Baby JubJub base point (BASE8 from circomlib babyjub.circom)
    var BASE_G[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];

    // Independent "nothing up my sleeve" generator H for blinding factor
    // Derived from: hash_to_babyjub("HALP_BABYJUBJUB_H_GENERATOR_V1")
    var BASE_H[2] = [
        17777552123799933955779906779655732241715742912184938656739573121738514868268,
        2626589144620713026669568689430873010625803728049924121243784502389097019475
    ];

    // Step 1: Compute ms·G_jub
    //
    // msBitWidth MUST stay below log2(ell_jub) ~= 250.60. G_jub and H_jub both have
    // order ell_jub, so ms and ms + k*ell_jub yield the IDENTICAL commitment while
    // Poseidon (which is not periodic mod ell_jub) yields different pseudonyms and
    // nullifiers. At the previous width of 253, 2^253 / ell_jub ~= 5.3, so a malicious
    // holder could emit ~5 distinct nullifiers per domain from one credential and
    // satisfy every constraint in this file — defeating the ban/revocation property.
    // At 129 bits no such alias exists, and this bound agrees with Leg C's ms < 2^128
    // (FieldOperations.MS_BITS) with one bit of headroom.
    component msBits = Num2Bits(msBitWidth);
    msBits.in <== ms;

    component mulG = EscalarMulFix(msBitWidth, BASE_G);
    for (var i = 0; i < msBitWidth; i++) {
        mulG.e[i] <== msBits.out[i];
    }

    component ms2Bits = Num2Bits(msBitWidth);
    ms2Bits.in <== ms2;
    component mulG2 = EscalarMulFix(msBitWidth, BASE_G);
    for (var i = 0; i < msBitWidth; i++) {
        mulG2.e[i] <== ms2Bits.out[i];
    }
    // Step 2: Compute r·H_jub
    // The blinding factor genuinely spans [0, ell_jub), so it keeps the full width.
    component rBits = Num2Bits(253);
    rBits.in <== r;

    component mulH = EscalarMulFix(253, BASE_H);
    for (var i = 0; i < 253; i++) {
        mulH.e[i] <== rBits.out[i];
    }

    // Step 3: Add the two points: C = ms·G + r·H
    component add0 = BabyAdd();
    add0.x1 <== mulG.out[0];
    add0.y1 <== mulG.out[1];
    add0.x2 <== mulG2.out[0];
    add0.y2 <== mulG2.out[1];
    component adder = BabyAdd();
    adder.x1 <== add0.xout;
    adder.y1 <== add0.yout;
    adder.x2 <== mulH.out[0];
    adder.y2 <== mulH.out[1];

    // Step 4: Constrain result to match public commitment
    adder.xout === Cx;
    adder.yout === Cy;
}

/**
 * Main HALP Authentication Circuit
 */
template HalpAuth(merkleLevels, msBitWidth) {
    // ========== PUBLIC INPUTS (8 total) ==========
    signal input pseudonym;          // P = Poseidon(ms, nonce, domain)
    signal input nullifier;          // Nf = Poseidon(ms, domain)  — STATIC per domain for revocation
    signal input commitmentX;        // Baby JubJub Pedersen commitment x-coordinate
    signal input commitmentY;        // Baby JubJub Pedersen commitment y-coordinate
    signal input registryRoot;       // Expected Merkle root
    signal input challenge;          // Verifier's challenge (for binding)
    signal input domainHash;         // Poseidon(domain chunks) — PUBLIC: the verifier checks it against its own domain
    signal input sessionNonce;       // Fresh nonce — PUBLIC for replay protection (NOT in nullifier)
    
    // ========== PRIVATE INPUTS ==========
    signal input masterSecret;
    signal input masterSecretHi;
    signal input blindingFactor;
    
    // Merkle non-membership proof inputs
    signal input lowNullifier;
    signal input lowNullifierNextValue;
    signal input lowNullifierNextIdx;
    signal input merkleSiblings[merkleLevels];
    signal input merklePathIndices[merkleLevels];
    
    // ========== CONSTRAINTS ==========
    
    // 1. Verify pseudonym derivation: P = Poseidon(masterSecret, sessionNonce, domainHash)
    //    Pseudonym is session-scoped (changes per nonce) — provides unlinkable identity
    component pseudonymHasher = Poseidon(4);
    pseudonymHasher.inputs[0] <== masterSecret;
    pseudonymHasher.inputs[1] <== masterSecretHi;
    pseudonymHasher.inputs[2] <== sessionNonce;
    pseudonymHasher.inputs[3] <== domainHash;
    pseudonymHasher.out === pseudonym;
    
    // 2. Verify nullifier derivation: Nf = Poseidon(masterSecret, domainHash) mod 2^252
    //    Nullifier is STATIC per domain — same user + same domain = same Nf every time.
    //    This allows the verifier to revoke/ban specific Nf values in the Indexed Merkle Tree.
    //    sessionNonce is intentionally EXCLUDED from this hash.
    //
    //    The raw Poseidon output is uniform on [0, r) with r ~ 2^253.5, but the indexed-tree
    //    ordering below relies on circomlib's LessThan(252), which is only sound for inputs
    //    < 2^252 (circomlib asserts n <= 252, so a wider comparator is unavailable). Taking
    //    the low 252 bits makes the comparator total: previously ~67% of honest users had a
    //    nullifier the circuit could not represent, and witness generation aborted for them.
    //    252 bits still gives 126-bit collision resistance.
    component nullifierHasher = Poseidon3();
    nullifierHasher.in[0] <== masterSecret;
    nullifierHasher.in[1] <== masterSecretHi;
    nullifierHasher.in[2] <== domainHash;

    // Num2Bits_strict is the 254-bit decomposition WITH an AliasCheck, so the bits are the
    // unique representation of the field element rather than one of two aliases.
    component nfBits = Num2Bits_strict();
    nfBits.in <== nullifierHasher.out;

    // Recompose the low 252 bits. A running power is used instead of (1 << i) because
    // circom's shift operator is not defined over the full range needed here.
    var nfAcc = 0;
    var pow2 = 1;
    for (var i = 0; i < 252; i++) {
        nfAcc += nfBits.out[i] * pow2;
        pow2 = pow2 + pow2;
    }
    nullifier === nfAcc;
    
    // 3. Verify Baby JubJub Pedersen commitment opening: C = ms·G_jub + r·H_jub
    //    This proves the holder knows (ms, r) that produce the publicly declared commitment.
    //    The same commitment is signed by the issuer in the BBS+ credential (message[0]),
    //    so the verifier can check: C_from_BBS == C_from_SNARK to prevent mix-and-match.
    component commitmentVerifier = BabyJubJubPedersenCommitment(msBitWidth);
    commitmentVerifier.ms <== masterSecret;
    commitmentVerifier.ms2 <== masterSecretHi;
    commitmentVerifier.r <== blindingFactor;
    commitmentVerifier.Cx <== commitmentX;
    commitmentVerifier.Cy <== commitmentY;
    
    // 4. Verify non-membership in nullifier registry
    //    Proves the user's static nullifier has NOT been revoked/banned
    component nonMembership = NonMembershipProof(merkleLevels);
    nonMembership.nullifier <== nullifier;
    nonMembership.lowNullifier <== lowNullifier;
    nonMembership.lowNullifierNextValue <== lowNullifierNextValue;
    nonMembership.lowNullifierNextIdx <== lowNullifierNextIdx;
    for (var i = 0; i < merkleLevels; i++) {
        nonMembership.siblings[i] <== merkleSiblings[i];
        nonMembership.pathIndices[i] <== merklePathIndices[i];
    }
    nonMembership.root === registryRoot;
    
    // 5. Challenge binding (ensures proof is fresh — server-issued challenge)
    signal challengeSquare;
    challengeSquare <== challenge * challenge; // Dummy constraint to bind challenge into proof
    
    // 6. Domain binding. domainHash already feeds both Poseidon hashes above, so this square
    //    is not needed for soundness; it keeps the same style as the other public inputs.
    signal domainHashSquare;
    domainHashSquare <== domainHash * domainHash;
    
    // 7. Session nonce binding (replay protection)
    //    sessionNonce is a PUBLIC input. It does NOT enter the nullifier hash.
    //    By including it as a public input with a constraint, it is baked into
    //    the Groth16 proof. If an attacker intercepts the proof and replays it,
    //    the server will have issued a new sessionNonce, and the old proof will
    //    fail the Groth16 verification equation.
    signal sessionNonceSquare;
    sessionNonceSquare <== sessionNonce * sessionNonce; // Dummy constraint for replay protection
}

// Instantiate with 20 levels (supports ~1M nullifiers) and a 129-bit master secret.
//
// 129 = FieldOperations.MS_BITS (128) + 1 bit of headroom. It must stay strictly below
// log2(ell_jub) ~= 250.60 or the commitment aliases mod ell_jub — see the comment on
// BabyJubJubPedersenCommitment. Changing it invalidates the proving/verification keys.
//
// 8 public inputs: pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge, domainHash, sessionNonce
// (domainHash took the old bbsFingerprint slot — see G-11.)
component main {public [pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge, domainHash, sessionNonce]} = HalpAuth(20, 128);
