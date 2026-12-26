pragma circom 2.1.6;

/**
 * HALP Authentication Circuit (A1, since 2026-12-26)
 *
 * This circuit proves that ONE master secret derives the public pseudonym and nullifier:
 *   pseudonym = Poseidon(masterSecret, sessionNonce, domainHash)
 *   nullifier = Poseidon(masterSecret, domainHash)
 *
 * masterSecret is a PUBLIC input, but it is never sent. It is a COMMITTED public input
 * (wallet-sdk/src/groth16-committed.ts): the wallet replaces the verifier's term ms·IC_ms by
 * D = ms·IC_ms + v·δ1 (v fresh and uniform every login) and sends C' = C − v·G1 in place of C.
 * The verifier checks e(A,B) = e(α,β)·e(IC_0 + Σ x_i·IC_i + D, γ)·e(C', δ) with γ = the G2
 * generator. D lives in G1 of BLS12-381, the group of the BBS+ credential (Leg A), and a
 * Schnorr link with ONE shared response ties D's ms to the credential's ms (the D-link,
 * wallet-sdk/src/auth-orchestrator.ts). That is why there is no commitment, no blinding factor
 * and no range check on masterSecret here: ms is one value mod q (the BLS12-381 scalar field,
 * which is this circuit's field, circom --prime bls12381) in the credential, in D and in
 * Poseidon. Until 2026-12-26 the circuit opened a Jubjub Pedersen commitment C_bj with
 * Num2Bits(129) on ms, and Leg C linked C_bj to the credential (7,288 constraints; see
 * docs/a1-migration.md and git history).
 *
 * Revocation is NOT checked here (since 2026-12-23):
 * The nullifier is STATIC per domain and PUBLIC. The circuit's job is only to tie it to the
 * certified secret; the VERIFIER looks it up in its domain's ban list (verifier-service
 * auth-checks.ts). A verifier MUST therefore (a) reject public values >= q (Nf + q would verify
 * as Nf and miss the ban list) and (b) refuse the login when the ban list cannot be consulted.
 *
 * Replay Protection:
 * sessionNonce is a PUBLIC INPUT with a dummy constraint. It does NOT enter the nullifier
 * hash. The verifier's single-use challenge enters through `challenge` (the SNARK binding
 * value of the login transcript), so an old proof fails under a new challenge.
 *
 * Public Inputs (6, in this order: wallet-sdk groth16-committed.ts PUBLIC_INPUT_ORDER):
 * - pseudonym:    Poseidon(masterSecret, sessionNonce, domainHash)
 * - nullifier:    Poseidon(masterSecret, domainHash)
 * - challenge:    SHA-256("HALP_SNARK_BIND_V2" ‖ login transcript) mod q
 * - domainHash:   Poseidon hash of the relying party's domain. PUBLIC so the verifier can pin it
 *                 to its own domain (G-11).
 * - sessionNonce: fresh nonce from the wallet (replay protection)
 * - masterSecret: COMMITTED (IC_ms = IC[6]); its term is the point D, never the value
 *
 * Private Inputs: none.
 */

// circomlib 2.0.5 ported to the BLS12-381 scalar field (vendor/circomlib-bls12381/README.md):
// BLS12-381 Poseidon constants. Included by relative path, so stock (BN254) circomlib cannot
// be picked up instead.
include "vendor/circomlib-bls12381/circuits/poseidon.circom";

template HalpAuth() {
    signal input pseudonym;
    signal input nullifier;
    signal input challenge;
    signal input domainHash;
    signal input sessionNonce;
    signal input masterSecret;

    // 1. Pseudonym: session-scoped (changes per nonce) — unlinkable identity
    component pseudonymHasher = Poseidon(3);
    pseudonymHasher.inputs[0] <== masterSecret;
    pseudonymHasher.inputs[1] <== sessionNonce;
    pseudonymHasher.inputs[2] <== domainHash;
    pseudonymHasher.out === pseudonym;

    // 2. Nullifier: STATIC per domain — same user + same domain = same Nf every time, so the
    //    verifier can ban it. sessionNonce is intentionally EXCLUDED from this hash.
    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== masterSecret;
    nullifierHasher.inputs[1] <== domainHash;
    nullifierHasher.out === nullifier;

    // 3. Challenge binding (the proof answers this login's transcript)
    signal challengeSquare;
    challengeSquare <== challenge * challenge;

    // 4. Domain binding. domainHash already feeds both Poseidon hashes above, so this square
    //    is not needed for soundness; it keeps the same style as the other public inputs.
    signal domainHashSquare;
    domainHashSquare <== domainHash * domainHash;

    // 5. Session nonce binding (replay protection; also inside the pseudonym hash)
    signal sessionNonceSquare;
    sessionNonceSquare <== sessionNonce * sessionNonce;
}

// masterSecret is LAST, so IC_ms = IC[6]. Changing the order or the inputs invalidates the keys
// and PUBLIC_INPUT_ORDER in wallet-sdk/src/groth16-committed.ts.
component main {public [pseudonym, nullifier, challenge, domainHash, sessionNonce, masterSecret]} = HalpAuth();
