/**
 * DEPRECATED — replaced by wallet-sdk/bench-verifier.mjs
 *
 * The previous contents of this file could not run. It aborted during witness generation
 * against halp-auth.circom (NonMembershipProof's LessThan(252) on a ~253.5-bit Poseidon
 * nullifier, and `nonMembership.root === registryRoot` with registryRoot = 0), which is why
 * no scripts/benchmark_results.json was ever produced. It also could not resolve snarkjs
 * from the repository root, where there is no node_modules.
 *
 * Beyond not running, it did not measure the system it claimed to:
 *   - pi_C (Leg C, the cross-group equality proof) was absent entirely
 *   - bbsFingerprint was pinned to the 0 sentinel, so the BBS+ <-> SNARK binding never ran
 *   - the BBS+ proof covered one dummy message, not an n-attribute credential
 *   - its "commitment equality check" compared publicSignals[2] against publicSignals[3],
 *     i.e. commitmentX against commitmentY -- a self-comparison that measured nothing
 *   - it hardcoded a "180 ms" paper claim and graded itself against it
 *
 * This stub deliberately fails rather than emitting numbers, so no figure or table can be
 * built from this path by accident.
 *
 * Use instead:
 *   cd wallet-sdk && node bench-verifier.mjs   # verifier-side components
 *   cd wallet-sdk && node e2e-halp.mjs         # full Legs A + B + C, prover and verifier
 *   cd wallet-sdk && node bench-pic.js         # pi_C in isolation, with a bit-width sweep
 */
console.error(
  '\nscripts/benchmark_verifier.mjs is deprecated and does not run.\n\n' +
    'Use:\n' +
    '  cd wallet-sdk && node bench-verifier.mjs   (verifier components)\n' +
    '  cd wallet-sdk && node e2e-halp.mjs         (full Legs A + B + C)\n' +
    '  cd wallet-sdk && node bench-pic.js         (pi_C in isolation)\n\n' +
    'See the file header for why the original was replaced.\n',
);
process.exit(1);
