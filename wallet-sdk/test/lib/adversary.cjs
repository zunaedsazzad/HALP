/**
 * TEST-ONLY adversarial A1 prover. It is NOT part of the SDK (not under src/, not in dist/), so no
 * wallet can ship it: some hooks below make the wallet leak (sendC sends the uncorrected Groth16 C,
 * whose difference from C' is v·G1; a reused v/ρ_v reveals v). The honest prover is
 * wallet-sdk/src/auth-orchestrator.ts proveAuth, which has no hooks.
 *
 * This file repeats proveAuth step by step, with hooks, so tests can build the attacks of
 * docs/leg-c-checks.md §4 (check 4) and the positive controls of the nonce-reuse test. Every test
 * that uses it also runs it WITHOUT hooks and checks that the result verifies (so the copy has not
 * drifted from proveAuth). The SDK modules are passed in (dependency injection), so TypeScript tests
 * and .mjs tests can use their own copies.
 *
 * Secrets rule: nothing here prints or returns ms, v, ρ_v or any nonce.
 */
'use strict';

/**
 * @param mods { ao, bbs, gc, FieldOperations, snarkjs } — auth-orchestrator, bbs-noble,
 *   groth16-committed, crypto-utils.FieldOperations, snarkjs
 */
function makeAdversary(mods) {
  const { ao, bbs, gc, FieldOperations, snarkjs } = mods;
  const Q = gc.Q;
  const modq = (x) => ((x % Q) + Q) % Q;
  const mulG1 = gc.mulG1;
  const G1 = bbs.curve.G1;
  const { authTranscript, fsChallengeOf, snarkChallengeOf } = ao._internals;
  const hex = (x) => bbs.ser.scalarToHex(x);

  /**
   * One login with hooks. Returns { pkg, wire } (and { pkgWithC, wireWithC } with alsoWithC).
   * hooks:
   *   legANonceMs  — force Leg A's ms-nonce ρ_ms (C2 is patched so Leg A stays valid)
   *   v, rhoV      — the D-link randomness (rhoV may be a function of ρ_ms)
   *   msInLink     — the ms inside D (default: input.ms)
   *   msInCircuit  — the ms of the Groth16 witness (default: input.ms)
   *   circuit      — overrides of the circuit's public inputs {pseudonym, nullifier, challenge, domainHash, sessionNonce}
   *   sendC        — send C instead of C' = C − v·G1
   *   alsoWithC    — also return the same login with C in place of C'
   *   prover       — another prover ({ prove(witness) }), e.g. one without the G-15 self-check
   *   key          — another key for the D-link bases (IC_ms, δ1) and the transcript pin
   */
  async function prove(input, wallet, h = {}) {
    const key = h.key ?? wallet.key;
    const ctx = ao.validateLoginContext(input.context);
    const a = bbs.proveHiddenCommit(input.sig, input.scalars, input.revealedIdx);
    if (h.legANonceMs !== undefined) {
      // Replace Leg A's ms-nonce (code index 0, generator h_1) and patch C2 to match.
      const H = bbs.getGenerators(input.scalars.length);
      const st = a.state;
      st.C2 = st.C2.subtract(mulG1(H[1], modq(h.legANonceMs - st.mT[0])));
      st.mT[0] = h.legANonceMs;
      a.commitments[4] = st.C2;
      a.rhoMs = h.legANonceMs;
    }
    const v = h.v ?? FieldOperations.randomScalar();
    const rhoV = typeof h.rhoV === 'function' ? h.rhoV(a.rhoMs) : (h.rhoV ?? FieldOperations.randomScalar());
    const D = mulG1(key.ICms, h.msInLink ?? input.ms).add(mulG1(key.delta1, v));
    const TD = mulG1(key.ICms, a.rhoMs).add(mulG1(key.delta1, rhoV));
    const revealed = {};
    for (const i of input.revealedIdx) revealed[i] = modq(input.scalars[i]);
    const tr = authTranscript({
      keyPin: key.pinD1, ctx, issuerPk: input.issuerPk, domainHash: input.domainHash, revealed,
      legAcommits: a.commitments, D, TD,
      pseudonym: input.pseudonym, nullifier: input.nullifier, sessionNonce: input.sessionNonce,
    });
    const c = fsChallengeOf(tr);
    const ch = snarkChallengeOf(tr);
    const aFin = bbs.proveHiddenFinish(a.state, c);
    const zv = modq(rhoV + c * v);
    const ci = h.circuit ?? {};
    const w = { type: 'mem' };
    await snarkjs.wtns.calculate({
      pseudonym: String(ci.pseudonym ?? input.pseudonym), nullifier: String(ci.nullifier ?? input.nullifier),
      challenge: String(ci.challenge ?? ch), domainHash: String(ci.domainHash ?? input.domainHash),
      sessionNonce: String(ci.sessionNonce ?? input.sessionNonce), masterSecret: String(h.msInCircuit ?? input.ms),
    }, wallet.wasm, w);
    const { proof } = await (h.prover ?? wallet.prover).prove(w);
    const C = gc.g1FromSnark(proof.pi_c);
    const Cp = h.sendC ? C : C.subtract(mulG1(G1.BASE, v));
    const pkg = {
      challengeId: ctx.challengeId, purpose: ctx.purpose, legA: aFin.proof, D, TD, zv,
      A: gc.g1FromSnark(proof.pi_a), B: gc.g2FromSnark(proof.pi_b), Cp,
      pseudonym: hex(input.pseudonym), nullifier: hex(input.nullifier),
      domainHash: hex(input.domainHash), sessionNonce: hex(input.sessionNonce),
      revealedScalars: Object.fromEntries(input.revealedIdx.map((i) => [i, hex(input.scalars[i])])),
    };
    const out = { pkg, wire: JSON.parse(JSON.stringify(ao.toWire(pkg))) };
    if (h.alsoWithC) {
      out.pkgWithC = { ...pkg, Cp: C };
      out.wireWithC = JSON.parse(JSON.stringify(ao.toWire(out.pkgWithC)));
    }
    return out;
  }

  /**
   * The δ1' = IC_ms forgery (public data only, docs/leg-c-checks.md §3): Leg A over credential X
   * (ms_X), a Groth16 proof for a FRESH ms' (fresh nullifier = ban evasion). D = ms'·IC_ms opens
   * as (ms_X, v = ms' − ms_X) in the basis (IC_ms, δ1' = IC_ms), and C' = C needs no correction.
   * Accepted only by a verifier that takes δ1 = IC_ms on trust.
   * X = { sig, scalars, ms, issuerPk }; returns the package (in memory) and its wire form.
   */
  async function forgeDelta1EqICms(X, ctx, domainHash, sessionNonce, msp, nymP, nfP, wallet) {
    const ICms = wallet.key.ICms;
    const a = bbs.proveHiddenCommit(X.sig, X.scalars, [1]);
    const v = modq(msp - X.ms);
    const rhoV = FieldOperations.randomScalar();
    const D = mulG1(ICms, msp);
    const TD = mulG1(ICms, a.rhoMs).add(mulG1(ICms, rhoV));
    const revealed = { 1: modq(X.scalars[1]) };
    const tr = authTranscript({
      keyPin: wallet.key.pinD1, ctx: ao.validateLoginContext(ctx), issuerPk: X.issuerPk, domainHash, revealed,
      legAcommits: a.commitments, D, TD, pseudonym: nymP, nullifier: nfP, sessionNonce,
    });
    const c = fsChallengeOf(tr);
    const ch = snarkChallengeOf(tr);
    const aFin = bbs.proveHiddenFinish(a.state, c);
    const w = { type: 'mem' };
    await snarkjs.wtns.calculate({
      pseudonym: String(nymP), nullifier: String(nfP), challenge: String(ch), domainHash: String(domainHash),
      sessionNonce: String(sessionNonce), masterSecret: String(msp),
    }, wallet.wasm, w);
    const { proof } = await wallet.prover.prove(w);
    const pkg = {
      challengeId: ctx.challengeId, purpose: ctx.purpose, legA: aFin.proof, D, TD, zv: modq(rhoV + c * v),
      A: gc.g1FromSnark(proof.pi_a), B: gc.g2FromSnark(proof.pi_b), Cp: gc.g1FromSnark(proof.pi_c),
      pseudonym: hex(nymP), nullifier: hex(nfP), domainHash: hex(domainHash), sessionNonce: hex(sessionNonce),
      revealedScalars: { 1: hex(X.scalars[1]) },
    };
    return { pkg, wire: JSON.parse(JSON.stringify(ao.toWire(pkg))) };
  }

  return { prove, forgeDelta1EqICms };
}

module.exports = { makeAdversary };
