/**
 * e2e-halp.mjs — HALP Option 1 end-to-end measured path.
 *
 * This is the harness the paper's evaluation should cite. It exercises ALL THREE legs
 * under one shared Fiat-Schnorr challenge, in-process:
 *
 *   Leg A  bbs-noble hidden-ms proof of the blind-issued BBS+ credential   (BLS12-381)
 *   Leg B  Groth16 over halp-auth.circom: opens C_bj, derives pseudonym/nullifier  (BLS12-381;
 *          C_bj on Jubjub — BN254 / Baby JubJub until the 2026-12 port)
 *   Leg C  cross-group equality: proves Leg A's ms == Leg B's C_bj ms
 *
 * LEGC selects the Leg C backend:
 *   LEGC=bounded (default)  crossgroup-bounded.ts, the shipped construction
 *   LEGC=bits               crossgroup-eq-bits.ts, the bit-decomposition baseline
 *                           (arithmetic: @noble/curves; the circomlibjs backend has no
 *                           Jubjub and was removed by the port)
 * CGPARAMS selects the bounded parameter set: default | balanced | conservative.
 *
 * The HTTP demo services do NOT carry Leg C; see the evaluation section. Everything here
 * runs against the repository's real circuit artifacts and real cryptography -- there is
 * no demo-mode fallback, and any failure aborts rather than degrading.
 *
 * Run:  cd wallet-sdk && RUNS=3 node e2e-halp.mjs
 *       cd wallet-sdk && RUNS=1 LEGC=bits node e2e-halp.mjs      # the slow baseline
 * Out:  wallet-sdk/bench-results.json (bench-results-bits.json for the baseline)
 */
import { createRequire } from 'module';
import { readFileSync, writeFileSync } from 'fs';
import { randomBytes } from 'crypto';
import { resolve } from 'path';
import { cpus, totalmem } from 'os';
import * as snarkjs from 'snarkjs';

const require = createRequire(import.meta.url);
const ao = require('./dist/auth-orchestrator.js');
const bi = require('./dist/blind-issuance.js');
const cgb = require('./dist/crossgroup-bounded.js');
const cgBits = require('./dist/crossgroup-eq-bits.js');
const bbs = require('./dist/bbs-noble.js');
const { PoseidonHash } = require('./dist/poseidon-hash.js');
const { FieldOperations } = require('./dist/crypto-utils.js');
const jj = require('./dist/jubjub-noble.js');
const { loginDomain } = require('./dist/domain.js');
const { assertZkeyPinned, assertVkPinned, assertZkeyWellFormed, readZkeyDeltas, openPinnedProver, VkPinError } = require('./dist/vk-pin.js');

const ROOT = resolve('..');
const WASM = resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm');
const ZKEY = resolve(ROOT, 'circuits/build/halp-auth_final.zkey');
const VK = resolve(ROOT, 'circuits/build/verification_key.json');
const R1CS = resolve(ROOT, 'circuits/build/halp-auth.r1cs');

const RUNS = Number(process.env.RUNS || 3);
const NBITS = Number(process.env.NBITS || 250);          // bits baseline only

// ─── Leg C backend selection ──────────────────────────────────────────────────
const LEGC_KIND = process.env.LEGC || 'bounded';
const CG_PARAMS = {
  default: cgb.PARAMS_DEFAULT,
  balanced: cgb.PARAMS_BALANCED,
  conservative: cgb.PARAMS_CONSERVATIVE,
}[process.env.CGPARAMS || 'default'];
if (!CG_PARAMS) throw new Error(`unknown CGPARAMS=${process.env.CGPARAMS}`);
if (LEGC_KIND !== 'bounded' && LEGC_KIND !== 'bits') throw new Error(`unknown LEGC=${LEGC_KIND}`);

const BITS_BACKEND = process.env.BITS_BACKEND || 'noble';
const LEGC = LEGC_KIND === 'bounded'
  ? { kind: 'bounded', params: CG_PARAMS }
  : { kind: 'bits', nbits: NBITS };
/** Master-secret bound implied by the selected backend. */
const MS_BITS = LEGC_KIND === 'bounded' ? CG_PARAMS.t : NBITS;
// BENCH_OUT_DIR=<dir> writes the results there instead of wallet-sdk/ (scratch reruns).
const OUT_FILE = resolve(process.env.BENCH_OUT_DIR || '.', LEGC_KIND === 'bounded' ? 'bench-results.json' : 'bench-results-bits.json');
// halp-auth.circom range-checks masterSecret with Num2Bits(129), so an end-to-end run
// cannot use a wider ms. The historical 250-bit baseline is Leg C in isolation and is
// measured by bench-pic.js, which does not touch the circuit.
if (LEGC_KIND === 'bits' && NBITS > 129) {
  throw new Error(
    `LEGC=bits with NBITS=${NBITS} cannot run end-to-end: the circuit constrains ` +
    `masterSecret to 129 bits. Use NBITS=128 for an equal-ms comparison against the ` +
    `bounded backend, or run bench-pic.js for the standalone 250-bit baseline.`);
}
const cg = LEGC_KIND === 'bounded' ? cgb : cgBits;

// ─── stats ────────────────────────────────────────────────────────────────────
const stats = (a) => {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y);
  const m = a.reduce((p, c) => p + c, 0) / a.length;
  const sd = Math.sqrt(a.reduce((p, c) => p + (c - m) ** 2, 0) / Math.max(1, a.length - 1));
  return { n: a.length, mean: m, std: sd, p50: s[Math.floor(s.length * 0.5)], p95: s[Math.min(s.length - 1, Math.floor(s.length * 0.95))], raw: a };
};
const show = (label, st) =>
  console.log(`  ${label.padEnd(36)} mean=${st.mean.toFixed(1).padStart(10)} ms  std=${st.std.toFixed(1).padStart(8)}  p50=${st.p50.toFixed(1).padStart(10)}`);

// ─── proof-size accounting (canonical encodings, not JSON) ────────────────────
const G1 = 48;        // compressed BLS12-381 G1
const BJ = 32;        // compressed Jubjub point (Zcash encoding)
const SC = 32;        // 32-byte scalar

/** Leg A (bbs-noble HiddenProof): 5 G1 commitments + 4 scalars + one scalar per hidden msg. */
function sizeLegA(p) {
  const hidden = Object.keys(p.mHat).length;
  return 5 * G1 + 4 * SC + hidden * SC;
}
/** Leg C: header + per-bit (3 G1, 3 BJ, 5 scalars). */
function sizeLegC(p) {
  // bounded: header (P_bls, C_bj, T_link, z_t) + R x (T_bls, T_bj, z_ms, z_rho, z_tau)
  if (p.reps) return cgb.proofSize(CG_PARAMS);
  // bits baseline: header + one OR-proof per bit
  const perBit = 3 * G1 + 3 * BJ + 5 * SC;
  return G1 + BJ + G1 + SC + p.bits.length * perBit;
}
const jsonBytes = (o) => Buffer.byteLength(JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? v.toString() : v)));

// ─── field helpers ────────────────────────────────────────────────────────────
/** q: the BLS12-381 scalar field, the SNARK's field. */
const F_Q = FieldOperations.FIELD_MODULUS;
/** Jubjub prime-subgroup order ℓ_J. Both G_J and H_J have this order. */
const L_J = jj.L_J;
const hexToDec = (h) => BigInt('0x' + h).toString();
/** Offset and size of one section of a snarkjs zkey ([type u32][size u64][data] after a 12-byte header). */
function zkeySection(data, type) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let o = 12;
  for (let i = 0, n = dv.getUint32(8, true); i < n; i++) {
    const t = dv.getUint32(o, true), size = Number(dv.getBigUint64(o + 4, true));
    if (t === type) return { off: o + 12, size };
    o += 12 + size;
  }
  throw new Error(`zkey has no section ${type}`);
}

async function main() {
  console.log('='.repeat(98));
  console.log(` HALP OPTION 1 — END-TO-END MEASURED PATH (Legs A + B + C)`);
  console.log(` node ${process.version} · ${cpus()[0].model.trim()} · ${cpus().length} cores · ${(totalmem() / 2 ** 30).toFixed(1)} GiB`);
  const legCDesc = LEGC_KIND === 'bounded'
    ? `bounded t=${CG_PARAMS.t} lc=${CG_PARAMS.lc} ls=${CG_PARAMS.ls} R=${CG_PARAMS.R}`
    : `bits nbits=${NBITS} backend=${BITS_BACKEND} (baseline)`;
  console.log(` runs=${RUNS}  Leg C: ${legCDesc}`);
  console.log('='.repeat(98) + '\n');

  if (LEGC_KIND === 'bits') await cgBits.init(BITS_BACKEND);
  // Poseidon over q: the SDK's PoseidonHash, the function the circuit computes (KATs in
  // test/poseidon-bls12381.test.mjs). Until the port this harness used circomlibjs (BN254).

  const r1csInfo = await snarkjs.r1cs.info(R1CS);

  const zkey = { type: 'mem', data: new Uint8Array(readFileSync(ZKEY)) };
  const wasm = { type: 'mem', data: new Uint8Array(readFileSync(WASM)) };
  const vKey = JSON.parse(readFileSync(VK, 'utf8'));
  // R-3: refuse to prove or verify with keys that are not the pinned setup. The pin comes from
  // VK_SHA256 if set, else from the published verification_key.sha256 (written by export-keys).
  const VK_PIN = (process.env.VK_SHA256 || readFileSync(resolve(ROOT, 'circuits/build/verification_key.sha256'), 'utf8')).trim();
  await assertZkeyPinned(zkey, VK_PIN);
  assertVkPinned(vKey, VK_PIN);
  // Phase 1b: privacy must not depend on who ran the setup — refuse a malformed δ1/δ2.
  assertZkeyWellFormed(zkey);
  // G-15: the wallet's only prover. It also verifies each proof under the pinned vk and never
  // returns one that fails (a proving key with the pinned vk but other query sections tags ms).
  const prover = await openPinnedProver(zkey, VK_PIN);
  console.log(` VK_SHA256 pinned: ${VK_PIN.slice(0, 16)}… (zkey and vk match); proving key well-formed (δ1, δ2); every proof self-checked\n`);

  const sampleVC = () => ({
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:halp-eval', type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-08-12T00:00:00Z',
    credentialSubject: { id: 'nym:eval', name: 'Alice', age: 30, country: 'BD' },
  });

  // The verifier computes the same value from its own domain (G-11): PUBLIC circuit input.
  // G-12: the wallet derives the domain from the verifier's origin, never from a free string.
  const DOMAIN = loginDomain('https://relying-party.example.com');
  const domainHash = await PoseidonHash.domainHashAsync(DOMAIN);

  // ── one full session ───────────────────────────────────────────────────────
  /** A verifier challenge record, as ChallengeManager issues it (G-5): uniform below q. */
  let ctxCounter = 0;
  function newContext(purpose = 'login') {
    let x;
    do { const b = randomBytes(32); b[0] &= 0x7f; x = BigInt('0x' + b.toString('hex')); } while (x >= F_Q);
    return { challengeId: `ch_e2e_${++ctxCounter}`, challenge: x.toString(16).padStart(64, '0'), purpose };
  }

  async function session() {
    const t = {};
    let t0;

    // Bounded by the selected Leg C backend, and by the circuit's Num2Bits(129).
    const ms = bbs.randScalar() % (1n << BigInt(MS_BITS));

    // --- blind issuance (one-time, not part of the auth critical path) ---
    t0 = performance.now();
    const { skHex, pkHex } = bi.issuerKeyGen();
    const cred = sampleVC();
    const { msg, sPrimeHex } = bi.holderCommit(ms);
    const { partial } = bi.issuerBlindSign(skHex, msg, cred);
    const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
    t.issue = performance.now() - t0;
    if (!bi.verifyCredentialSig(pkHex, sigStored, ms, cred)) throw new Error('issued credential failed verification');

    // --- public values the SNARK will bind ---
    const sessionNonce = bbs.randScalar() % F_Q;
    const pseudonym = PoseidonHash.hash3(ms, sessionNonce, domainHash);
    const nullifier = PoseidonHash.deriveNullifier(ms, domainHash);

    // --- Legs A + C under one challenge, bound to the verifier's challenge record (G-5) ---
    const ctx = newContext();
    const pk = bbs.ser.g2FromHex(pkHex);
    t0 = performance.now();
    const pkg = ao.proveAuth({
      context: ctx, issuerPk: pk,
      sig: bi.deserializeSig(sigStored),
      ms,
      scalars: bi.fullScalars(ms, cred),
      revealedIdx: [1],            // disclose one attribute; ms (index 0) stays hidden
      pseudonym, nullifier, domainHash, sessionNonce,
      legC: LEGC,
    });
    t.proveAC = performance.now() - t0;

    // --- Leg B: Groth16 over the FRESH per-session commitment from Leg C ---
    const legB = ao.snarkLegBInputs(pkg, LEGC);
    const circuitInputs = {
      pseudonym: hexToDec(legB.pseudonym),
      nullifier: hexToDec(legB.nullifier),
      commitmentX: hexToDec(legB.commitmentX),
      commitmentY: hexToDec(legB.commitmentY),
      // Binds the SNARK to this session's Leg C transcript (ao.snarkChallenge); the
      // verifier recomputes it from the proof alone.
      challenge: hexToDec(legB.challenge),
      domainHash: hexToDec(legB.domainHash),   // PUBLIC since G-11 (was the bbsFingerprint slot)
      sessionNonce: hexToDec(legB.sessionNonce),
      masterSecret: ms.toString(),
      blindingFactor: hexToDec(legB.blindingFactor),
    };

    t0 = performance.now();
    const wtns = { type: 'mem' };
    await snarkjs.wtns.calculate(circuitInputs, wasm, wtns);
    t.wtns = performance.now() - t0;

    // G-15: prove + self-check under the pinned vk; a proof that fails it is never returned.
    const { proof, publicSignals, proveMs, selfVerifyMs } = await prover.prove(wtns);
    t.snarkProve = proveMs;
    t.snarkSelfVerify = selfVerifyMs;

    // --- verification ---
    t0 = performance.now();
    // verifyLogin = domain check (G-11) + publicSignals == package/C_bj/challenge + Legs A+C.
    const vr = ao.verifyLogin(pk, pkg, publicSignals, { ...ctx, domainHash }, LEGC);
    t.verifyAC = performance.now() - t0;
    if (!vr.ok) throw new Error(`verifyLogin failed: ${vr.reason}`);

    t0 = performance.now();
    const snarkOk = await snarkjs.groth16.verify(vKey, publicSignals, proof);
    t.verifySnark = performance.now() - t0;
    if (!snarkOk) throw new Error('groth16.verify failed');

    const sizes = {
      legA: sizeLegA(pkg.legA),
      legC: sizeLegC(pkg.legC),
      groth16: Buffer.byteLength(JSON.stringify({ proof, publicSignals })),
      legCJson: jsonBytes(pkg.legC),
    };
    return { t, sizes, pkg, pk, ctx, publicSignals, proof, legB, circuitInputs, ms, sigStored, cred };
  }

  // ── negative tests: splicing must break the shared challenge ────────────────
  // The package's own declared C_bj, standing in for the SNARK commitment when Legs A + C are
  // checked alone (verifyAuth requires it since Phase 1a; verifyLogin passes the real one).
  const own = (p) => ({ commitmentX: p.commitmentX, commitmentY: p.commitmentY });

  async function negatives() {
    const a = await session();
    const b = await session();
    const out = {};

    const spliceC = { ...a.pkg, legC: b.pkg.legC };
    const rC = ao.verifyAuth(a.pk, spliceC, a.ctx, own(spliceC), LEGC);
    out.spliceLegC = rC.ok === false && rC.reason !== 'Cbj-snark-missing';

    const spliceA = { ...a.pkg, legA: b.pkg.legA };
    const rA = ao.verifyAuth(a.pk, spliceA, a.ctx, own(spliceA), LEGC);
    out.spliceLegA = rA.ok === false && rA.reason !== 'Cbj-snark-missing';

    const wrongCbj = ao.verifyAuth(a.pk, a.pkg, a.ctx, { commitmentX: b.pkg.commitmentX, commitmentY: b.pkg.commitmentY }, LEGC);
    out.foreignCbjRejected = wrongCbj.ok === false && wrongCbj.reason === 'Cbj-snark';

    const tampered = { ...a.pkg, pseudonym: b.pkg.pseudonym };
    const rT = ao.verifyAuth(a.pk, tampered, a.ctx, own(tampered), LEGC);
    out.publicValueTamper = rT.ok === false && rT.reason !== 'Cbj-snark-missing';

    // Groth16 publics from another session must not ride along with this package.
    out.foreignPublicSignalsRejected = ao.verifyLogin(a.pk, a.pkg, b.publicSignals, { ...a.ctx, domainHash }, LEGC).ok === false;

    // G-11: an honest proof for THIS domain, presented to a verifier of ANOTHER domain.
    const otherDomain = await PoseidonHash.domainHashAsync('other-party.example.org');
    const wd = ao.verifyLogin(a.pk, a.pkg, a.publicSignals, { ...a.ctx, domainHash: otherDomain }, LEGC);
    out.wrongDomainRejected = wd.ok === false && wd.reason === 'domain-transcript';

    // G-11 forgery (the Phase 1 PoC): a banned holder feeds the circuit d_fake to get a
    // fresh nullifier. The Groth16 proof itself is valid; only the domain check stops it.
    async function forge(transcriptDomain) {
      const dFake = (domainHash + 1n) % F_Q;
      const sessionNonce = bbs.randScalar() % F_Q;
      const fctx = newContext();
      const pkg = ao.proveAuth({
        context: fctx, issuerPk: a.pk,
        sig: bi.deserializeSig(a.sigStored), ms: a.ms, scalars: bi.fullScalars(a.ms, a.cred), revealedIdx: [1],
        pseudonym: PoseidonHash.hash3(a.ms, sessionNonce, dFake),
        nullifier: PoseidonHash.deriveNullifier(a.ms, dFake),
        domainHash: transcriptDomain === 'real' ? domainHash : dFake, sessionNonce, legC: LEGC,
      });
      const lb = ao.snarkLegBInputs(pkg, LEGC);
      const inputs = {
        ...a.circuitInputs,
        pseudonym: hexToDec(lb.pseudonym), nullifier: hexToDec(lb.nullifier),
        commitmentX: hexToDec(lb.commitmentX), commitmentY: hexToDec(lb.commitmentY),
        challenge: hexToDec(lb.challenge), sessionNonce: hexToDec(lb.sessionNonce),
        blindingFactor: hexToDec(lb.blindingFactor),
        domainHash: dFake.toString(),
      };
      const w = { type: 'mem' };
      await snarkjs.wtns.calculate(inputs, wasm, w);
      const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, w);
      return {
        groth16Ok: await snarkjs.groth16.verify(vKey, publicSignals, proof),
        login: ao.verifyLogin(a.pk, pkg, publicSignals, { ...fctx, domainHash }, LEGC),
      };
    }
    const f1 = await forge('real'); // transcript says d_real, circuit says d_fake
    out.forgedDomainSnarkRejected = f1.groth16Ok === true && f1.login.ok === false && f1.login.reason === 'domain-snark';
    const f2 = await forge('fake'); // both say d_fake
    out.forgedDomainTranscriptRejected = f2.groth16Ok === true && f2.login.ok === false && f2.login.reason === 'domain-transcript';

    // G-5: a captured login (package + Groth16 proof) is worthless under any other challenge record.
    const exp = { ...a.ctx, domainHash };
    const newChallenge = newContext();
    const r1 = ao.verifyLogin(a.pk, a.pkg, a.publicSignals, { ...exp, challenge: newChallenge.challenge }, LEGC);
    const r2 = ao.verifyLogin(a.pk, a.pkg, a.publicSignals, { ...newChallenge, domainHash }, LEGC);
    out.replayUnderNewChallengeRejected = r1.ok === false && r1.reason === 'snark-challenge' && r2.ok === false;
    // The verifier looks Nf up in its ban list, so Nf + q must not pass as a second spelling of it.
    const iNf = ao.PUBLIC_SIGNAL_ORDER.indexOf('nullifier');
    const aliasSignals = [...a.publicSignals];
    aliasSignals[iNf] = (BigInt(aliasSignals[iNf]) + F_Q).toString();
    const aliasPkg = { ...a.pkg, nullifier: (BigInt('0x' + a.pkg.nullifier) + F_Q).toString(16).padStart(64, '0') };
    out.nullifierPlusQRejected = ao.verifyLogin(a.pk, aliasPkg, aliasSignals, exp, LEGC).reason === 'publicSignals-range'
      && (await snarkjs.groth16.verify(vKey, aliasSignals, a.proof)) === false;
    out.purposeMismatchRejected = ao.verifyLogin(a.pk, a.pkg, a.publicSignals, { ...exp, purpose: 'self-revoke' }, LEGC).reason === 'purpose';
    out.wrongIssuerKeyRejected = ao.verifyLogin(b.pk, a.pkg, a.publicSignals, exp, LEGC).ok === false;

    // R-3: a zkey / vk from any other setup is refused before proving or verifying.
    const otherPin = 'f'.repeat(64);
    let zkeyRefused = false, vkRefused = false;
    try { await assertZkeyPinned(zkey, otherPin); } catch (e) { zkeyRefused = e instanceof VkPinError; }
    try { assertVkPinned(vKey, otherPin); } catch (e) { vkRefused = e instanceof VkPinError; }
    out.unpinnedKeysRefused = zkeyRefused && vkRefused;

    // Phase 1b: a zkey whose δ1 is the identity keeps the pinned vk (δ1 is not in it) but would
    // make A a deterministic function of the witness. The prover refuses it.
    const { delta1: o1 } = readZkeyDeltas(zkey.data).offsets;
    const badZkey = { type: 'mem', data: new Uint8Array(zkey.data) };
    badZkey.data.fill(0, o1, o1 + 96); // δ1: a BLS12-381 G1 point, 2 × 48 bytes
    let pinPasses = false, wellFormedRefused = false;
    try { await assertZkeyPinned(badZkey, VK_PIN); pinPasses = true; } catch { /* pin should pass */ }
    try { assertZkeyWellFormed(badZkey); } catch (e) { wellFormedRefused = e instanceof VkPinError; }
    out.malformedZkeyRefused = pinPasses && wellFormedRefused;

    // G-15: a zkey with the pinned vk and well-formed δ, but whose L entry for masterSecret (the
    // first private wire, entry 0 of section 8) is replaced by another valid point (entry 1).
    // Its proofs fail verification yet carry e(E, δ2)^ms, a static tag of ms. Both key checks
    // pass, so only the prover's self-check stops it. test/zkey-query-tamper.test.mjs shows the tag.
    const lq = zkeySection(zkey.data, 8);
    const tagZkey = { type: 'mem', data: new Uint8Array(zkey.data) };
    tagZkey.data.copyWithin(lq.off, lq.off + 96, lq.off + 192); // G1 points: 2 × 48 bytes each
    let tagPinPasses = false, tagWellFormed = false, tagRefused = false;
    try { await assertZkeyPinned(tagZkey, VK_PIN); tagPinPasses = true; } catch { /* must pass */ }
    try { assertZkeyWellFormed(tagZkey); tagWellFormed = true; } catch { /* must pass */ }
    const tagWtns = { type: 'mem' };
    await snarkjs.wtns.calculate(a.circuitInputs, wasm, tagWtns);
    try { await (await openPinnedProver(tagZkey, VK_PIN)).prove(tagWtns); } catch (e) { tagRefused = e instanceof VkPinError; }
    out.taggingZkeyRefused = tagPinPasses && tagWellFormed && tagRefused;

    // The multi-nullifier alias -- modelled as the attacker would actually mount it.
    //
    // G_J and H_J both have order ℓ_J, so ms' = ms + ℓ_J opens the SAME
    // commitment C_bj (which is all Leg C binds), while Poseidon is not periodic mod
    // ℓ_J and so yields a DIFFERENT pseudonym and nullifier. The attacker therefore
    // submits ms' together with the MATCHING pseudonym/nullifier public inputs: every
    // hash constraint is then satisfied, and one credential emits a second nullifier for
    // the same domain, evading a ban. With Num2Bits(253) that witness was accepted.
    // Num2Bits(129) is the only constraint that stops it.
    const aliased = a.ms + L_J;
    // aliased·G_J + r·H_J: the group reduces aliased mod ℓ_J, as the circuit's EscalarMulFix does.
    const cAlias = jj.toPt(jj.commit(aliased, BigInt('0x' + a.legB.blindingFactor)));
    // (a) the commitment really is unchanged -- otherwise the test proves nothing
    out.aliasKeepsSameCbj =
      cAlias.x.toString() === a.circuitInputs.commitmentX &&
      cAlias.y.toString() === a.circuitInputs.commitmentY;

    // (b) the derived identifiers really do change -- this is the payoff being denied
    const aliasNym = PoseidonHash.hash3(aliased, BigInt(a.circuitInputs.sessionNonce), domainHash);
    const aliasNf = PoseidonHash.deriveNullifier(aliased, domainHash);
    out.aliasYieldsNewNullifier = aliasNf.toString() !== a.circuitInputs.nullifier;

    // (c) and the circuit rejects it anyway, on the range check alone
    const aliasedInputs = {
      ...a.circuitInputs,
      masterSecret: aliased.toString(),
      pseudonym: aliasNym.toString(),
      nullifier: aliasNf.toString(),
    };
    let aliasAccepted = false;
    try {
      await snarkjs.wtns.calculate(aliasedInputs, wasm, { type: 'mem' });
      aliasAccepted = true; // witness generation succeeded -- the range check did not bite
    } catch (_e) {
      aliasAccepted = false;
    }
    out.circuitRejectsAliasedMs = aliasAccepted === false;

    // Control: point OLD_WASM at a build of this circuit with the pre-fix
    // Num2Bits(253) and the SAME witness must be ACCEPTED there. Without this the
    // check above could pass for an unrelated reason and never notice a regression.
    if (process.env.OLD_WASM) {
      const oldWasm = readFileSync(process.env.OLD_WASM);
      let oldAccepted = false;
      try {
        await snarkjs.wtns.calculate(aliasedInputs, oldWasm, { type: 'mem' });
        oldAccepted = true;
      } catch (_e) {
        oldAccepted = false;
      }
      out.oldCircuitAcceptedAliasedMs = oldAccepted === true;
    }

    return out;
  }

  // ── run ────────────────────────────────────────────────────────────────────
  const acc = { issue: [], proveAC: [], wtns: [], snarkProve: [], snarkSelfVerify: [], verifyAC: [], verifySnark: [] };
  let sizes = null;

  // One unmeasured session first: @noble/curves and snarkjs both build lazy tables on
  // first use, and charging that to run 1 inflates the mean of a short run (~180 ms
  // against ~100 ms for proveAuth). Reported figures are steady-state.
  await session();

  for (let i = 0; i < RUNS; i++) {
    const r = await session();
    for (const k of Object.keys(acc)) acc[k].push(r.t[k]);
    sizes = r.sizes;
    console.log(`  run ${i + 1}/${RUNS}: proveAC=${r.t.proveAC.toFixed(0)} ms  snark=${(r.t.wtns + r.t.snarkProve).toFixed(0)} ms  verifyAC=${r.t.verifyAC.toFixed(0)} ms`);
  }

  console.log('\n  running negative tests (mix-and-match must be rejected)...');
  const neg = await negatives();
  for (const [k, v] of Object.entries(neg)) console.log(`    ${v ? '✓' : '✗'} ${k}`);
  if (!Object.values(neg).every(Boolean)) throw new Error('a negative test did NOT reject — binding is broken');

  const S = Object.fromEntries(Object.entries(acc).map(([k, v]) => [k, stats(v)]));

  console.log('\n PROVER');
  show('Leg A + Leg C (proveAuth)', S.proveAC);
  show('  of which: witness gen (Leg B)', S.wtns);
  show('Leg B Groth16 prove', S.snarkProve);
  show('Leg B self-check (G-15)', S.snarkSelfVerify);
  const proverTotal = S.proveAC.mean + S.wtns.mean + S.snarkProve.mean + S.snarkSelfVerify.mean;
  console.log(`  ${'TOTAL prover'.padEnd(36)} mean=${proverTotal.toFixed(1).padStart(10)} ms`);

  console.log('\n VERIFIER');
  show('Legs A + C (verifyLogin)', S.verifyAC);
  show('Leg B groth16.verify', S.verifySnark);
  console.log(`  ${'TOTAL verifier'.padEnd(36)} mean=${(S.verifyAC.mean + S.verifySnark.mean).toFixed(1).padStart(10)} ms`);

  console.log('\n ISSUANCE (one-time, off the auth path)');
  show('blind issue + unblind', S.issue);

  console.log('\n PROOF SIZE (canonical encoding)');
  console.log(`   Leg A  BBS+ hidden-ms proof   : ${sizes.legA.toLocaleString()} B`);
  console.log(`   Leg B  Groth16 + publicSignals: ${sizes.groth16.toLocaleString()} B`);
  console.log(`   Leg C  cross-group equality   : ${sizes.legC.toLocaleString()} B  (${(sizes.legC / 1024).toFixed(1)} KiB)`);
  console.log(`   ${'TOTAL envelope'.padEnd(30)}: ${(sizes.legA + sizes.groth16 + sizes.legC).toLocaleString()} B`);
  console.log(`   (Leg C as currently JSON-serialized: ${(sizes.legCJson / 1024).toFixed(1)} KiB)`);

  const out = {
    generatedAt: new Date().toISOString(),
    platform: {
      node: process.version, cpu: cpus()[0].model.trim(), cores: cpus().length,
      memGiB: +(totalmem() / 2 ** 30).toFixed(1),
      // Legs A and C are single-threaded JavaScript (noble); snarkjs proves Leg B with a worker pool.
      snarkThreads: globalThis.curve_bls12381?.tm?.concurrency ?? null,
      runtime: `Legs A, C: single-threaded JavaScript; Leg B: snarkjs, ${globalThis.curve_bls12381?.tm?.concurrency ?? '?'} thread(s)`,
    },
    config: {
      runs: RUNS, legC: LEGC, bitsBackend: LEGC_KIND === 'bits' ? BITS_BACKEND : null, msBits: MS_BITS, revocation: 'verifier ban list (not in circuit)', revealedAttributes: 1,
      // read from the r1cs the run proved with, not typed in (BN254 build: 19,879)
      constraints: r1csInfo.nConstraints, curve: vKey.curve,
    },
    timings_ms: S,
    sizes_bytes: sizes,
    negativeTests: neg,
    note: 'Every value measured in-process against the repository circuit artifacts. pi_C (Leg C) is included in every total.',
  };
  writeFileSync(OUT_FILE, JSON.stringify(out, null, 2));
  console.log(`\n  → wallet-sdk/${OUT_FILE} written`);
  console.log('='.repeat(98));
}

main().then(() => process.exit(0)).catch((e) => { console.error('\nFAILED:', e.message); process.exit(1); });
