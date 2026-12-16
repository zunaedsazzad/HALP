/**
 * Nonce-reuse extraction PoC — permanent regression test: it must FAIL to recover ms.
 *
 * Question: does proveAuth ever answer two DIFFERENT challenges with the same nonce?
 * If it did, the public responses would leak the witness:
 *
 *   Leg A ↔ Leg C rep i :  sMs − z_ms,i  = (c − c_i)·ms    if k_ms,i = ρ_ms
 *   Leg C rep i ↔ rep j :  z_ms,i − z_ms,j = (c_i − c_j)·ms  if k_ms,i = k_ms,j
 *   (same for the blindings: z_t ↔ z_τ,i, z_τ,i ↔ z_τ,j  → τ ;  z_ρ,i ↔ z_ρ,j → ρ)
 *
 * The attacker below sees ONE serialized AuthPackage (public fields only: no
 * blindingFactorHex), recomputes c and every c_i exactly as the verifier does, and
 * tries every one of those relations. A test oracle that knows the real ms / opening
 * then checks whether any candidate is correct.
 *
 * Positive controls rebuild the same proof with the nonce reuse deliberately injected
 * (Leg C rep 0 reusing ρ_ms; rep 1 reusing rep 0's k_ms). The extractor MUST recover ms
 * there, which shows it would catch the bug. On the real prover it MUST recover nothing.
 *
 * Build+run:
 *   npx tsc -p tsconfig.test.json && node _tbuild/test/nonce-reuse-extraction.test.js
 * Env: N (logins, default 50).
 */
import { strict as assert } from 'node:assert';
import { sha256 } from '@noble/hashes/sha2.js';
import * as ao from '../src/auth-orchestrator';
import * as bi from '../src/blind-issuance';
import * as bbs from '../src/bbs-noble';
import * as cg from '../src/crossgroup-bounded';
import * as bj from '../src/babyjub-noble';
import { FieldOperations } from '../src/crypto-utils';

const N = Number(process.env.N || 50);
const PARAMS = cg.PARAMS_DEFAULT;
const R_BLS = cg.R_BLS;
const L_BJ = cg.L_BJ;
const { G_BLS, H_BLS } = cg._internals;
const { mulG1 } = bbs.curve;

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

// ── modular helpers ───────────────────────────────────────────────────────────
const mod = (x: bigint, m: bigint) => ((x % m) + m) % m;
function inv(a: bigint, m: bigint): bigint {
  let [r0, r1] = [mod(a, m), m];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new Error('not invertible');
  return mod(s0, m);
}
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'));
const s32 = (x: bigint) => unhex(x.toString(16).padStart(64, '0'));

// ── wire format: the real one (AuthOrchestrator.toWire), public fields only ──
/** The verifier challenge record every login here answers (public: the attacker knows it too). */
const CTX: ao.LoginContext = {
  challengeId: 'ch_nonce_test', purpose: 'login',
  challenge: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
  registryRoot: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
};
function serializePublic(pkg: ao.AuthPackage): string {
  return JSON.stringify(ao.toWire(pkg, { kind: 'bounded', params: PARAMS }));
}

// ── the attacker: sees only the serialized string ─────────────────────────────
interface Candidates { ms: { rel: string; v: bigint }[]; tau: { rel: string; v: bigint }[]; rho: { rel: string; v: bigint }[]; Pbls: ReturnType<typeof mulG1>; Cbj: bj.Pt }

function attack(wire: string, issuerPk: ReturnType<typeof bbs.ser.g2FromHex>): Candidates {
  const pkg = ao.parseAuthPackage(JSON.parse(wire), { kind: 'bounded', params: PARAMS });
  const legC = pkg.legC as cg.CrossGroupProof;

  // Recompute the shared challenge exactly as verifyAuth does (all inputs are public).
  const c = ao.fiatShamirChallenge(issuerPk, pkg, CTX, { kind: 'bounded', params: PARAMS });

  const sMs = pkg.legA.mHat[0];
  // Sanity: the attacker's c is the real one iff Leg C verifies under it.
  assert.equal(cg.verifyCrossGroup(legC, c, sMs, PARAMS), true, 'attacker recomputed c correctly');

  const ci = cg.repChallenges(c, PARAMS);
  const out: Candidates = { ms: [], tau: [], rho: [], Pbls: legC.Pbls, Cbj: legC.Cbj };
  const R = legC.reps;

  for (let i = 0; i < R.length; i++) {
    const dc = c - ci[i];
    // Leg A (c) ↔ Leg C rep i (c_i): ms nonce shared?
    for (const m of [R_BLS, L_BJ]) {
      if (mod(dc, m) !== 0n) out.ms.push({ rel: `(sMs−z${i})/(c−c${i}) mod ${m === R_BLS ? 'r' : 'ℓ'}`, v: mod((sMs - R[i].zMs) * inv(dc, m), m) });
    }
    // link① τ-response (c) ↔ rep i τ-response (c_i)
    if (mod(dc, R_BLS) !== 0n) out.tau.push({ rel: `(zt−zτ${i})/(c−c${i})`, v: mod((legC.zt - R[i].zTau) * inv(dc, R_BLS), R_BLS) });

    for (let j = i + 1; j < R.length; j++) {
      const d = ci[i] - ci[j];
      if (d === 0n) continue;
      const dz = R[i].zMs - R[j].zMs;
      if (dz % d === 0n) out.ms.push({ rel: `(z${i}−z${j})/(c${i}−c${j}) over ℤ`, v: dz / d });
      out.ms.push({ rel: `(z${i}−z${j})/(c${i}−c${j}) mod r`, v: mod(dz * inv(d, R_BLS), R_BLS) });
      out.tau.push({ rel: `(zτ${i}−zτ${j})/(c${i}−c${j})`, v: mod((R[i].zTau - R[j].zTau) * inv(d, R_BLS), R_BLS) });
      out.rho.push({ rel: `(zρ${i}−zρ${j})/(c${i}−c${j})`, v: mod((R[i].zRho - R[j].zRho) * inv(d, L_BJ), L_BJ) });
    }
  }
  return out;
}

/** Oracle (knows the real ms): which candidates are correct? */
function hits(cand: Candidates, ms: bigint): string[] {
  const found: string[] = [];
  for (const x of cand.ms) if (x.v === ms) found.push(`ms via ${x.rel}`);
  const msG = mulG1(G_BLS, ms);
  for (const x of cand.tau) if (cand.Pbls.subtract(mulG1(H_BLS, x.v)).equals(msG)) found.push(`τ via ${x.rel}`);
  const C = bj.fromPt(cand.Cbj);
  const msGj = bj.mul(bj.G_BJ, ms);
  for (const x of cand.rho) if (C.subtract(bj.mul(bj.H_BJ, x.v)).equals(msGj)) found.push(`ρ via ${x.rel}`);
  return found;
}

// ── fixtures ──────────────────────────────────────────────────────────────────
function sampleVC() {
  return {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:poc', type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z',
    credentialSubject: { id: 'nym:x', name: 'Alice', age: 30, country: 'BD' },
  };
}
function buildInput(revealedIdx: number[]) {
  const ms = FieldOperations.randomMasterSecret();
  const { skHex, pkHex } = bi.issuerKeyGen();
  const cred = sampleVC();
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sig = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
  const pk = bbs.ser.g2FromHex(pkHex);
  const input: ao.AuthProveInput = {
    context: CTX, issuerPk: pk,
    sig: bi.deserializeSig(sig), ms, scalars: bi.fullScalars(ms, cred), revealedIdx,
    pseudonym: bbs.randScalar(), nullifier: bbs.randScalar(),
    domainHash: bbs.randScalar(), sessionNonce: bbs.randScalar(),
  };
  return { input, pk };
}

/**
 * proveAuth, line for line, with a hook into Leg C's round-1 state. Used ONLY by the
 * positive controls to inject nonce reuse; the hook rewrites k_ms and the matching
 * first-round commitments so the transcript is self-consistent.
 */
function proveAuthHooked(
  input: ao.AuthProveInput,
  hook: (st: any, rhoMs: bigint) => void,
  forceRhoMs?: bigint,
): ao.AuthPackage {
  const a = bbs.proveHiddenCommit(input.sig, input.scalars, input.revealedIdx);
  if (forceRhoMs !== undefined) {
    // Replace Leg A's ms-nonce (code index 0, generator h_1) and patch C2 to match.
    const H = bbs.getGenerators(input.scalars.length);
    const st: any = a.state;
    st.C2 = st.C2.subtract(mulG1(H[1], mod(forceRhoMs - st.mT[0], R_BLS)));
    st.mT[0] = forceRhoMs;
    a.commitments[4] = st.C2;
    a.rhoMs = forceRhoMs;
  }
  const cC = cg.proveCommit(input.ms, a.rhoMs, PARAMS);
  const st: any = cC.state;
  hook(st, a.rhoMs);
  for (const r of st.reps) {
    r.Tbls = mulG1(G_BLS, r.kMs).add(mulG1(H_BLS, r.kTau));
    r.Tbj = bj.toPt(bj.commit(r.kMs, r.kRho));
  }
  const revealedScalars: Record<number, string> = {};
  for (const i of input.revealedIdx) revealedScalars[i] = bbs.ser.scalarToHex(input.scalars[i]);
  const publicPart = {
    challengeId: CTX.challengeId, purpose: CTX.purpose,
    commitmentX: st.Cbj.x.toString(16).padStart(64, '0'), commitmentY: st.Cbj.y.toString(16).padStart(64, '0'),
    pseudonym: bbs.ser.scalarToHex(input.pseudonym), nullifier: bbs.ser.scalarToHex(input.nullifier),
    domainHash: bbs.ser.scalarToHex(input.domainHash), sessionNonce: bbs.ser.scalarToHex(input.sessionNonce),
    revealedScalars,
  };
  // c depends only on first-round commitments + public values, so a provisional package
  // carrying just those gives the exact proveAuth transcript (HALP_AUTH_V2, with CTX).
  const [Aprime, Abar, d, C1, C2] = a.commitments;
  const provisional = { ...publicPart, legA: { Aprime, Abar, d, C1, C2 }, legC: { Pbls: st.Pbls, Cbj: st.Cbj, Tlink: st.Tlink, reps: st.reps } };
  const c = ao.fiatShamirChallenge(input.issuerPk, provisional as unknown as ao.AuthPackage, CTX, { kind: 'bounded', params: PARAMS });
  const aFin = bbs.proveHiddenFinish(a.state, c);
  const legC = cg.proveFinish(st, c, aFin.sMs);
  return { ...publicPart, legA: aFin.proof, legC };
}

// ── run ───────────────────────────────────────────────────────────────────────
console.log('\n=== Positive controls: the extractor must catch injected nonce reuse ===');
{
  // PC1: one nonce answers both c (Leg A / link ①) and c_0 (Leg C rep 0) — the suspected bug.
  // The shared value is drawn from k_ms's range so the forged proof still serializes and verifies.
  const { input, pk } = buildInput([]);
  const shared = cg._internals.randBits(PARAMS.t + PARAMS.lc + PARAMS.ls);
  const pkg = proveAuthHooked(input, (st, rhoMs) => { st.reps[0].kMs = rhoMs; }, shared);
  assert.equal(ao.verifyAuth(pk, pkg, CTX, { commitmentX: pkg.commitmentX, commitmentY: pkg.commitmentY }).ok, true, 'PC1 package still verifies (the bug is invisible to the verifier)');
  const h = hits(attack(serializePublic(pkg), pk), input.ms);
  assert.ok(h.some((s) => s.startsWith('ms via (sMs−z0)')), `PC1 should recover ms, got ${h}`);
  ok(`ρ_ms = k_ms,0 → proof still verifies, ms recovered (${h.filter((s) => s.startsWith('ms')).length} relation(s))`);

  // PC2: rep 1 reuses rep 0's k_ms.
  const { input: in2, pk: pk2 } = buildInput([]);
  const pkg2 = proveAuthHooked(in2, (st) => { st.reps[1].kMs = st.reps[0].kMs; });
  assert.equal(ao.verifyAuth(pk2, pkg2, CTX, { commitmentX: pkg2.commitmentX, commitmentY: pkg2.commitmentY }).ok, true, 'PC2 package still verifies');
  const h2 = hits(attack(serializePublic(pkg2), pk2), in2.ms);
  assert.ok(h2.some((s) => s.startsWith('ms via (z0−z1)')), `PC2 should recover ms, got ${h2}`);
  ok('k_ms,1 = k_ms,0 → ms recovered from (z0−z1)/(c0−c1)');

  // PC3: rep 1 reuses rep 0's blinding nonces → τ and ρ leak.
  const { input: in3 } = buildInput([]);
  const pkg3 = proveAuthHooked(in3, (st) => { st.reps[1].kTau = st.reps[0].kTau; st.reps[1].kRho = st.reps[0].kRho; });
  const h3 = hits(attack(serializePublic(pkg3), in3.issuerPk), in3.ms);
  assert.ok(h3.some((s) => s.startsWith('τ via')) && h3.some((s) => s.startsWith('ρ via')), `PC3 should recover τ and ρ, got ${h3}`);
  ok('k_τ / k_ρ reused across reps → τ and ρ recovered');
}

console.log(`\n=== Real prover: ${N} logins, every relation, must recover nothing ===`);
{
  let relations = 0;
  const leaks: string[] = [];
  const t0 = Date.now();
  for (let n = 0; n < N; n++) {
    const { input, pk } = buildInput(n % 2 ? [1] : []);
    const pkg = ao.proveAuth(input);
    assert.equal(ao.verifyAuth(pk, pkg, CTX, { commitmentX: pkg.commitmentX, commitmentY: pkg.commitmentY }).ok, true, 'real package verifies');
    const wire = serializePublic(pkg);
    assert.ok(!wire.includes(ao.snarkLegBInputs(pkg).blindingFactor), 'r is not on the wire');
    const cand = attack(wire, pk);
    relations += cand.ms.length + cand.tau.length + cand.rho.length;
    for (const h of hits(cand, input.ms)) leaks.push(`login ${n}: ${h}`);
  }
  assert.deepEqual(leaks, [], `nonce reuse leaked a witness:\n${leaks.join('\n')}`);
  ok(`${N} logins, ${relations} candidate relations tried, 0 recovered ms / τ / ρ (${Date.now() - t0} ms)`);
}

console.log(`\n${passed} passed`);
