/**
 * Nonce-reuse extraction PoC — permanent regression test: it must FAIL to recover ms.
 *
 * A1 (2026-12-26): one challenge c per login, answered by two Schnorr responses that share ρ_ms:
 *   Leg A:   ŝ_ms = ρ_ms + c·ms        (mHat[0])
 *   D-link:  z_v  = ρ_v  + c·v         with D = ms·IC_ms + v·δ1, T_D = ρ_ms·IC_ms + ρ_v·δ1
 * (Leg C, with its per-repetition challenges c_i and responses z_ms,i, z_τ,i, z_ρ,i, is gone.)
 * If the wallet ever reused a nonce, the public responses would leak:
 *
 *   within a login, ρ_v = ρ_ms :         (ŝ_ms − z_v)/c = ms − v =: d,  and D + d·δ1 = ms·(IC_ms + δ1),
 *                                         a static tag of the holder (links every such login)
 *   across logins, ρ_ms reused (G-10):   (ŝ_ms,1 − ŝ_ms,2)/(c1 − c2) = ms
 *   across logins, (v, ρ_v) reused:      (z_v,1 − z_v,2)/(c1 − c2) = v,  and D − v·δ1 = ms·IC_ms (tag)
 *   across logins, Leg A's ẽ reused:     (ê1 − ê2)/(c1 − c2) = e (the signature's e: a static tag)
 *
 * The attacker below sees only serialized packages (public fields), recomputes c exactly as the
 * verifier does, and tries every relation within each login and across every pair of one holder's
 * logins. A test oracle that knows ms, e and the key then checks whether any candidate is right.
 *
 * Positive controls rebuild logins with the reuse deliberately injected (test-only adversary,
 * test/lib/adversary.cjs): the logins still VERIFY (the bug is invisible to the website), and the
 * extractor MUST recover the secret. On the real prover it MUST recover nothing.
 *
 * Build+run:
 *   npx tsc -p tsconfig.test.json && node _tbuild/test/nonce-reuse-extraction.test.js
 * Env: N (logins, default 52 = 13 holders × 4; the Leg C version ran 50, so this is not fewer).
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as gc from '../src/groth16-committed';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';
import { Q, Holder, issue, loginInput, expectation, openWallet, verifierKey, adversary } from './lib/a1-env';

const N = Number(process.env.N || 52);
const PER_HOLDER = 4;
let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

const mod = (x: bigint) => ((x % Q) + Q) % Q;
function inv(a: bigint): bigint {
  let [r0, r1] = [mod(a), Q];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  if (r0 !== 1n) throw new Error('not invertible');
  return mod(s0);
}

interface Seen { pkg: ao.AuthPackage; c: bigint }
type Cand = { rel: string; kind: 'ms' | 'v' | 'd' | 'e'; v: bigint; at: number };

/** The attacker: parses the serialized logins and recomputes c (all inputs are public). */
function observe(wires: string[], X: Holder, ctxs: ao.LoginContext[], key: gc.CommittedKey): Seen[] {
  return wires.map((w, k) => {
    const pkg = ao.parseAuthPackage(JSON.parse(w));
    return { pkg, c: ao.fiatShamirChallenge(X.issuerPk, pkg, ctxs[k], key) };
  });
}
function candidates(seen: Seen[]): Cand[] {
  const out: Cand[] = [];
  seen.forEach(({ pkg, c }, i) => {
    if (c !== 0n) out.push({ rel: `(ŝ_ms − z_v)/c in login ${i}`, kind: 'd', v: mod((pkg.legA.mHat[0] - pkg.zv) * inv(c)), at: i });
    for (let j = i + 1; j < seen.length; j++) {
      const dc = mod(c - seen[j].c);
      if (dc === 0n) continue;
      const q = seen[j].pkg;
      out.push({ rel: `(ŝ_ms,${i} − ŝ_ms,${j})/(c${i} − c${j})`, kind: 'ms', v: mod((pkg.legA.mHat[0] - q.legA.mHat[0]) * inv(dc)), at: i });
      out.push({ rel: `(z_v,${i} − z_v,${j})/(c${i} − c${j})`, kind: 'v', v: mod((pkg.zv - q.zv) * inv(dc)), at: i });
      out.push({ rel: `(ê${i} − ê${j})/(c${i} − c${j})`, kind: 'e', v: mod((pkg.legA.eHat - q.legA.eHat) * inv(dc)), at: i });
      // the other hidden attributes are static too: the same relation on their responses
      for (const k of Object.keys(pkg.legA.mHat).map(Number)) {
        if (k === 0 || q.legA.mHat[k] === undefined) continue;
        out.push({ rel: `(m̂${k},${i} − m̂${k},${j})/(c${i} − c${j}) [attribute ${k}]`, kind: 'ms', v: mod((pkg.legA.mHat[k] - q.legA.mHat[k]) * inv(dc)), at: i });
      }
    }
  });
  return out;
}
/** Oracle (knows ms, e, the hidden attributes and the key): which candidates are correct? */
function hits(cands: Cand[], seen: Seen[], X: Holder, key: gc.CommittedKey): string[] {
  const found: string[] = [];
  const tagICms = gc.mulG1(key.ICms, X.ms);
  const tagSum = gc.mulG1(key.ICms.add(key.delta1), X.ms);
  for (const x of cands) {
    const D = seen[x.at].pkg.D as unknown as gc.G1Point;
    if (x.kind === 'ms' && (x.v === X.ms || X.scalars.slice(1).includes(x.v))) found.push(`secret via ${x.rel}`);
    if (x.kind === 'v' && D.subtract(gc.mulG1(key.delta1, x.v)).equals(tagICms)) found.push(`v → ms·IC_ms via ${x.rel}`);
    if (x.kind === 'd' && D.add(gc.mulG1(key.delta1, x.v)).equals(tagSum)) found.push(`ms − v → ms·(IC_ms + δ1) via ${x.rel}`);
    if (x.kind === 'e' && x.v === X.sig.e) found.push(`e via ${x.rel}`);
  }
  return found;
}

async function main() {
  await PoseidonHash.init();
  const wallet = await openWallet();
  const key = verifierKey();
  const dh = PoseidonHash.domainHash('bank.example');
  const ser = (p: ao.AuthPackage) => JSON.stringify(ao.toWire(p));
  const verifies = async (X: Holder, p: ao.AuthPackage, i: ao.AuthProveInput) => (await ao.verifyLogin(X.issuerPk, ao.parseAuthPackage(JSON.parse(ser(p))), expectation(i), key)).ok;

  console.log('\n=== Positive controls: the extractor must catch injected nonce reuse ===');
  {
    // PC1: ρ_v = ρ_ms inside one login.
    const X = issue();
    const i1 = loginInput(X, dh, { revealedIdx: [] }), i2 = loginInput(X, PoseidonHash.domainHash('shop.example'), { revealedIdx: [] });
    const p1 = (await adversary.prove(i1, wallet, { rhoV: (rhoMs) => rhoMs })).pkg;
    const p2 = (await adversary.prove(i2, wallet, { rhoV: (rhoMs) => rhoMs })).pkg;
    assert.ok(await verifies(X, p1, i1) && await verifies(X, p2, i2), 'PC1 logins still verify (the bug is invisible to the verifier)');
    const seen = observe([ser(p1)], X, [i1.context], key);
    const h = hits(candidates(seen), seen, X, key);
    assert.ok(h.some((s) => s.startsWith('ms − v')), `PC1 should recover the tag, got ${h}`);
    const tagOf = (s: Seen) => (s.pkg.D as unknown as gc.G1Point).add(gc.mulG1(key.delta1, mod((s.pkg.legA.mHat[0] - s.pkg.zv) * inv(s.c))));
    const s2 = observe([ser(p2)], X, [i2.context], key);
    assert.ok(tagOf(seen[0]).equals(tagOf(s2[0])), 'the recovered tag links two logins at two domains');
    ok('ρ_v = ρ_ms → logins still verify; D + ((ŝ_ms − z_v)/c)·δ1 = ms·(IC_ms + δ1) recovered, the same at two domains');

    // PC2: Leg A's ρ_ms reused across two logins (two challenges answered with one nonce, G-10).
    const Y = issue();
    const rho = FieldOperations.randomScalar();
    const j1 = loginInput(Y, dh), j2 = loginInput(Y, dh);
    const q1 = (await adversary.prove(j1, wallet, { legANonceMs: rho })).pkg;
    const q2 = (await adversary.prove(j2, wallet, { legANonceMs: rho })).pkg;
    assert.ok(await verifies(Y, q1, j1) && await verifies(Y, q2, j2), 'PC2 logins still verify');
    const sq = observe([ser(q1), ser(q2)], Y, [j1.context, j2.context], key);
    const hq = hits(candidates(sq), sq, Y, key);
    assert.ok(hq.some((s) => s.startsWith('secret via (ŝ_ms')), `PC2 should recover ms, got ${hq}`);
    ok('ρ_ms reused across two logins → both verify; ms recovered from (ŝ_ms,1 − ŝ_ms,2)/(c1 − c2)');

    // PC3: (v, ρ_v) reused across two logins (a "retry" that kept the D-link randomness).
    const Z = issue();
    const v = FieldOperations.randomScalar(), rhoV = FieldOperations.randomScalar();
    const k1 = loginInput(Z, dh), k2 = loginInput(Z, dh);
    const r1 = (await adversary.prove(k1, wallet, { v, rhoV })).pkg;
    const r2 = (await adversary.prove(k2, wallet, { v, rhoV })).pkg;
    assert.ok(await verifies(Z, r1, k1) && await verifies(Z, r2, k2), 'PC3 logins still verify');
    const sr = observe([ser(r1), ser(r2)], Z, [k1.context, k2.context], key);
    const hr = hits(candidates(sr), sr, Z, key);
    assert.ok(hr.some((s) => s.startsWith('v → ms·IC_ms')), `PC3 should recover v, got ${hr}`);
    ok('(v, ρ_v) reused across two logins → both verify; v recovered, and D − v·δ1 = ms·IC_ms');
  }

  console.log(`\n=== Real prover: ${N} logins (${PER_HOLDER} per holder), every relation, must recover nothing ===`);
  {
    let relations = 0;
    const leaks: string[] = [];
    const t0 = Date.now();
    for (let g = 0; g < Math.ceil(N / PER_HOLDER); g++) {
      const X = issue();
      const wires: string[] = [], ctxs: ao.LoginContext[] = [];
      for (let k = 0; k < PER_HOLDER; k++) {
        const i = loginInput(X, k % 2 ? dh : PoseidonHash.domainHash('shop.example'), { revealedIdx: (g + k) % 2 ? [1] : [] });
        const pkg = await ao.proveAuth(i, wallet);
        assert.equal(await verifies(X, pkg, i), true, 'real package verifies');
        wires.push(ser(pkg)); ctxs.push(i.context);
      }
      const seen = observe(wires, X, ctxs, key);
      const cand = candidates(seen);
      relations += cand.length;
      for (const h of hits(cand, seen, X, key)) leaks.push(`holder ${g}: ${h}`);
    }
    assert.deepEqual(leaks, [], `nonce reuse leaked a witness:\n${leaks.join('\n')}`);
    ok(`${N} logins, ${relations} candidate relations tried, 0 recovered ms / v / ms − v / e / attributes (${Date.now() - t0} ms)`);
  }

  console.log(`\n${passed} passed`);
  process.exit(0);
}

main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
