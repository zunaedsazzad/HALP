/**
 * Phase 3 (docs/pq-migration-plan.md): src/bbs-pseudonym.ts against every BLS12-381-SHA-256 test
 * vector of draft-irtf-cfrg-bbs-per-verifier-linkability-05 (§13.1), with N = 1 and N = 10 nym
 * secrets, plus property tests: the same context gives the same pseudonym, different contexts give
 * different pseudonyms, and N is bound by the header, so a proof with another N fails.
 *
 * Vectors: test/vectors/bbs-nym-05-sha256.json, copied by hand from the draft text (see its _source
 * field). The test feeds the draft's mocked random scalars, so every printed value comes out
 * byte-exact: generators, commitments, B, signatures, nym secrets, T1, T2, Ut, domain, pseudonyms,
 * challenges (inside the proofs), proofs and add_zkp_info.
 *
 * HALP is not touched: Group 9 checks that no HALP module refers to bbs-pseudonym.ts. Group 10 checks
 * the bound of §10.1 for Phase 4: against a quantum computer, N pseudonyms of one Prover are unlinkable
 * and N + 1 are linked.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/bbs-pseudonym.test.js
 */
import { strict as assert } from 'node:assert';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { randomBytes } from '@noble/hashes/utils.js';
import * as bbs from '../src/bbs-cfrg';
import * as blind from '../src/bbs-cfrg-blind';
import * as nym from '../src/bbs-pseudonym';

const V = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../test/vectors/bbs-nym-05-sha256.json'), 'utf8'));

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

const hex = (h: string): Uint8Array => bbs.hexToBytes(h);
const toHex = (b: Uint8Array): string => bbs.bytesToHex(b);
const sc = (h: string): bigint => BigInt('0x' + h); // scalars: big-endian hex, some printed without leading zeros
const s32 = (x: bigint): string => x.toString(16).padStart(64, '0');
const pad = (h: string): string => h.padStart(64, '0');
const g1hex = (P: bbs.G1Point): string => toHex(bbs.pointToOctetsE1(P));
const msgsOf = (list: Array<[string, string]> | null | undefined): blind.BlindMessage[] =>
  (list ?? []).map(([flag, value]) => ({ flag: flag as blind.MessageFlag, value: hex(value) }));
const indexesOf = (ds: readonly blind.Disclosure[], want: blind.Disclosure): number[] =>
  ds.flatMap((d, i) => (d === want ? [i] : []));
const R = bbs.R_ORDER;
const fr = bbs.fr;
const EMPTY = new Uint8Array(0);
const NYM_BLIND_API = blind.blindGeneratorsApiId(nym.NYM_API_ID);
const nymGens = (L: number, K: number) => ({
  gens: bbs.createGenerators(L + 1, nym.NYM_API_ID),
  bgens: bbs.createGenerators(K + 1, NYM_BLIND_API),
});

const COMMIT_SEED = bbs.utf8(V.commitment.mock.seed);
const PROOF_SEED = bbs.utf8(V.proof.mock.seed);
const commitMock = bbs.mockedRandomScalars(COMMIT_SEED, V.commitment.mock.dst);
const proofMock = bbs.mockedRandomScalars(PROOF_SEED, V.proof.mock.dst);
const commitByCase = new Map<string, any>(V.commitment.cases.map((c: any) => [c.case, c]));
const sigByCase = new Map<string, any>(V.signature.cases.map((s: any) => [s.case, s]));
const sigByFile = new Map<string, any>(V.signature.cases.map((s: any) => [`${s.label}.json`, s]));
const proofByCase = new Map<string, any>(V.proof.cases.map((t: any) => [t.case, t]));

/** The commitment a signature case was made from (13.1.5.7 carries its own inputs). */
const commitmentOf = (s: any): any => (s.commitment ? commitByCase.get(s.commitment) : s);

/** Everything a proof case needs, from the signature and commitment it is based on. */
function proofContext(t: any) {
  const s = sigByFile.get(t.basedOn);
  assert.ok(s, `signature ${t.basedOn}`);
  const c = commitmentOf(s);
  const msgs = msgsOf(s.messages), bmsgs = msgsOf(c.blindMessages);
  const MD: blind.Disclosure[] = t.messageDisclosures, BMD: blind.Disclosure[] = t.blindMessageDisclosures;
  const all = [...MD, ...BMD];
  const nymSecrets: bigint[] = s.nym_secrets.map(sc);
  return {
    s, c, PK: hex(s.publicKey), SK: sc(s.secretKey), header: hex(s.header), ph: hex(t.presentationHeader),
    ctx: hex(t.context_id), sig: hex(s.signature), msgs, bmsgs, MD, BMD, all, nymSecrets, spb: sc(c.proverBlind),
    disclosedMsgs: [...indexesOf(MD, 'DISCLOSE').map((i) => msgs[i]), ...indexesOf(BMD, 'DISCLOSE').map((i) => bmsgs[i])],
    L: msgs.length, M: bmsgs.length, N: nymSecrets.length,
    // hidden: HIDE and COMMIT entries, the prover blind and the nym secrets
    U: all.filter((d) => d !== 'DISCLOSE').length + 1 + nymSecrets.length,
    Nc: all.filter((d) => d === 'COMMIT').length,
  };
}
type Ctx = ReturnType<typeof proofContext>;

const initOf = (x: Ctx, o: { ctx?: Uint8Array; rs?: bbs.RandomScalarSource } = {}) =>
  nym.proofInitWithNym(x.PK, x.sig, x.header, x.nymSecrets, o.ctx ?? x.ctx, x.msgs, x.bmsgs, x.MD, x.BMD, x.spb,
    { randomScalars: o.rs ?? proofMock });

interface VerifyOverrides {
  PK?: Uint8Array; header?: Uint8Array; ph?: Uint8Array; ctx?: Uint8Array; n?: number; ikmn?: number;
  dmsgs?: blind.BlindMessage[]; ds?: blind.Disclosure[];
}
const verifyOf = (x: Ctx, proof: Uint8Array, pseudonym: Uint8Array, o: VerifyOverrides = {}) =>
  nym.proofVerifyWithNym(o.PK ?? x.PK, proof, o.header ?? x.header, o.ph ?? x.ph, pseudonym, o.ctx ?? x.ctx,
    o.n ?? x.N, o.ikmn ?? x.L, o.dmsgs ?? x.disclosedMsgs, o.ds ?? x.all);

/** All signed scalars of a proof context: issuer messages, prover blind, blind messages, nym secrets. */
const scalarsOf = (x: Ctx): bigint[] => [
  ...blind.messagesToScalars(x.msgs, nym.NYM_API_ID), x.spb, ...blind.messagesToScalars(x.bmsgs, nym.NYM_API_ID), ...x.nymSecrets,
];

async function main() {
  console.log('\n=== Group 1: generators (§13.1.1–§13.1.3) ===');
  {
    const g = V.generators;
    assert.equal(nym.NYM_API_ID, 'BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_');
    assert.equal(g.api_id, nym.NYM_API_ID);
    assert.equal(g.P1, g1hex(bbs.P1));
    const gens = bbs.createGenerators(1 + g.H.length, nym.NYM_API_ID);
    assert.equal(g1hex(gens[0]), g.Q1);
    g.H.forEach((h: string, i: number) => assert.equal(g1hex(gens[i + 1]), h, `H_${i + 1}`));
    ok('P1, Q_1 and H_1..H_10 for api_id = ciphersuite_id || "H2G_HM2S_PSEUDONYM_"');

    const b = V.blindGenerators;
    assert.equal(b.api_id, 'BLIND_' + nym.NYM_API_ID);
    assert.equal(toHex(NYM_BLIND_API), toHex(bbs.utf8(b.api_id)));
    const bg = bbs.createGenerators(1 + b.J.length, NYM_BLIND_API);
    assert.equal(g1hex(bg[0]), b.Q2);
    b.J.forEach((h: string, i: number) => assert.equal(g1hex(bg[i + 1]), h, `J_${i + 1}`));
    ok('Q_2 and J_1..J_6 for "BLIND_" || api_id (the draft prints Q_2 as "Q1")');

    const y = V.comDisGenerators;
    assert.equal(y.api_id, 'COM_DIS_' + nym.NYM_API_ID);
    const [Y0, Y1] = blind.comDisGenerators(nym.NYM_API_ID);
    assert.deepEqual([g1hex(Y0), g1hex(Y1)], [y.Y0, y.Y1]);
    ok('Y_0 and Y_1 for "COM_DIS_" || api_id');
  }

  console.log('\n=== Group 2: commitments with nym (§13.1.4) ===');
  for (const t of V.commitment.cases) {
    const msgs = msgsOf(t.blindMessages), nyms: bigint[] = t.proverNyms.map(sc);
    const K = msgs.length + nyms.length;
    const rs = bbs.seededRandomScalars(COMMIT_SEED, V.commitment.mock.dst, K + 2);
    assert.equal(rs[0], sc(t.proverBlind), 'prover blind');
    assert.equal(rs[1], sc(t.s_tilde), 's~');
    assert.equal(t.m_tildes.length, K);
    t.m_tildes.forEach((m: string, i: number) => assert.equal(rs[2 + i], sc(m), `m~_${i + 1}`));
    const res = nym.commitWithNym(msgs, nyms, { randomScalars: commitMock });
    assert.equal(toHex(res.commitmentWithProof), t.commitmentWithProof, 'commitment_with_proof');
    assert.equal(res.secretProverBlind, sc(t.proverBlind));
    assert.equal(res.commitmentWithProof.length, 112 + 32 * K);
    const bg = bbs.createGenerators(K + 1, NYM_BLIND_API);
    const C = blind.deserializeAndValidateCommit(res.commitmentWithProof, bg, nym.NYM_API_ID);
    const scalars = [...blind.messagesToScalars(msgs, nym.NYM_API_ID), ...nyms];
    assert.ok(C.equals(bbs.msmPublic([...bg.slice(1), bg[0]], [...scalars, res.secretProverBlind])), 'C opens');
    // Domain separation: the same bytes are not a commitment of the Blind Interface.
    assert.throws(() => blind.deserializeAndValidateCommit(res.commitmentWithProof,
      bbs.createGenerators(K + 1, blind.blindGeneratorsApiId()), blind.BLIND_API_ID), /does not verify/);
    ok(`commitment ${t.case} (M=${msgs.length}, N=${nyms.length}, ${res.commitmentWithProof.length} B): byte-exact; prover blind, ` +
      's~ and m~ match; it validates and C = Σ J_i·scalar_i + Q_2·blind; it is not valid under the Blind api_id');
  }
  {
    const s = sigByCase.get('13.1.5.7');
    const res = nym.commitWithNym(msgsOf(s.blindMessages), s.proverNyms.map(sc), { randomScalars: commitMock });
    assert.equal(toHex(res.commitmentWithProof), s.commitmentWithProof);
    assert.equal(res.secretProverBlind, sc(s.proverBlind));
    ok('the commitment printed with signature 13.1.5.7 (RAW and HASH blind messages) is byte-exact too');
  }
  {
    assert.throws(() => nym.commitWithNym([], []), /at least 1/);
    assert.throws(() => nym.commitWithNym([], [R]), bbs.BbsError);
    assert.throws(() => nym.commitWithNym([], [-1n]), bbs.BbsError);
    ok('CommitWithNym refuses an empty nym vector and nyms outside 0..r-1');
  }

  console.log('\n=== Group 3: signatures with nym (§13.1.5) ===');
  for (const s of V.signature.cases) {
    const c = commitmentOf(s);
    const SK = sc(s.secretKey), PK = hex(s.publicKey), header = hex(s.header), E = sc(s.signer_nym_entropy);
    const msgs = msgsOf(s.messages), bmsgs = msgsOf(c.blindMessages), proverNyms: bigint[] = c.proverNyms.map(sc);
    const cwp = hex(c.commitmentWithProof), spb = sc(c.proverBlind);
    const L = msgs.length, N = proverNyms.length, K = bmsgs.length + N;
    const { gens, bgens } = nymGens(L, K);
    const H2 = nym.combinedHeader(header, N);
    assert.equal(toHex(H2), toHex(header) + s32(BigInt(N)).slice(-16), 'header || I2OSP(N, 8)');
    assert.equal(bbs.calculateDomain(PK, [...gens, ...bgens], H2, nym.NYM_API_ID), sc(s.domain), 'domain');
    const C = blind.deserializeAndValidateCommit(cwp, bgens, nym.NYM_API_ID);
    const scalars = blind.messagesToScalars(msgs, nym.NYM_API_ID);
    const B = nym.bCalculateWithNym(PK, gens, bgens, C, scalars, header, N, E);
    assert.equal(g1hex(B), s.B, 'B, with the signer entropy on the J of the last prover nym');
    // §7.1.2 as written: K + 2 blind generators and the entropy on the extra one. Blind BBS refuses
    // that count, and the B it gives is not the printed one (nor is B without the entropy).
    const literal = bbs.createGenerators(K + 2, NYM_BLIND_API);
    assert.throws(() => blind.deserializeAndValidateCommit(cwp, literal, nym.NYM_API_ID), /does not match/);
    const B0 = blind.bCalculate(PK, gens, bgens, C, scalars, H2, nym.NYM_API_ID);
    assert.notEqual(g1hex(B0.add(bbs.mulG1(literal[K + 1], E))), s.B, 'the literal generator count');
    assert.notEqual(g1hex(B0), s.B, 'B without the entropy');

    const sig = nym.blindSignWithNym(SK, PK, cwp, N, E, header, msgs);
    assert.equal(toHex(sig), s.signature, 'signature');
    const ns = nym.verifyFinalizeWithNym(PK, sig, header, msgs, bmsgs, proverNyms, E, spb);
    assert.deepEqual(ns.map(s32), s.nym_secrets.map(pad), 'nym_secrets');
    assert.equal(ns[N - 1], fr.add(proverNyms[N - 1], E));
    assert.deepEqual(ns.slice(0, N - 1), proverNyms.slice(0, N - 1));
    const vf = (o: { header?: Uint8Array; nyms?: bigint[]; E?: bigint; spb?: bigint }) => () =>
      nym.verifyFinalizeWithNym(PK, sig, o.header ?? header, msgs, bmsgs, o.nyms ?? proverNyms, o.E ?? E, o.spb ?? spb);
    assert.throws(vf({ E: (E + 1n) % R }), /does not verify/, 'another entropy');
    assert.throws(vf({ E: 0n }), /does not verify/, 'no entropy');
    assert.throws(vf({ spb: (spb + 1n) % R }), /does not verify/, 'another prover blind');
    assert.throws(vf({ header: EMPTY }), /does not verify/, 'another header');
    assert.throws(vf({ nyms: [...proverNyms.slice(0, N - 1), (proverNyms[N - 1] + 1n) % R] }), /does not verify/, 'another nym');
    if (N > 1) assert.throws(vf({ nyms: [...proverNyms.slice(1), proverNyms[0]] }), /does not verify/, 'nyms reordered');
    // The same scalars and header under the Blind api_id do not verify (domain separation).
    assert.equal(blind.verifyBlindSign(PK, sig, H2, msgs, [...bmsgs, ...ns.map(blind.rawScalar)], spb), false);
    ok(`signature ${s.case} (${s.label}: L=${L}, M=${bmsgs.length}, N=${N}): domain under header || I2OSP(N, 8), B and the ` +
      'signature byte-exact; VerifyFinalizeWithNym returns the printed nym_secrets (last = prover nym + entropy) and refuses ' +
      'another entropy, blind, header or nym');
  }
  {
    const s = sigByCase.get('13.1.5.4'); // commitment 13.1.4.2: 5 blind messages, then 1 prover nym
    const c = commitmentOf(s);
    const SK = sc(s.secretKey), PK = hex(s.publicKey), header = hex(s.header), E = sc(s.signer_nym_entropy);
    const cwp = hex(c.commitmentWithProof), msgs = msgsOf(s.messages);
    const sign = (o: { cwp?: Uint8Array; n?: number; E?: bigint }) => () =>
      nym.blindSignWithNym(SK, PK, o.cwp ?? cwp, o.n ?? 1, o.E ?? E, header, msgs);
    assert.equal(toHex(sign({})()), s.signature);
    assert.throws(sign({ cwp: EMPTY }), /no commitment/);
    assert.throws(sign({ n: 0 }), /at least 1/);
    assert.throws(sign({ n: 1.5 }), /at least 1/);
    assert.throws(sign({ n: 7 }), /exceeds the number of committed scalars/);
    assert.throws(sign({ E: 0n }), /1\.\.r-1/);
    assert.throws(sign({ E: R }), /1\.\.r-1/);
    assert.throws(sign({ cwp: cwp.subarray(0, cwp.length - 1) }), /112 \+ 32·M/);
    let variants = 0;
    for (let i = 0; i < cwp.length; i++) {
      const bad = cwp.slice();
      bad[i] ^= 0x01;
      assert.throws(sign({ cwp: bad }), bbs.BbsError, `byte ${i}`);
      variants++;
    }
    ok(`BlindSignWithNym refuses no commitment, N = 0 or not an integer, N above the committed count, entropy 0 or r, ` +
      `a wrong length and any one-bit change of the commitment (${variants} variants)`);
  }
  {
    // N is part of what the Signer signs (§11.2). Signing the same commitment with N = 2 makes the
    // last blind message a nym secret: that signature finalizes only with N = 2, the printed one only with N = 1.
    const s = sigByCase.get('13.1.5.4');
    const c = commitmentOf(s);
    const SK = sc(s.secretKey), PK = hex(s.publicKey), header = hex(s.header), E = sc(s.signer_nym_entropy);
    const msgs = msgsOf(s.messages), bmsgs = msgsOf(c.blindMessages), pn: bigint[] = c.proverNyms.map(sc), spb = sc(c.proverBlind);
    const sig2 = nym.blindSignWithNym(SK, PK, hex(c.commitmentWithProof), 2, E, header, msgs);
    assert.notEqual(toHex(sig2), s.signature);
    const last = blind.messagesToScalars([bmsgs[4]], nym.NYM_API_ID)[0];
    const asTwo = (sig: Uint8Array) => () => nym.verifyFinalizeWithNym(PK, sig, header, msgs, bmsgs.slice(0, 4), [last, pn[0]], E, spb);
    const asOne = (sig: Uint8Array) => () => nym.verifyFinalizeWithNym(PK, sig, header, msgs, bmsgs, pn, E, spb);
    assert.deepEqual(asTwo(sig2)(), [last, fr.add(pn[0], E)]);
    assert.throws(asOne(sig2), /does not verify/);
    assert.throws(asTwo(hex(s.signature)), /does not verify/);
    assert.deepEqual(asOne(hex(s.signature))(), s.nym_secrets.map(sc));
    ok('the same commitment signed with N = 1 and N = 2 gives two signatures, each valid only for its own N');
  }

  console.log('\n=== Group 4: proofs with a pseudonym (§13.1.6) ===');
  for (const t of V.proof.cases) {
    const x = proofContext(t);
    const proof = hex(t.proof);
    assert.equal(Number(t.L), x.L);
    assert.equal(Number(bbs.os2ip(proof.subarray(0, 8))), 272 + 32 * x.U, 'length prefix');
    assert.equal(proof.length, 8 + 272 + 32 * x.U + 80 * x.Nc);
    const rs = bbs.seededRandomScalars(PROOF_SEED, V.proof.mock.dst, 5 + x.U + 2 * x.Nc);

    const state = initOf(x);
    const I = state.blind.bbs.init;
    assert.deepEqual([g1hex(I.T1), g1hex(I.T2), g1hex(state.nym.U), s32(I.domain)], [t.T1, t.T2, t.Ut, pad(t.domain)], 'T1, T2, Ut, domain');
    assert.equal(g1hex(state.nym.pseudonym), t.pseudonym, 'pseudonym');
    // The nym secrets are the last N signed scalars; their m~ (the last N of the m~ block) blind Ut.
    const total = x.L + 1 + x.M + x.N;
    for (let i = 0; i < x.N; i++) assert.equal(state.blind.bbs.mTilde.get(total - x.N + i), rs[5 + x.U - x.N + i], `m~ of nym ${i}`);
    const c = nym.proofChallengeWithNym(state, x.ph);
    const cEnd = 8 + 272 + 32 * x.U;
    assert.equal(s32(c), toHex(proof.subarray(cEnd - 32, cEnd)), 'challenge');
    const res = nym.coreProofFinalizeWithNym(state, c);
    assert.equal(toHex(res.proof), t.proof, 'proof (split API)');
    assert.equal(toHex(res.pseudonym), t.pseudonym);
    const one = nym.proofGenWithNym(x.PK, x.sig, x.header, x.ph, x.nymSecrets, x.ctx, x.msgs, x.bmsgs, x.MD, x.BMD, x.spb,
      { randomScalars: proofMock });
    assert.equal(toHex(one.proof), t.proof, 'proof (ProofGenWithNym)');
    assert.equal(verifyOf(x, proof, hex(t.pseudonym)), true, 'verifies');
    if (x.Nc) {
      assert.deepEqual(res.addZkpInfo.committedMessageScalars.map(s32), t.committed_message_scalars.map(pad));
      assert.deepEqual(res.addZkpInfo.commitmentRands.map(s32), t.commitment_rands.map(pad));
      assert.deepEqual(res.addZkpInfo.commitmentRands, rs.slice(5 + x.U, 5 + x.U + x.Nc));
    } else {
      assert.equal(t.committed_message_scalars, undefined);
    }
    ok(`proof ${t.case} (${t.basedOn.replace('.json', '')}, N=${x.N}, U=${x.U}, committed=${x.Nc}, ${proof.length} B): T1, T2, Ut, ` +
      `domain, pseudonym, challenge and proof byte-exact (split API and ProofGenWithNym)${x.Nc ? ', add_zkp_info too' : ''}; it verifies`);
  }

  const X1 = proofContext(proofByCase.get('13.1.6.10')); // N = 1, 4 committed
  const X10 = proofContext(proofByCase.get('13.1.6.16')); // N = 10, 4 committed
  const ctxB = bbs.utf8('another verifier');

  console.log('\n=== Group 5: same context, same pseudonym; another context, another pseudonym ===');
  {
    const ctx = hex(V.proof.cases[0].context_id);
    const byNyms = new Map<string, Set<string>>();
    for (const t of V.proof.cases) {
      assert.equal(t.context_id, V.proof.cases[0].context_id);
      const key = sigByFile.get(t.basedOn).nym_secrets.join(',');
      if (!byNyms.has(key)) byNyms.set(key, new Set());
      (byNyms.get(key) as Set<string>).add(t.pseudonym);
    }
    assert.equal(byNyms.size, 2);
    for (const [key, ps] of byNyms) {
      assert.equal(ps.size, 1, 'one pseudonym per nym vector and context');
      const ns = key.split(',').map(sc);
      assert.equal(g1hex(nym.calculatePseudonym(ctx, ns)), [...ps][0], 'CalculatePseudonym');
      // The vectors pin §8.3's DSTs: with another api_id the pseudonym differs.
      assert.notEqual(g1hex(nym.calculatePseudonym(ctx, ns, bbs.API_ID)), [...ps][0]);
      assert.notEqual(g1hex(nym.calculatePseudonym(ctx, ns, blind.BLIND_API_ID)), [...ps][0]);
    }
    ok('the 16 printed proofs share one context: the 11 over signatures 004 and 007 (the same N = 1 nym secret) print one ' +
      'pseudonym, the 5 over signature 006 (N = 10) another; CalculatePseudonym gives both, and only with the §8.3 DSTs');
  }
  {
    for (const x of [X1, X10]) {
      const fresh = (ctx: Uint8Array) =>
        nym.proofGenWithNym(x.PK, x.sig, x.header, x.ph, x.nymSecrets, ctx, x.msgs, x.bmsgs, x.MD, x.BMD, x.spb);
      const a1 = fresh(x.ctx), a2 = fresh(x.ctx), b1 = fresh(ctxB);
      assert.equal(toHex(a1.pseudonym), toHex(a2.pseudonym), 'same context, same pseudonym');
      assert.notEqual(toHex(a1.proof), toHex(a2.proof), 'fresh proof bytes');
      assert.notEqual(toHex(a1.pseudonym), toHex(b1.pseudonym), 'another context, another pseudonym');
      assert.equal(toHex(b1.pseudonym), g1hex(nym.calculatePseudonym(ctxB, x.nymSecrets)));
      assert.equal(verifyOf(x, a1.proof, a1.pseudonym), true);
      assert.equal(verifyOf(x, a2.proof, a2.pseudonym), true);
      assert.equal(verifyOf(x, b1.proof, b1.pseudonym, { ctx: ctxB }), true);
      // A proof answers for its own context and pseudonym only.
      assert.equal(verifyOf(x, a1.proof, a1.pseudonym, { ctx: ctxB }), false, 'A proof and pseudonym under B');
      assert.equal(verifyOf(x, a1.proof, b1.pseudonym, { ctx: ctxB }), false, 'A proof, B pseudonym, under B');
      assert.equal(verifyOf(x, a1.proof, b1.pseudonym), false, 'A proof, B pseudonym, under A');
      assert.equal(verifyOf(x, b1.proof, a1.pseudonym), false, 'B proof, A pseudonym, under A');
    }
    // Two credentials (different nym secrets), same context: different pseudonyms that do not mix.
    const p1 = nym.proofGenWithNym(X1.PK, X1.sig, X1.header, X1.ph, X1.nymSecrets, X1.ctx, X1.msgs, X1.bmsgs, X1.MD, X1.BMD, X1.spb);
    const p10 = nym.proofGenWithNym(X10.PK, X10.sig, X10.header, X10.ph, X10.nymSecrets, X10.ctx, X10.msgs, X10.bmsgs, X10.MD, X10.BMD, X10.spb);
    assert.notEqual(toHex(p1.pseudonym), toHex(p10.pseudonym));
    assert.equal(verifyOf(X1, p1.proof, p10.pseudonym), false);
    assert.equal(verifyOf(X10, p10.proof, p1.pseudonym), false);
    // context_id is REQUIRED; an empty one is refused rather than shared by everyone.
    assert.throws(() => nym.calculatePseudonym(EMPTY, X1.nymSecrets), /context_id/);
    assert.throws(() => initOf(X1, { ctx: EMPTY }), /context_id/);
    ok('fresh proofs (N = 1 and N = 10): the same context gives the same pseudonym with fresh proof bytes; another ' +
      'context or credential gives another pseudonym; a proof verifies only with its own context and pseudonym');
  }

  console.log('\n=== Group 6: N is bound by the header (§11.2) ===');
  {
    // Signature 006 has N = 10 nym secrets. A Prover that could claim N' < 10 would hide the other
    // secrets as ordinary messages and get a second pseudonym per context (a Sybil). Every step signs
    // and proves under header || I2OSP(N, 8), so the claim fails.
    const t = { ...proofByCase.get('13.1.6.15'), blindMessageDisclosures: ['DISCLOSE', 'HIDE', 'DISCLOSE', 'HIDE', 'HIDE'] };
    const x = proofContext(t);
    const { gens, bgens } = nymGens(x.L, x.M + x.N);
    const generators = [...gens, ...bgens];
    const scalars = scalarsOf(x);
    const disclosed = [...indexesOf(x.MD, 'DISCLOSE'), ...indexesOf(x.BMD, 'DISCLOSE').map((i) => blind.blindMessageIndex(x.L, i))];
    const claim = (sig: Uint8Array, n: number) =>
      nym.coreProofGenWithNym(x.PK, sig, generators, x.header, x.ph, x.ctx, scalars, disclosed, [], n);
    const extra = (k: number): blind.Disclosure[] => [...x.all, ...new Array<blind.Disclosure>(k).fill('HIDE')];

    const honest = claim(x.sig, 10);
    assert.equal(verifyOf(x, honest.proof, honest.pseudonym), true);
    assert.equal(toHex(honest.pseudonym), g1hex(nym.calculatePseudonym(x.ctx, x.nymSecrets)));
    for (const n of [1, 5, 9]) {
      const forged = claim(x.sig, n);
      assert.equal(toHex(forged.pseudonym), g1hex(nym.calculatePseudonym(x.ctx, x.nymSecrets.slice(10 - n))));
      assert.notEqual(toHex(forged.pseudonym), toHex(honest.pseudonym), 'a second pseudonym for the same context');
      assert.equal(verifyOf(x, forged.proof, forged.pseudonym, { n, ds: extra(10 - n) }), false, `claimed N = ${n}`);
      assert.equal(verifyOf(x, forged.proof, forged.pseudonym), false, `claimed N = ${n}, read as 10`);
    }
    // The honest proof read with another N fails as well.
    assert.equal(verifyOf(x, honest.proof, honest.pseudonym, { n: 9, ds: extra(1) }), false, 'read as N = 9');
    assert.equal(verifyOf(x, honest.proof, honest.pseudonym, { n: 11, ds: x.all.slice(0, -1) }), false, 'read as N = 11');

    // Control: the Signer signs the same commitment, hence the same scalars, with N = 1 in the header.
    // Then the 1-nym proof verifies: the only thing that rejected it above is the N in the signed header.
    const sigN1 = nym.blindSignWithNym(x.SK, x.PK, hex(x.c.commitmentWithProof), 1, sc(x.s.signer_nym_entropy), x.header, x.msgs);
    assert.notEqual(toHex(sigN1), toHex(x.sig));
    assert.ok(bbs.coreVerify(x.PK, sigN1, generators, nym.combinedHeader(x.header, 1), scalars, nym.NYM_API_ID), 'same scalars');
    const allowed = claim(sigN1, 1);
    assert.equal(verifyOf(x, allowed.proof, allowed.pseudonym, { n: 1, ds: extra(9) }), true);
    assert.equal(verifyOf(x, allowed.proof, allowed.pseudonym), false, 'read as N = 10');
    ok('from a 10-nym signature, proofs claiming N = 1, 5 or 9 (a second pseudonym per context) fail, as does the ' +
      'honest proof read with N = 9 or 11; signed with N = 1 in the header, the same scalars give a valid 1-nym proof');
  }

  console.log('\n=== Group 7: ProofVerifyWithNym rejects any change to the proof, the pseudonym or the context ===');
  const P10 = hex(proofByCase.get('13.1.6.16').proof);
  const NYM10 = hex(proofByCase.get('13.1.6.16').pseudonym);
  {
    assert.equal(verifyOf(X10, P10, NYM10), true);
    const pointStarts = new Set<number>([8, 56, 104]);
    const cStart = 8 + 272 + 32 * X10.U;
    for (let k = 0; k < X10.Nc; k++) pointStarts.add(cStart + 48 * k);
    let variants = 0;
    for (let i = 0; i < P10.length; i++) {
      for (const m of pointStarts.has(i) ? [0x01, 0x20, 0x40, 0x80] : [0x01]) {
        const bad = P10.slice();
        bad[i] ^= m;
        assert.equal(verifyOf(X10, bad, NYM10), false, `byte ${i} ^ 0x${m.toString(16)}`);
        variants++;
      }
    }
    ok(`changing any one of the ${P10.length} bytes of proof 13.1.6.16 (N = 10) is rejected (${variants} variants, ` +
      `incl. the flag bits of all ${pointStarts.size} points)`);
  }
  {
    let variants = 0;
    for (let i = 0; i < NYM10.length; i++) {
      for (const m of i === 0 ? [0x01, 0x20, 0x40, 0x80] : [0x01]) {
        const bad = NYM10.slice();
        bad[i] ^= m;
        assert.equal(verifyOf(X10, P10, bad), false, `pseudonym byte ${i} ^ 0x${m.toString(16)}`);
        variants++;
      }
    }
    const identity = new Uint8Array(48);
    identity[0] = 0xc0;
    const P = nym.octetsToPseudonym(NYM10);
    for (const [what, b] of [
      ['the identity', identity],
      ['BP1', bbs.pointToOctetsE1(bbs.G1.BASE)],
      ['P1', bbs.pointToOctetsE1(bbs.P1)],
      ['−pseudonym', bbs.pointToOctetsE1(P.negate())],
      ['2·pseudonym', bbs.pointToOctetsE1(P.double())],
      ['47 octets', NYM10.subarray(0, 47)],
      ['49 octets', bbs.concatBytes(NYM10, new Uint8Array(1))],
      ['uncompressed', P.toBytes(false)],
      ['empty', EMPTY],
    ] as Array<[string, Uint8Array]>) {
      assert.equal(verifyOf(X10, P10, b), false, what);
    }
    assert.throws(() => nym.octetsToPseudonym(identity), /identity/);
    assert.throws(() => nym.octetsToPseudonym(bbs.pointToOctetsE1(bbs.G1.BASE)), /BP1/);
    ok(`any change to the pseudonym is rejected (${variants} one-bit variants), as are the identity, BP1, P1, its negation ` +
      'or double, and wrong lengths or encodings');
  }
  {
    const swap = (i: number, d: blind.Disclosure) => X10.all.map((v, k) => (k === i ? d : v));
    const firstCommit = X10.all.indexOf('COMMIT'), firstHide = X10.all.indexOf('HIDE'), firstDisclose = X10.all.indexOf('DISCLOSE');
    const v = (o: VerifyOverrides) => verifyOf(X10, P10, NYM10, o);
    assert.equal(v({ ctx: ctxB }), false, 'another context');
    assert.equal(v({ ctx: bbs.concatBytes(X10.ctx, new Uint8Array(1)) }), false, 'context + one octet');
    assert.equal(v({ ctx: EMPTY }), false, 'empty context');
    assert.equal(v({ ph: EMPTY }), false);
    assert.equal(v({ header: EMPTY }), false);
    assert.equal(v({ PK: X10.PK.map((b, i) => (i === 95 ? b ^ 1 : b)) }), false);
    assert.equal(v({ ikmn: X10.L - 1 }), false);
    assert.equal(v({ ikmn: X10.L + 1 }), false);
    assert.equal(v({ ikmn: -1 }), false);
    assert.equal(v({ ds: swap(firstCommit, 'HIDE') }), false, 'COMMIT read as HIDE');
    assert.equal(v({ ds: swap(firstHide, 'COMMIT') }), false, 'HIDE read as COMMIT');
    assert.equal(v({ ds: swap(firstDisclose, 'HIDE') }), false, 'DISCLOSE read as HIDE');
    assert.equal(v({ ds: swap(firstHide, 'BOGUS' as blind.Disclosure) }), false, 'unknown value');
    assert.equal(v({ ds: new Array(X10.all.length) }), false, 'a map with holes');
    assert.equal(v({ dmsgs: [X10.disclosedMsgs[1], X10.disclosedMsgs[0], ...X10.disclosedMsgs.slice(2)] }), false);
    assert.equal(v({ dmsgs: X10.disclosedMsgs.slice(1) }), false);
    for (const n of [0, -1, 1.5, 9, 11, 2 ** 53]) assert.equal(v({ n }), false, `length_nym_vector ${n}`);
    assert.equal(verifyOf(X10, P10.subarray(0, P10.length - 1), NYM10), false);
    assert.equal(verifyOf(X10, P10.subarray(0, P10.length - 80), NYM10), false, 'one commitment fewer');
    assert.equal(verifyOf(X10, bbs.concatBytes(P10, new Uint8Array(1)), NYM10), false);
    assert.equal(verifyOf(X10, P10.subarray(0, 7), NYM10), false);
    assert.equal(verifyOf(X10, EMPTY, NYM10), false);
    const hugePrefix = P10.slice();
    hugePrefix.fill(0xff, 0, 8);
    assert.equal(verifyOf(X10, hugePrefix, NYM10), false, 'length prefix 2^64 − 1');
    ok('another context, ph, header, PK, issuer message count, disclosure map, disclosed message or length_nym_vector ' +
      'is rejected, as are truncated, extended and empty proofs');
  }

  console.log('\n=== Group 8: nym secrets stay hidden; single-use proof state (G-10) ===');
  {
    const x = X10;
    const { gens, bgens } = nymGens(x.L, x.M + x.N);
    const generators = [...gens, ...bgens];
    const scalars = scalarsOf(x);
    const total = scalars.length;
    const sig = bbs.octetsToSignature(x.sig);
    const init = (d: number[], c: number[], n = x.N) => () =>
      nym.coreProofInitWithNym(x.PK, sig, generators, x.header, x.ctx, scalars, d, c, n);
    assert.throws(init([total - 1], []), /nym secret would be disclosed or committed/);
    assert.throws(init([total - x.N], []), /nym secret would be disclosed or committed/);
    assert.throws(init([], [total - x.N]), /nym secret would be disclosed or committed/);
    assert.throws(init([0], [0]), /both disclosed and committed/);
    assert.throws(init([1, 0], []), /strictly ascending/);
    assert.throws(init([], [], 0), /at least 1/);
    assert.throws(init([], [], total + 1), /more nym secrets/);
    assert.doesNotThrow(init([0, total - x.N - 1], [1]));
    // The Verifier applies the same rule to its indexes.
    const honest = nym.coreProofGenWithNym(x.PK, x.sig, generators, x.header, x.ph, x.ctx, scalars, [0], [], x.N);
    const coreVerify = (d: number[], dm: bigint[], n = x.N) =>
      nym.coreProofVerifyWithNym(x.PK, honest.proof, honest.pseudonym, x.ctx, n, generators, x.header, x.ph, dm, d, []);
    assert.equal(coreVerify([0], [scalars[0]]), true);
    assert.equal(coreVerify([0, total - 1], [scalars[0], scalars[total - 1]]), false, 'a nym secret claimed as disclosed');
    assert.equal(coreVerify([0], [scalars[0]], total), false, 'length_nym_vector above U');
    // The interface has no way to name a nym secret: disclosure lists cover issuer and blind messages only.
    assert.throws(() => nym.proofInitWithNym(x.PK, x.sig, x.header, x.nymSecrets, x.ctx, x.msgs, x.bmsgs,
      [...x.MD, 'DISCLOSE'], x.BMD, x.spb), /one issuer disclosure/);
    assert.throws(() => nym.proofInitWithNym(x.PK, x.sig, x.header, [], x.ctx, x.msgs, x.bmsgs, x.MD, x.BMD, x.spb), /at least 1/);
    ok('the Prover cannot disclose or commit a nym secret, a Verifier call that names one as disclosed fails, and N must be in 1..U');
  }
  {
    // Why the state must be single use: two answers from the same random scalars reveal the nym
    // secrets (m^ − m^' = (c − c')·nym), hence the Prover's pseudonym in every context.
    const x = X10;
    const pA = blind.octetsToProof(nym.coreProofFinalizeWithNym(initOf(x), 5n).proof, x.Nc).bbsProof;
    const pB = blind.octetsToProof(nym.coreProofFinalizeWithNym(initOf(x), 7n).proof, x.Nc).bbsProof;
    const k = pA.mHat.length - 1;
    const leaked = fr.mul(fr.sub(pA.mHat[k], pB.mHat[k]), fr.inv(fr.sub(5n, 7n)));
    assert.equal(leaked, x.nymSecrets[x.N - 1]);
    assert.equal(g1hex(nym.calculatePseudonym(ctxB, [...x.nymSecrets.slice(0, -1), leaked])), g1hex(nym.calculatePseudonym(ctxB, x.nymSecrets)));

    const state = initOf(x, { rs: bbs.calculateRandomScalars });
    const c = nym.proofChallengeWithNym(state, x.ph);
    const res = nym.coreProofFinalizeWithNym(state, c);
    assert.equal(verifyOf(x, res.proof, res.pseudonym), true);
    assert.throws(() => nym.coreProofFinalizeWithNym(state, c), /already finished.*G-10/);
    assert.throws(() => nym.coreProofFinalizeWithNym(state, c === 1n ? 2n : c - 1n), /already finished.*G-10/);
    assert.ok(state.blind.finished && state.blind.bbs.finished);
    assert.ok([...state.blind.bbs.mTilde.values()].every((v) => v === 0n), 'every m~ zeroed, the nym secrets\' included');
    ok('a second finalize throws (G-10), since two answers would reveal the nym secrets; the state\'s m~ are zeroed');
  }

  console.log('\n=== Group 9: a fresh issuance round trip; HALP untouched ===');
  {
    const SK = bbs.keyGen(randomBytes(32));
    const PK = bbs.skToPk(SK);
    const header = bbs.utf8('nym-issuance-test');
    const issuerMsgs = [blind.hashed(bbs.utf8('attr-a')), blind.raw(bbs.i2osp(42n, 8))];
    const blindMsgs = [blind.hashed(bbs.utf8('prover-attr'))];
    const proverNyms = bbs.calculateRandomScalars(3);
    const { commitmentWithProof, secretProverBlind } = nym.commitWithNym(blindMsgs, proverNyms);
    assert.equal(commitmentWithProof.length, 112 + 32 * 4);
    const E = 1n + (bbs.calculateRandomScalars(1)[0] % (R - 1n)); // fresh and non-zero (§11.1)
    const sig = nym.blindSignWithNym(SK, PK, commitmentWithProof, 3, E, header, issuerMsgs);
    const ns = nym.verifyFinalizeWithNym(PK, sig, header, issuerMsgs, blindMsgs, proverNyms, E, secretProverBlind);
    assert.equal(ns[2], fr.add(proverNyms[2], E));
    const ph = bbs.utf8('presentation');
    const ctxA = bbs.utf8('verifier-A');
    const gen = (ctx: Uint8Array) =>
      nym.proofGenWithNym(PK, sig, header, ph, ns, ctx, issuerMsgs, blindMsgs, ['DISCLOSE', 'HIDE'], ['HIDE'], secretProverBlind);
    const vfy = (p: nym.NymProofResult, ctx: Uint8Array, n = 3) =>
      nym.proofVerifyWithNym(PK, p.proof, header, ph, p.pseudonym, ctx, n, 2, [issuerMsgs[0]], ['DISCLOSE', 'HIDE', 'HIDE']);
    const a1 = gen(ctxA), a2 = gen(ctxA), b1 = gen(ctxB);
    assert.equal(vfy(a1, ctxA), true);
    assert.equal(vfy(a2, ctxA), true);
    assert.equal(vfy(b1, ctxB), true);
    assert.equal(vfy(a1, ctxB), false);
    assert.equal(toHex(a1.pseudonym), toHex(a2.pseudonym));
    assert.notEqual(toHex(a1.pseudonym), toHex(b1.pseudonym));
    // Without the prover nyms the Signer, who knows E, gets another pseudonym.
    assert.notEqual(toHex(a1.pseudonym), g1hex(nym.calculatePseudonym(ctxA, [0n, 0n, E])));
    // Sizes for Phase 4: a 48-octet pseudonym; the proof hides U = 1 + 1 + 1 + 3 = 6 scalars.
    assert.equal(a1.pseudonym.length, 48);
    assert.equal(a1.proof.length, 8 + 272 + 32 * 6);
    ok('fresh keys, N = 3: CommitWithNym → BlindSignWithNym → VerifyFinalizeWithNym → proofs for two contexts; ' +
      'they verify for their own context only, with one pseudonym per context (48 B; proof 472 B)');
  }
  {
    const srcDir = path.resolve(__dirname, '../../src');
    const own = fs.readFileSync(path.join(srcDir, 'bbs-pseudonym.ts'), 'utf8');
    const imports = [...own.matchAll(/from '([^']+)'/g)].map((m) => m[1]);
    assert.deepEqual([...new Set(imports)].sort(), ['./bbs-cfrg', './bbs-cfrg-blind']);
    const others = fs.readdirSync(srcDir).filter((f) => f.endsWith('.ts') && f !== 'bbs-pseudonym.ts');
    assert.ok(others.includes('index.ts') && others.includes('poseidon-hash.ts'));
    for (const f of others) assert.ok(!fs.readFileSync(path.join(srcDir, f), 'utf8').includes('bbs-pseudonym'), `${f} refers to bbs-pseudonym`);
    ok(`HALP untouched: bbs-pseudonym.ts imports only bbs-cfrg and bbs-cfrg-blind, and none of the other ${others.length} ` +
      'src modules (index.ts included) refers to it');
  }

  console.log('\n=== Group 10: against a quantum computer, N pseudonyms are unlinkable and N + 1 are not (§10.1) ===');
  {
    // A CRQC turns each pseudonym P_j = OP_j · f(z_j), f(z) = Σ nym_i·z^i, into its discrete log
    // y_j = f(z_j). The test stands in for it with the known exponents. Pooling pseudonyms from k
    // contexts gives k values of a polynomial of degree N − 1 with uniform coefficients: for k ≤ N they
    // are uniform (the Vandermonde map is a bijection), so they look exactly like k unrelated Provers;
    // for k = N + 1 the first N fix the polynomial and predict the last.
    const api = bbs.utf8(nym.NYM_API_ID);
    const zOf = (ctx: Uint8Array) => bbs.hashToScalar(ctx, bbs.concatBytes(api, bbs.utf8('VECT_NYM_SECRETS')));
    const f = (n: readonly bigint[], x: bigint) => n.reduceRight((acc, v) => fr.add(fr.mul(acc, x), v), 0n);
    /** The nym vector n with f(zs[j]) = ys[j] for every j (Gauss–Jordan mod r on the Vandermonde system). */
    const solve = (zs: readonly bigint[], ys: readonly bigint[]): bigint[] => {
      const k = zs.length;
      const m = zs.map((x, j) => {
        const row: bigint[] = [];
        for (let i = 0, p = 1n; i < k; i++, p = fr.mul(p, x)) row.push(p);
        return [...row, ys[j]];
      });
      for (let c = 0; c < k; c++) {
        const p = m.findIndex((row, r) => r >= c && row[c] !== 0n);
        assert.ok(p >= 0, 'distinct z values give an invertible system');
        [m[c], m[p]] = [m[p], m[c]];
        const inv = fr.inv(m[c][c]);
        m[c] = m[c].map((v) => fr.mul(v, inv));
        for (let r = 0; r < k; r++) {
          if (r === c || m[r][c] === 0n) continue;
          const t = m[r][c];
          m[r] = m[r].map((v, i) => fr.sub(v, fr.mul(t, m[c][i])));
        }
      }
      return m.map((row) => row[k]);
    };
    for (const N of [1, 3, 10]) {
      const ctxs = Array.from({ length: N + 1 }, (_, j) => bbs.utf8(`context-${j + 1}`));
      const zs = ctxs.map(zOf);
      assert.equal(new Set(zs).size, N + 1, 'distinct z values');
      const P = (n: readonly bigint[], j: number) => nym.calculatePseudonym(ctxs[j], n);
      const A = bbs.calculateRandomScalars(N);
      const others = ctxs.map(() => bbs.calculateRandomScalars(N)); // another Prover in each context
      // y_j is the discrete log of P_j to the base OP_j.
      assert.ok(P(A, 0).equals(bbs.mulG1(bbs.hashToCurveG1(ctxs[0], api), f(A, zs[0]))));
      const first = zs.slice(0, N);

      // N contexts: A's N pseudonyms give back A's vector, and N pseudonyms of N other Provers are
      // explained just as well by one nym vector. Nothing tells the two cases apart.
      const aVec = solve(first, first.map((z) => f(A, z)));
      assert.deepEqual(aVec, A);
      const mixVec = solve(first, others.slice(0, N).map((n, j) => f(n, zs[j])));
      for (let j = 0; j < N; j++) assert.ok(P(mixVec, j).equals(P(others[j], j)), `mixed set, context ${j + 1}`);

      // N + 1 contexts: the vector fixed by the first N predicts the last pseudonym. It links A's
      // (N+1)-th pseudonym to the first N and tells another Prover's apart.
      assert.ok(P(aVec, N).equals(P(A, N)), 'A is linked at context N + 1');
      assert.ok(!P(aVec, N).equals(P(others[N], N)), 'another Prover is told apart at context N + 1');
      assert.ok(!P(mixVec, N).equals(P(others[N], N)), 'N + 1 different Provers are told apart from one');
    }
    ok('with discrete logs, N = 1, 3 and 10: N pseudonyms of one Prover are consistent with N different Provers ' +
      '(unlinkable even to an unbounded adversary), and the (N+1)-th is predicted, so it links; with N = 1, ' +
      'two contexts already link. §10.1\'s "N > M" is one stricter than needed; its "not more than N" is exact');
  }

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
