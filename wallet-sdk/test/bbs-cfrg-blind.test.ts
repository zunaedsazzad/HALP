/**
 * Phase 2 (docs/pq-migration-plan.md): src/bbs-cfrg-blind.ts against every BLS12-381-SHA-256 test
 * vector of draft-irtf-cfrg-bbs-blind-signatures-05 (§10.1), plus property tests.
 *
 * Vectors: test/vectors/bbs-blind-05-sha256.json, copied by hand from the draft text (see its
 * _source field). The test feeds the draft's mocked random scalars, so generators, commitments and
 * blind signatures come out byte-exact. The -05 proof vectors print wrong challenges (Group 4,
 * docs/pq-claim.md §5.1): given the printed challenge every other proof byte matches, and the code
 * follows the §5.4 challenge. Group 4b checks the corrected upstream fixtures
 * (test/vectors/cfrg-blind-fixtures-56e54dd, fetched with the user's OK): every proof byte-exact,
 * challenges with committed messages included.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/bbs-cfrg-blind.test.js
 */
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { randomBytes } from '@noble/hashes/utils.js';
import * as bbs from '../src/bbs-cfrg';
import * as blind from '../src/bbs-cfrg-blind';

const V = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../test/vectors/bbs-blind-05-sha256.json'), 'utf8'));

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

const hex = (h: string): Uint8Array => bbs.hexToBytes(h);
const toHex = (b: Uint8Array): string => bbs.bytesToHex(b);
const sc = (h: string): bigint => BigInt('0x' + h); // scalars are printed as plain big-endian hex
const g1hex = (P: bbs.G1Point): string => toHex(bbs.pointToOctetsE1(P));
const msgsOf = (list: Array<[string, string]> | null): blind.BlindMessage[] =>
  (list ?? []).map(([flag, value]) => ({ flag: flag as blind.MessageFlag, value: hex(value) }));
const indexesOf = (ds: readonly blind.Disclosure[], want: blind.Disclosure): number[] =>
  ds.flatMap((d, i) => (d === want ? [i] : []));
const R = bbs.R_ORDER;
const EMPTY = new Uint8Array(0);

const COMMIT_SEED = bbs.utf8(V.commitment.mock.seed);
const PROOF_SEED = bbs.utf8(V.proof.mock.seed);
const commitMock = bbs.mockedRandomScalars(COMMIT_SEED, V.commitment.mock.dst);
const proofMock = bbs.mockedRandomScalars(PROOF_SEED, V.proof.mock.dst);
const sigByLabel = new Map<string, any>(V.signature.map((s: any) => [s.label, s]));

/** Everything a proof case needs, taken from the signature case it is based on. */
function proofContext(t: any) {
  const s = sigByLabel.get(t.basedOn);
  assert.ok(s, `signature ${t.basedOn}`);
  assert.equal(t.signerPublicKey, s.publicKey);
  assert.equal(t.header, s.header);
  const msgs = msgsOf(s.messages), bmsgs = msgsOf(s.blindMessages);
  const MD: blind.Disclosure[] = t.messageDisclosures;
  const BMD: blind.Disclosure[] = t.blindMessageDisclosures ?? [];
  const all = [...MD, ...BMD];
  const disclosedMsgs = [...indexesOf(MD, 'DISCLOSE').map((i) => msgs[i]), ...indexesOf(BMD, 'DISCLOSE').map((i) => bmsgs[i])];
  return {
    PK: hex(t.signerPublicKey), header: hex(t.header), ph: hex(t.presentationHeader), sig: hex(s.signature),
    msgs, bmsgs, MD, BMD, all, disclosedMsgs,
    spb: s.proverBlind === null ? 0n : sc(s.proverBlind),
    L: msgs.length,
    U: all.filter((d) => d !== 'DISCLOSE').length + 1, // + the prover blind, always hidden
    N: all.filter((d) => d === 'COMMIT').length,
  };
}

async function main() {
  console.log('\n=== Group 1: generators (§10.1.1, §10.1.2) ===');
  {
    const g = V.generators;
    assert.equal(g.api_id, blind.BLIND_API_ID);
    assert.equal(g.P1, g1hex(bbs.P1));
    const gens = bbs.createGenerators(1 + g.H.length, blind.BLIND_API_ID);
    assert.equal(g1hex(gens[0]), g.Q_1);
    g.H.forEach((h: string, i: number) => assert.equal(g1hex(gens[i + 1]), h, `H_${i + 1}`));
    ok('P1, Q_1 and H_1..H_10 for api_id = ciphersuite_id || "BLIND_H2G_HM2S_"');
  }
  {
    const g = V.blindGenerators;
    assert.equal(g.api_id, 'BLIND_' + blind.BLIND_API_ID);
    assert.equal(toHex(blind.blindGeneratorsApiId()), toHex(bbs.utf8(g.api_id)));
    assert.equal(g.P1, g1hex(bbs.P1));
    const gens = bbs.createGenerators(1 + g.J.length, blind.blindGeneratorsApiId());
    assert.equal(g1hex(gens[0]), g.Q_2);
    g.J.forEach((h: string, i: number) => assert.equal(g1hex(gens[i + 1]), h, `J_${i + 1}`));
    ok('Q_2 and J_1..J_5 for "BLIND_" || api_id');
  }

  console.log('\n=== Group 2: commitments (§10.1.3) ===');
  for (const t of V.commitment.cases) {
    const msgs = msgsOf(t.blindMessages);
    const M = msgs.length;
    const rs = bbs.seededRandomScalars(COMMIT_SEED, V.commitment.mock.dst, M + 2);
    assert.equal(rs[0], sc(t.proverBlind), 'prover blind');
    assert.equal(rs[1], sc(t.s_tilde), 's~');
    assert.equal(t.m_tildes.length, M);
    t.m_tildes.forEach((m: string, i: number) => assert.equal(rs[2 + i], sc(m), `m~_${i + 1}`));
    const res = blind.commit(msgs, { randomScalars: commitMock });
    assert.equal(toHex(res.commitmentWithProof), t.commitmentWithProof, 'commitment_with_proof');
    assert.equal(res.secretProverBlind, sc(t.proverBlind));
    assert.equal(res.commitmentWithProof.length, 112 + 32 * M);
    const blindGens = bbs.createGenerators(M + 1, blind.blindGeneratorsApiId());
    const C = blind.deserializeAndValidateCommit(res.commitmentWithProof, blindGens);
    const scalars = blind.messagesToScalars(msgs);
    assert.ok(C.equals(bbs.msmPublic([...blindGens.slice(1), blindGens[0]], [...scalars, res.secretProverBlind])));
    ok(`commitment ${t.case} (M=${M}, ${res.commitmentWithProof.length} B, flags ${msgs.map((m) => m.flag).join(',') || 'none'}): ` +
      'byte-exact; prover blind, s~ and m~ match; CoreCommitVerify accepts; C = Σ J_i·msg_i + Q_2·blind');
  }
  {
    const cwp = hex(V.commitment.cases[1].commitmentWithProof); // M = 5
    const blindGens = bbs.createGenerators(6, blind.blindGeneratorsApiId());
    let variants = 0;
    for (let i = 0; i < cwp.length; i++) {
      for (const m of i === 0 ? [0x01, 0x20, 0x40, 0x80] : [0x01]) {
        const bad = cwp.slice();
        bad[i] ^= m;
        assert.throws(() => blind.deserializeAndValidateCommit(bad, blindGens), bbs.BbsError, `byte ${i} ^ 0x${m.toString(16)}`);
        variants++;
      }
    }
    assert.throws(() => blind.deserializeAndValidateCommit(cwp, blindGens.slice(0, 5)), /does not match/);
    assert.throws(() => blind.deserializeAndValidateCommit(cwp.subarray(0, 111), blindGens), bbs.BbsError);
    assert.throws(() => blind.deserializeAndValidateCommit(bbs.concatBytes(cwp, bbs.i2osp(1n, 32)), blindGens), /does not match/);
    assert.ok(blind.deserializeAndValidateCommit(EMPTY, blindGens).is0(), 'no commitment is the identity');
    const s = V.signature[3];
    const [SK, PK] = [sc(s.secretKey), hex(s.publicKey)];
    assert.throws(() => blind.blindSign(SK, PK, cwp.subarray(0, 111)), /112 \+ 32·M/);
    assert.throws(() => blind.blindSign(SK, PK, cwp.subarray(0, 113)), /112 \+ 32·M/);
    assert.throws(() => blind.blindSign(SK, PK, bbs.concatBytes(cwp, new Uint8Array(32))), bbs.BbsError);
    const idC = cwp.slice(); idC.fill(0, 0, 48); idC[0] = 0xc0;
    assert.throws(() => blind.blindSign(SK, PK, idC), /identity/);
    ok(`a changed commitment is refused (${variants} one-byte variants), as are wrong lengths, the identity C and a wrong generator count`);
  }
  {
    assert.throws(() => blind.commit([blind.hashed(bbs.utf8('m'))], { randomScalars: (n) => new Array(n).fill(0n) }), /prover_blind is 0/);
    assert.throws(() => blind.commit([], { randomScalars: (n) => new Array(n + 1).fill(1n) }), /M \+ 2/);
    ok('Commit refuses a zero prover blind and a wrong number of random scalars');
  }

  console.log('\n=== Group 3: blind signatures (§10.1.4) ===');
  const domains = new Map<string, string>();
  for (const t of V.signature) {
    const SK = sc(t.secretKey), PK = hex(t.publicKey), header = hex(t.header);
    const msgs = msgsOf(t.messages), bmsgs = msgsOf(t.blindMessages);
    const cwp = t.commitmentWithProof === null ? EMPTY : hex(t.commitmentWithProof);
    const spb = t.proverBlind === null ? 0n : sc(t.proverBlind);
    const L = msgs.length, M = bmsgs.length;
    const gens = bbs.createGenerators(L + 1, blind.BLIND_API_ID);
    const blindGens = bbs.createGenerators(M + 1, blind.blindGeneratorsApiId());
    const domain = bbs.calculateDomain(PK, [...gens, ...blindGens], header, blind.BLIND_API_ID);
    assert.equal(domain, sc(t.domain), 'domain');
    domains.set(t.label, t.domain);
    const C = blind.deserializeAndValidateCommit(cwp, blindGens);
    assert.equal(g1hex(blind.bCalculate(PK, gens, blindGens, C, blind.messagesToScalars(msgs), header)), t.B, 'B');
    const sig = blind.blindSign(SK, PK, cwp, header, msgs);
    assert.equal(toHex(sig), t.signature, 'signature');
    assert.equal(blind.verifyBlindSign(PK, sig, header, msgs, bmsgs, spb), true);
    assert.equal(blind.verifyBlindSign(PK, sig, header, msgs, bmsgs, (spb + 1n) % R), false, 'another prover blind');
    assert.equal(blind.verifyBlindSign(PK, sig, EMPTY, msgs, bmsgs, spb), false, 'another header');
    if (M > 1) assert.equal(blind.verifyBlindSign(PK, sig, header, msgs, [...bmsgs.slice(1), bmsgs[0]], spb), false);
    if (L > 1) assert.equal(blind.verifyBlindSign(PK, sig, header, [...msgs.slice(1), msgs[0]], bmsgs, spb), false);
    assert.equal(bbs.verify(PK, sig, header, msgs.map((m) => m.value)), false, 'not a plain BBS signature');
    ok(`signature ${t.case} (${t.label}: L=${L}, M=${M}${cwp.length ? '' : ', no commitment'}): domain, B and the signature ` +
      'byte-exact; VerifyBlindSign accepts and rejects another blind, header or message order');
  }
  assert.equal(domains.get('signature005'), domains.get('signature003'));
  ok('no commitment (005) and an M = 0 commitment (003) give the same domain, as the draft prints');

  console.log('\n=== Group 4: proofs (§10.1.5) ===');
  // The -05 proof vectors do not follow -05's own challenge (§5.4), which always hashes the
  // commitment section (N, ci_1, C_1, C~_1, ...), even for N = 0:
  //   - For N = 0 the printed challenge leaves out the 8-octet N. Upstream issue #47 kept the
  //     text ("always incorporate N") and the fixtures were fixed on 2 Nov 2026, after -05.
  //   - For N > 0 the printed challenge is not reproducible; the fixtures were changed on
  //     3 Nov 2026 ("hopefully fix my bugs").
  // This file follows §5.4. Against the -05 vectors it checks everything the challenge does not
  // decide, byte for byte, and for N = 0 that the printed challenge is §5.4 minus the N field.
  const byCase = new Map<string, any>(V.proof.cases.map((c: any) => [c.case, c]));
  const blindH2s = bbs.concatBytes(bbs.utf8(blind.BLIND_API_ID), bbs.utf8('H2S_'));
  for (const t of V.proof.cases) {
    const x = proofContext(t);
    const proof = hex(t.proof);
    assert.equal(Number(t.L), x.L);
    assert.equal(Number(bbs.os2ip(proof.subarray(0, 8))), 272 + 32 * x.U, 'length prefix');
    assert.equal(proof.length, 8 + 272 + 32 * x.U + 80 * x.N);
    const verifyArgs = [x.header, x.ph, x.L, x.disclosedMsgs, x.all] as const;
    if (t.r_1 === undefined) {
      // 10.1.5.8 has no trace; it reprints the proof of 10.1.5.5.
      assert.equal(t.proof, byCase.get('10.1.5.5').proof);
      assert.equal(blind.blindProofVerify(x.PK, proof, ...verifyArgs), false, 'printed challenge lacks N');
      ok(`proof ${t.case} (${t.basedOn}, blind disclosures not given, ${proof.length} B): reprints 10.1.5.5 (checked there)`);
      continue;
    }
    const init = () => blind.blindProofInit(x.PK, x.sig, x.header, x.msgs, x.bmsgs, x.MD, x.BMD, x.spb, { randomScalars: proofMock });

    // Random scalars and domain
    const rs = bbs.seededRandomScalars(PROOF_SEED, V.proof.mock.dst, 5 + x.U + 2 * x.N);
    [t.r_1, t.r_2, t.e_tilde, t.r1_tilde, t.r3_tilde].forEach((v: string, i: number) => assert.equal(rs[i], sc(v)));
    assert.equal(t.m_tilde_scalars.length, x.U);
    t.m_tilde_scalars.forEach((v: string, k: number) => assert.equal(rs[5 + k], sc(v), `m~ ${k}`));
    const stateA = init();
    assert.equal(stateA.bbs.init.domain, sc(t.domain), 'domain');
    // m~ is exposed for every hidden scalar: hidden and committed messages and the prover blind.
    const hidden = bbs.complementIndexes(x.L + 1 + x.bmsgs.length, stateA.bbs.disclosedIndexes);
    assert.deepEqual([...stateA.bbs.mTilde.keys()], hidden);
    assert.ok(stateA.bbs.mTilde.has(blind.proverBlindIndex(x.L)));
    hidden.forEach((j, k) => assert.equal(stateA.bbs.mTilde.get(j), rs[5 + k]));

    // Given the printed challenge, every proof byte matches: Abar, Bbar, D, all responses, C_i, s^_i.
    const printed = sc(t.challenge);
    const fromPrinted = blind.coreProofFinalize(stateA, printed);
    assert.equal(toHex(fromPrinted.proof), t.proof, 'proof from the printed challenge');

    // The challenge itself
    const stateB = init();
    const ours = blind.blindProofChallenge(stateB, x.ph);
    assert.notEqual(ours, printed);
    let challengeNote: string;
    if (x.N === 0) {
      const withoutN = bbs.hashToScalar(bbs.concatBytes(
        bbs.challengeArrayOctets(stateB.bbs.init, stateB.bbs.disclosedIndexes, stateB.bbs.disclosedMessages),
        bbs.i2osp(x.ph.length, 8), x.ph), blindH2s);
      assert.equal(withoutN, printed, 'printed challenge = §5.4 without the N field');
      challengeNote = 'printed challenge = §5.4 minus the N = 0 field';
    } else {
      challengeNote = 'printed challenge not reproducible (N > 0; the corrected fixture is checked in Group 4b)';
    }
    const res = blind.coreProofFinalize(stateB, ours);
    assert.equal(blind.blindProofVerify(x.PK, res.proof, ...verifyArgs), true, 'our §5.4 proof verifies');
    assert.equal(blind.blindProofVerify(x.PK, proof, ...verifyArgs), false, 'the printed proof does not, under §5.4');
    const same = (a: Uint8Array, b: Uint8Array) => toHex(a) === toHex(b);
    assert.ok(same(res.proof.subarray(0, 8 + 144), proof.subarray(0, 8 + 144)), 'same prefix, Abar, Bbar, D');
    const cOff = 8 + 272 + 32 * x.U;
    assert.ok(same(res.proof.subarray(cOff, cOff + 48 * x.N), proof.subarray(cOff, cOff + 48 * x.N)), 'same C_i');

    // add_zkp_info reopens the commitments: C_i = Y_0·s_i + Y_1·msg.
    const scalars = [...blind.messagesToScalars(x.msgs), x.spb, ...blind.messagesToScalars(x.bmsgs)];
    const committed = [...indexesOf(x.MD, 'COMMIT'), ...indexesOf(x.BMD, 'COMMIT').map((i) => blind.blindMessageIndex(x.L, i))];
    assert.deepEqual(res.addZkpInfo.committedMessageScalars, committed.map((i) => scalars[i]));
    assert.deepEqual(res.addZkpInfo.commitmentRands, rs.slice(5 + x.U, 5 + x.U + x.N));
    const [Y0, Y1] = blind.comDisGenerators();
    blind.octetsToProof(res.proof, x.N).commitments.forEach((C, i) =>
      assert.ok(C.equals(bbs.msmPublic([Y0, Y1], [res.addZkpInfo.commitmentRands[i], res.addZkpInfo.committedMessageScalars[i]]))));
    ok(`proof ${t.case} (${t.basedOn}, U=${x.U}, N=${x.N}, ${proof.length} B): scalars, domain and m~ match; ` +
      `byte-exact from the printed challenge; ${challengeNote}; our §5.4 proof verifies` + (x.N ? '; C_i reopen' : ''));
  }

  console.log('\n=== Group 4b: the corrected upstream fixtures (cfrg/draft-irtf-cfrg-bbs-blind-signatures @ 56e54dd) ===');
  {
    // Fetched with the user's OK on 2026-12-09, byte for byte as upstream (SOURCE.json gives the
    // commit and each file's git blob hash). Upstream regenerated these after -05 (2–5 Nov 2026).
    const FX = path.resolve(__dirname, '../../test/vectors/cfrg-blind-fixtures-56e54dd');
    const src = JSON.parse(fs.readFileSync(path.join(FX, 'SOURCE.json'), 'utf8'));
    assert.equal(src.commit, '56e54ddd1385346b1405422106720b5ebf03ec66');
    const seen = new Set<string>();
    const rd = (rel: string): any => {
      const buf = fs.readFileSync(path.join(FX, rel));
      const entry = src.files[rel];
      assert.ok(entry, `${rel} is listed in SOURCE.json`);
      const blob = createHash('sha1').update(`blob ${buf.length}\0`).update(buf).digest('hex');
      assert.equal(blob, entry.gitBlob, `${rel}: git blob hash differs from upstream`);
      seen.add(rel);
      return JSON.parse(buf.toString('utf8'));
    };
    const s32 = (x: bigint): string => x.toString(16).padStart(64, '0');
    const sigFx = (f: string) => rd(`bls12-381-sha-256/signature/${f}`);

    // Generators, commitments and blind signatures: identical to -05, which Groups 1–3 check against the code.
    const g = rd('bls12-381-sha-256/generators.json');
    assert.deepEqual([g.generators.api_id, g.generators.P1, g.generators.Q1, g.generators.MsgGenerators],
      [V.generators.api_id, V.generators.P1, V.generators.Q_1, V.generators.H]);
    assert.deepEqual([g.blindGenerators.api_id, g.blindGenerators.Q2, g.blindGenerators.MsgGenerators],
      [V.blindGenerators.api_id, V.blindGenerators.Q_2, V.blindGenerators.J]);
    for (const [k, c] of ['commit001.json', 'commit002.json'].entries()) {
      const t = rd(`bls12-381-sha-256/commit/${c}`);
      assert.equal(t.commitmentWithProof, V.commitment.cases[k].commitmentWithProof, c);
      assert.equal(t.proverBlind, V.commitment.cases[k].proverBlind, c);
    }
    for (const s of V.signature) {
      const t = sigFx(`${s.label}.json`);
      assert.deepEqual([t.signature, t.trace.domain, t.trace.B, t.signerKeyPair.publicKey], [s.signature, s.domain, s.B, s.publicKey], s.label);
    }
    ok('upstream generators, both commitments and all five blind signatures equal the -05 vectors');

    // Proofs: every traced value and the proof itself, byte for byte.
    for (let k = 1; k <= 11; k++) {
      const name = `proof${String(k).padStart(3, '0')}`;
      const t = rd(`bls12-381-sha-256/proof/${name}.json`);
      const s = sigFx(t.signatureFile);
      assert.equal(t.signerPublicKey, s.signerKeyPair.publicKey);
      assert.equal(t.header, s.header);
      const PK = hex(t.signerPublicKey), header = hex(t.header), ph = hex(t.presentationHeader), sig = hex(s.signature);
      const msgs = msgsOf(s.messages), bmsgs = msgsOf(s.blindMessages);
      const MD: blind.Disclosure[] = t.messageDisclosures, BMD: blind.Disclosure[] = t.blindMessageDisclosures ?? [];
      const spb = s.proverBlind ? sc(s.proverBlind) : 0n;
      const all = [...MD, ...BMD];
      const N = all.filter((d) => d === 'COMMIT').length, U = all.filter((d) => d !== 'DISCLOSE').length + 1;
      assert.equal(t.L, msgs.length);
      const seed = bbs.utf8(t.mockRngParameters.SEED), dst = t.mockRngParameters.proof.DST;
      assert.equal(t.mockRngParameters.proof.count, 5 + U + 2 * N);
      const R = t.trace.randomScalars;
      assert.deepEqual(bbs.seededRandomScalars(seed, dst, 5 + U + 2 * N).map(s32),
        [R.r1, R.r2, R.e_Tilde, R.r1_Tilde, R.r3_Tilde, ...R.m_tilde_scalars, ...R.s_i, ...R.s_tilde_i], 'random scalars');
      const mock = bbs.mockedRandomScalars(seed, dst);

      const state = blind.blindProofInit(PK, sig, header, msgs, bmsgs, MD, BMD, spb, { randomScalars: mock });
      const I = state.bbs.init;
      assert.equal(toHex(sig.subarray(0, 48)), t.trace.A, 'A');
      assert.deepEqual([I.Abar, I.Bbar, I.D, I.T1, I.T2].map(g1hex), [t.trace.Abar, t.trace.Bbar, t.trace.D, t.trace.T1, t.trace.T2], 'Abar, Bbar, D, T1, T2');
      assert.equal(s32(I.domain), t.trace.domain, 'domain');
      assert.deepEqual(state.commitmentInit.commitments.map(g1hex), t.trace.C_i, 'C_i');
      assert.deepEqual(state.commitmentInit.commitmentsProofs.map(g1hex), t.trace.C_tilde_i, 'C~_i');
      const c = blind.blindProofChallenge(state, ph);
      assert.equal(s32(c), t.trace.challenge, 'challenge');
      assert.equal(toHex(blind.coreProofFinalize(state, c).proof), t.proof, 'proof (split API)');
      assert.equal(toHex(blind.blindProofGen(PK, sig, header, ph, msgs, bmsgs, MD, BMD, spb, { randomScalars: mock }).proof), t.proof, 'proof (BlindProofGen)');
      const disclosed = [...indexesOf(MD, 'DISCLOSE').map((i) => msgs[i]), ...indexesOf(BMD, 'DISCLOSE').map((i) => bmsgs[i])];
      assert.equal(t.result.valid, true);
      assert.equal(blind.blindProofVerify(PK, hex(t.proof), header, ph, msgs.length, disclosed, all), true, 'verifies');
      const v05 = V.proof.cases[k - 1];
      assert.notEqual(t.proof, v05.proof, 'differs from the -05 print');
      ok(`${name} (${t.signatureFile.replace('.json', '')}, U=${U}, N=${N}, ${hex(t.proof).length} B): scalars, A, Abar, Bbar, D, T1, T2, ` +
        `domain${N ? ', C_i, C~_i' : ''}, challenge and proof byte-exact; it verifies`);
    }
    assert.equal(seen.size, Object.keys(src.files).length, 'every fixture file was read');
    ok(`all ${seen.size} fixture files match their upstream git blob hashes`);
  }

  // Shared fixture for the property tests: 10.1.5.11 (issuer and blind COMMITs, N = 4), proved
  // with the mocked scalars and the §5.4 challenge (the same proof as upstream proof011).
  const T = V.proof.cases.find((c: any) => c.case === '10.1.5.11');
  const X = proofContext(T);
  const PROOF = blind.blindProofGen(X.PK, X.sig, X.header, X.ph, X.msgs, X.bmsgs, X.MD, X.BMD, X.spb, { randomScalars: proofMock }).proof;
  const verifyP = (p: Uint8Array, o: { ikmn?: number; dmsgs?: blind.BlindMessage[]; ds?: blind.Disclosure[]; ph?: Uint8Array; header?: Uint8Array } = {}) =>
    blind.blindProofVerify(X.PK, p, o.header ?? X.header, o.ph ?? X.ph, o.ikmn ?? X.L, o.dmsgs ?? X.disclosedMsgs, o.ds ?? X.all);

  console.log('\n=== Group 5: BlindProofVerify rejects any change to the proof or its context ===');
  {
    assert.equal(verifyP(PROOF), true);
    const pointStarts = new Set<number>();
    for (let k = 0; k < 3; k++) pointStarts.add(8 + 48 * k);
    const cStart = 8 + 272 + 32 * X.U;
    for (let k = 0; k < X.N; k++) pointStarts.add(cStart + 48 * k);
    let variants = 0;
    for (let i = 0; i < PROOF.length; i++) {
      for (const m of pointStarts.has(i) ? [0x01, 0x20, 0x40, 0x80] : [0x01]) {
        const bad = PROOF.slice();
        bad[i] ^= m;
        assert.equal(verifyP(bad), false, `byte ${i} ^ 0x${m.toString(16)}`);
        variants++;
      }
    }
    ok(`changing any one of the ${PROOF.length} proof bytes is rejected (${variants} variants, incl. the flag bits of all ${pointStarts.size} points)`);
  }
  {
    assert.equal(verifyP(PROOF.subarray(0, PROOF.length - 1)), false);
    assert.equal(verifyP(PROOF.subarray(0, PROOF.length - 80)), false, 'one commitment fewer');
    assert.equal(verifyP(bbs.concatBytes(PROOF, new Uint8Array(1))), false);
    assert.equal(verifyP(PROOF.subarray(0, 7)), false);
    assert.equal(verifyP(EMPTY), false);
    const longPrefix = PROOF.slice(); longPrefix.set(bbs.i2osp(BigInt(PROOF.length), 8), 0);
    assert.equal(verifyP(longPrefix), false, 'length prefix past the end');
    const hugePrefix = PROOF.slice(); hugePrefix.fill(0xff, 0, 8);
    assert.equal(verifyP(hugePrefix), false, 'length prefix 2^64 - 1');
    ok('truncated, extended and empty proofs, and length prefixes past the end, are rejected');
  }
  {
    const swap = (i: number, d: blind.Disclosure) => X.all.map((v, k) => (k === i ? d : v));
    const firstCommit = X.all.indexOf('COMMIT'), firstHide = X.all.indexOf('HIDE'), firstDisclose = X.all.indexOf('DISCLOSE');
    assert.equal(verifyP(PROOF, { ikmn: X.L - 1 }), false, 'issuer_known_messages_no − 1');
    assert.equal(verifyP(PROOF, { ikmn: X.L + 1 }), false, 'issuer_known_messages_no + 1');
    assert.equal(verifyP(PROOF, { ikmn: -1 }), false);
    assert.equal(verifyP(PROOF, { ds: swap(firstCommit, 'HIDE') }), false, 'COMMIT read as HIDE');
    assert.equal(verifyP(PROOF, { ds: swap(firstHide, 'COMMIT') }), false, 'HIDE read as COMMIT');
    assert.equal(verifyP(PROOF, { ds: swap(firstDisclose, 'HIDE') }), false, 'DISCLOSE read as HIDE');
    assert.equal(verifyP(PROOF, { ds: swap(firstHide, 'BOGUS' as blind.Disclosure) }), false, 'unknown value');
    assert.equal(verifyP(PROOF, { ds: new Array(X.all.length) }), false, 'a map with holes');
    assert.equal(verifyP(PROOF, { ds: X.all.slice(1) }), false, 'a short map');
    assert.equal(verifyP(PROOF, { dmsgs: [X.disclosedMsgs[1], X.disclosedMsgs[0], ...X.disclosedMsgs.slice(2)] }), false);
    assert.equal(verifyP(PROOF, { dmsgs: X.disclosedMsgs.slice(1) }), false);
    assert.equal(verifyP(PROOF, { ph: EMPTY }), false);
    assert.equal(verifyP(PROOF, { header: EMPTY }), false);
    assert.equal(blind.blindProofVerify(hex(V.proof.cases[0].signerPublicKey).map((b, i) => (i === 95 ? b ^ 1 : b)), PROOF, X.header, X.ph, X.L, X.disclosedMsgs, X.all), false);
    ok('another issuer message count, disclosure map, disclosed message, ph, header or PK is rejected');
  }

  console.log('\n=== Group 6: single-use proof state (G-10), RAW messages, a HALP-style round trip ===');
  {
    // Why the state must be single use: two answers from the same random scalars reveal the
    // commitment randomness s_i, hence the committed message behind C_i.
    const init = () => blind.blindProofInit(X.PK, X.sig, X.header, X.msgs, X.bmsgs, X.MD, X.BMD, X.spb, { randomScalars: proofMock });
    const pA = blind.octetsToProof(blind.coreProofFinalize(init(), 5n).proof, X.N);
    const pB = blind.octetsToProof(blind.coreProofFinalize(init(), 7n).proof, X.N);
    const rs = bbs.seededRandomScalars(PROOF_SEED, V.proof.mock.dst, 5 + X.U + 2 * X.N);
    assert.equal(bbs.fr.mul(bbs.fr.sub(pA.sHat[0], pB.sHat[0]), bbs.fr.inv(bbs.fr.sub(5n, 7n))), rs[5 + X.U]);

    const state = blind.blindProofInit(X.PK, X.sig, X.header, X.msgs, X.bmsgs, X.MD, X.BMD, X.spb);
    const c = blind.blindProofChallenge(state, X.ph);
    const res = blind.coreProofFinalize(state, c);
    assert.equal(verifyP(res.proof), true);
    assert.throws(() => blind.coreProofFinalize(state, c), /already finished.*G-10/);
    assert.throws(() => blind.coreProofFinalize(state, c === 1n ? 2n : c - 1n), /already finished.*G-10/);
    assert.throws(() => bbs.proofFinalize(state.bbs, c), /already finished.*G-10/);
    assert.ok(state.finished && state.bbs.finished);
    assert.ok([...state.secrets.s, ...state.secrets.sTilde, ...state.secrets.committedMessages].every((v) => v === 0n));
    assert.ok([...state.bbs.mTilde.values()].every((v) => v === 0n));
    assert.equal(res.addZkpInfo.commitmentRands.length, X.N, 'add_zkp_info keeps its own copy');
    ok('a second finalize throws (G-10), since two answers would reveal s_i; the state\'s secrets are zeroed');
  }
  {
    assert.equal(blind.messagesToScalars([blind.rawScalar(R - 1n)])[0], R - 1n);
    assert.throws(() => blind.messagesToScalars([blind.raw(bbs.i2osp(R, 32))]), /not below r/);
    assert.throws(() => blind.messagesToScalars([blind.raw(new Uint8Array(33).fill(0xff))]), /not below r/);
    assert.equal(blind.messagesToScalars([blind.raw(EMPTY)])[0], 0n);
    assert.throws(() => blind.messagesToScalars([{ flag: 'OTHER' as blind.MessageFlag, value: EMPTY }]), /neither HASH nor RAW/);
    ok('RAW messages pass through as scalars below r; r itself, longer values and unknown flags are refused');
  }
  {
    const s = V.signature[3];
    const [PK, sig] = [hex(s.publicKey), hex(s.signature)];
    const msgs = msgsOf(s.messages), bmsgs = msgsOf(s.blindMessages);
    const MD = new Array<blind.Disclosure>(10).fill('HIDE'), BMD = new Array<blind.Disclosure>(5).fill('HIDE');
    const go = (o: { MD?: blind.Disclosure[]; BMD?: blind.Disclosure[]; spb?: bigint }) => () =>
      blind.blindProofInit(PK, sig, EMPTY, msgs, bmsgs, o.MD ?? MD, o.BMD ?? BMD, o.spb ?? sc(s.proverBlind));
    assert.throws(go({ MD: MD.slice(1) }), /one issuer disclosure/);
    assert.throws(go({ BMD: [...BMD, 'HIDE'] }), /one blind disclosure/);
    assert.throws(go({ MD: ['BOGUS' as blind.Disclosure, ...MD.slice(1)] }), /not DISCLOSE, HIDE or COMMIT/);
    assert.throws(go({ spb: R }), bbs.BbsError);
    ok('BlindProofGen refuses disclosure lists of the wrong length, unknown values and a prover blind ≥ r');
  }
  {
    // HALP-style issuance: the Prover commits to ms (RAW), the Issuer signs without seeing it,
    // and a presentation hides ms while Leg C can read its m~ from the state.
    const SK = bbs.keyGen(randomBytes(32));
    const PK = bbs.skToPk(SK);
    const header = bbs.utf8('halp-issuance-test');
    const ms = bbs.os2ip(randomBytes(16)); // 128-bit, as decision D1
    const issuerMsgs = [blind.hashed(bbs.utf8('attr-a')), blind.raw(bbs.i2osp(42n, 8))];
    const { commitmentWithProof, secretProverBlind } = blind.commit([blind.rawScalar(ms)]);
    assert.equal(commitmentWithProof.length, 144);
    const sig = blind.blindSign(SK, PK, commitmentWithProof, header, issuerMsgs);
    assert.equal(blind.verifyBlindSign(PK, sig, header, issuerMsgs, [blind.rawScalar(ms)], secretProverBlind), true);
    assert.equal(blind.verifyBlindSign(PK, sig, header, issuerMsgs, [blind.rawScalar(ms + 1n)], secretProverBlind), false);

    const ph = bbs.utf8('halp-transcript');
    const state = blind.blindProofInit(PK, sig, header, issuerMsgs, [blind.rawScalar(ms)], ['DISCLOSE', 'HIDE'], ['HIDE'], secretProverBlind);
    const msIndex = blind.blindMessageIndex(issuerMsgs.length, 0);
    const mTildeMs = state.bbs.mTilde.get(msIndex);
    assert.ok(typeof mTildeMs === 'bigint' && mTildeMs !== 0n, 'm~ of ms is exposed before the challenge');
    const c = blind.blindProofChallenge(state, ph);
    const { proof } = blind.coreProofFinalize(state, c);
    const p = blind.octetsToProof(proof, 0);
    const k = bbs.complementIndexes(4, state.bbs.disclosedIndexes).indexOf(msIndex);
    assert.equal(p.bbsProof.mHat[k], bbs.fr.add(mTildeMs as bigint, bbs.fr.mul(ms, c)), 'm^_ms = m~_ms + ms·c');
    assert.equal(blind.blindProofVerify(PK, proof, header, ph, 2, [issuerMsgs[0]], ['DISCLOSE', 'HIDE', 'HIDE']), true);
    assert.equal(blind.blindProofVerify(PK, proof, header, ph, 2, [issuerMsgs[1]], ['HIDE', 'DISCLOSE', 'HIDE']), false);

    // committed disclosure of ms: the commitment reopens to ms from add_zkp_info
    const cm = blind.blindProofGen(PK, sig, header, ph, issuerMsgs, [blind.rawScalar(ms)], ['HIDE', 'HIDE'], ['COMMIT'], secretProverBlind);
    assert.equal(blind.blindProofVerify(PK, cm.proof, header, ph, 2, [], ['HIDE', 'HIDE', 'COMMIT']), true);
    assert.deepEqual(cm.addZkpInfo.committedMessageScalars, [ms]);
    const [Y0, Y1] = blind.comDisGenerators();
    assert.ok(blind.octetsToProof(cm.proof, 1).commitments[0].equals(bbs.msmPublic([Y0, Y1], [cm.addZkpInfo.commitmentRands[0], ms])));
    ok('fresh keys: commit to ms → BlindSign → VerifyBlindSign; a proof hiding ms exposes m~_ms with m^_ms = m~_ms + ms·c; ' +
      'committing ms instead reopens to ms');
  }

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
