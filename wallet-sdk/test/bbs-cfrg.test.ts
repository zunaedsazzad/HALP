/**
 * Phase 2 (docs/pq-migration-plan.md): src/bbs-cfrg.ts against every BLS12-381-SHA-256 test
 * vector of draft-irtf-cfrg-bbs-signatures-15, plus property tests.
 *
 * Vectors: test/vectors/bbs-15-sha256.json, copied by hand from the draft text (§8.1, §8.4 and
 * Appendix D.2; see its _source field). Proofs come out byte-exact because the test feeds the
 * draft's mocked random scalars (§8.1) instead of fresh randomness.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/bbs-cfrg.test.js
 */
import { strict as assert } from 'node:assert';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { randomBytes } from '@noble/hashes/utils.js';
import * as bbs from '../src/bbs-cfrg';

const V = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../test/vectors/bbs-15-sha256.json'), 'utf8'));

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

const hex = (h: string): Uint8Array => bbs.hexToBytes(h);
const toHex = (b: Uint8Array): string => bbs.bytesToHex(b);
const sc = (s: string): bigint => BigInt(s); // "0x…" big-endian scalar
const g1hex = (P: bbs.G1Point): string => toHex(bbs.pointToOctetsE1(P));
const R = bbs.R_ORDER;

const SEED = hex(V.mockedScalars.SEED);
const MOCK_DST: string = V.mockedScalars.DST;
const mocked = bbs.mockedRandomScalars(SEED, MOCK_DST);

const SIG_VALID = ['single', 'multi', 'noHeader'];
const SIG_INVALID = ['modifiedMessage', 'extraUnsignedMessage', 'missingMessage', 'reorderedMessage', 'wrongPublicKey', 'wrongHeader'];
const PROOFS = ['single', 'allDisclosed', 'someDisclosed', 'noHeader', 'noPresentationHeader'];

/** create_generators written out from §4.1.1, without the module's cache. */
function referenceGenerators(count: number, api: string): bbs.G1Point[] {
  const seedDst = bbs.utf8(api + 'SIG_GENERATOR_SEED_');
  let v = bbs.expandMessage(bbs.utf8(api + 'MESSAGE_GENERATOR_SEED'), seedDst, 48);
  const out: bbs.G1Point[] = [];
  for (let i = 1; i <= count; i++) {
    v = bbs.expandMessage(bbs.concatBytes(v, bbs.i2osp(i, 8)), seedDst, 48);
    out.push(bbs.hashToCurveG1(v, bbs.utf8(api + 'SIG_GENERATOR_DST_')));
  }
  return out;
}

async function main() {
  console.log('\n=== Group 1: ciphersuite, hashing, keys, generators (§7.2.2, §8.1, §8.4.1–8.4.3, D.2.3) ===');
  {
    // §7.2: P1 = create_generators(1) with generator_seed = ciphersuite_id || "H2G_HM2S_BP_MESSAGE_GENERATOR_SEED"
    const seedDst = bbs.utf8(bbs.API_ID + 'SIG_GENERATOR_SEED_');
    let v = bbs.expandMessage(bbs.utf8(bbs.API_ID + 'BP_MESSAGE_GENERATOR_SEED'), seedDst, 48);
    v = bbs.expandMessage(bbs.concatBytes(v, bbs.i2osp(1, 8)), seedDst, 48);
    assert.ok(bbs.hashToCurveG1(v, bbs.utf8(bbs.API_ID + 'SIG_GENERATOR_DST_')).equals(bbs.P1));
    ok('P1 equals create_generators(1) with the BP seed of §7.2');
  }
  {
    const t = V.hashToScalar;
    assert.equal(bbs.hashToScalar(hex(t.msg), hex(t.dst)), sc(t.scalar));
    assert.throws(() => bbs.hashToScalar(new Uint8Array(1), new Uint8Array(256)), bbs.BbsError);
    ok('hash_to_scalar (D.2.3); a dst over 255 octets aborts');
  }
  {
    const want = V.mockedScalars.scalars.map(sc);
    assert.deepEqual(bbs.seededRandomScalars(SEED, MOCK_DST, V.mockedScalars.count), want);
    assert.deepEqual(mocked(V.mockedScalars.count), want);
    ok('seeded_random_scalars, count = 10 (§8.1)');
  }
  {
    const t = V.keyPair;
    // The vector passes key_dst = api_id || "KEYGEN_DST_"; KeyGen's default is ciphersuite_id || "KEYGEN_DST_".
    assert.equal(new TextDecoder().decode(hex(t.key_dst)), bbs.API_ID + 'KEYGEN_DST_');
    const SK = bbs.keyGen(hex(t.key_material), hex(t.key_info), hex(t.key_dst));
    assert.equal(SK, sc(t.SK));
    assert.equal(toHex(bbs.skToPk(SK)), t.PK);
    assert.notEqual(bbs.keyGen(hex(t.key_material), hex(t.key_info)), SK, 'the default key_dst is a different DST');
    assert.throws(() => bbs.keyGen(new Uint8Array(31)), bbs.BbsError);
    assert.throws(() => bbs.keyGen(new Uint8Array(32), new Uint8Array(65536)), bbs.BbsError);
    assert.throws(() => bbs.skToPk(0n), bbs.BbsError);
    ok('KeyGen and SkToPk (§8.4.1); short key_material, long key_info and SK = 0 rejected');
  }
  {
    const t = V.mapMessageToScalar;
    assert.equal(t.dst, toHex(bbs.utf8(bbs.API_ID + 'MAP_MSG_TO_SCALAR_AS_HASH_')));
    assert.deepEqual(bbs.messagesToScalars(V.signature.multi.messages.map(hex)), t.scalars.map(sc));
    ok('messages_to_scalars for the 10 messages of §8.2 (§8.4.2)');
  }
  {
    const gens = bbs.createGenerators(1 + V.generators.H.length);
    assert.equal(g1hex(gens[0]), V.generators.Q_1);
    V.generators.H.forEach((h: string, i: number) => assert.equal(g1hex(gens[i + 1]), h, `H_${i + 1}`));
    // The cache extends an existing list (here 1 → 4) to the same points as a fresh computation.
    bbs.createGenerators(1, 'HALP_TEST_API_');
    const extended = bbs.createGenerators(4, 'HALP_TEST_API_');
    referenceGenerators(4, 'HALP_TEST_API_').forEach((G, i) => assert.ok(G.equals(extended[i])));
    ok('create_generators: Q_1 and H_1..H_10 (§8.4.3); extending the cached list matches §4.1.1');
  }

  console.log('\n=== Group 2: signatures (§8.4.4, D.2.1) ===');
  for (const name of SIG_VALID) {
    const t = V.signature[name];
    const msgs: Uint8Array[] = t.messages.map(hex);
    const PK = hex(t.PK), header = hex(t.header);
    const gens = bbs.createGenerators(msgs.length + 1);
    const scalars = bbs.messagesToScalars(msgs);
    const domain = bbs.calculateDomain(PK, gens, header);
    assert.equal(domain, sc(t.domain), 'domain');
    assert.equal(g1hex(bbs.msmPublic([bbs.P1, ...gens], [1n, domain, ...scalars])), t.B, 'B');
    const sig = bbs.sign(sc(t.SK), PK, header, msgs);
    assert.equal(toHex(sig), t.signature, 'signature');
    assert.equal(bbs.verify(PK, sig, header, msgs), true);
    ok(`signature "${name}" (L=${msgs.length}): domain, B and the signature byte-exact; Verify accepts`);
  }
  for (const name of SIG_INVALID) {
    const t = V.signature[name];
    assert.equal(t.valid, false);
    assert.equal(bbs.verify(hex(t.PK), hex(t.signature), hex(t.header), t.messages.map(hex)), false);
    ok(`signature "${name}" (${t.reason}): Verify rejects`);
  }

  console.log('\n=== Group 3: proofs (§8.4.5, D.2.2) ===');
  for (const name of PROOFS) {
    const t = V.proof[name];
    const msgs: Uint8Array[] = t.messages.map(hex);
    const PK = hex(t.public_key), sig = hex(t.signature), header = hex(t.header), ph = hex(t.presentation_header);
    const disclosed: number[] = t.revealed_indexes;
    const L = msgs.length, U = L - disclosed.length;
    const undisclosed = bbs.complementIndexes(L, disclosed);

    // ProofGen with the mocked scalars: byte-exact
    const proof = bbs.proofGen(PK, sig, header, ph, msgs, disclosed, { randomScalars: mocked });
    assert.equal(toHex(proof), t.proof, 'proof');
    assert.equal(proof.length, 272 + 32 * U);
    assert.equal(bbs.proofVerify(PK, proof, header, ph, disclosed.map((i) => msgs[i]), disclosed), true);

    // The same proof through proofInit → proofChallengeCalculate → proofFinalize, checking the
    // intermediate values the draft prints.
    const rs = bbs.seededRandomScalars(SEED, MOCK_DST, U + 5);
    let intermediates = 0;
    const named: Array<[string, number]> = [['r1', 0], ['r2', 1], ['e_tilde', 2], ['r1_tilde', 3], ['r3_tilde', 4]];
    for (const [k, i] of named) if (t[k] !== undefined) { assert.equal(rs[i], sc(t[k]), k); intermediates++; }
    undisclosed.forEach((j, k) => {
      if (t[`m~_${j}`] !== undefined) { assert.equal(rs[5 + k], sc(t[`m~_${j}`]), `m~_${j}`); intermediates++; }
    });
    const scalars = bbs.messagesToScalars(msgs);
    const gens = bbs.createGenerators(L + 1);
    const state = bbs.proofInit(PK, bbs.octetsToSignature(sig), gens, header, scalars, disclosed, bbs.API_ID, rs);
    assert.equal(state.init.domain, sc(t.domain), 'domain');
    intermediates++;
    if (t.T1) { assert.equal(g1hex(state.init.T1), t.T1, 'T1'); intermediates++; }
    if (t.T2) { assert.equal(g1hex(state.init.T2), t.T2, 'T2'); intermediates++; }
    // m~_j is exposed for each undisclosed index (plan decision D2)
    assert.deepEqual([...state.mTilde.keys()], undisclosed);
    undisclosed.forEach((j, k) => assert.equal(state.mTilde.get(j), rs[5 + k]));
    const mTilde = new Map(state.mTilde);
    const c = bbs.proofChallengeCalculate(state.init, state.disclosedIndexes, state.disclosedMessages, ph);
    if (t.challenge) { assert.equal(c, sc(t.challenge), 'challenge'); intermediates++; }
    assert.equal(toHex(bbs.proofFinalize(state, c)), t.proof, 'split-API proof');
    // The response for a hidden message is m^_j = m~_j + m_j·c, so Leg C can reuse m~_j.
    const p = bbs.octetsToProof(proof);
    assert.equal(p.c, c);
    undisclosed.forEach((j, k) => assert.equal(p.mHat[k], (mTilde.get(j)! + scalars[j] * c) % R, `m^_${j}`));
    ok(`proof "${name}" (L=${L}, U=${U}, ${proof.length} B): byte-exact by ProofGen and by the split API; ` +
      `${intermediates} printed intermediates match; ProofVerify accepts`);
  }

  // Shared fixture for the property tests: the "some disclosed" proof (L=10, U=6).
  const T = V.proof.someDisclosed;
  const MSGS: Uint8Array[] = T.messages.map(hex);
  const PK = hex(T.public_key), SIG = hex(T.signature), HEADER = hex(T.header), PH = hex(T.presentation_header);
  const DISCLOSED: number[] = T.revealed_indexes;
  const DMSGS = DISCLOSED.map((i) => MSGS[i]);
  const PROOF = hex(T.proof);
  const SCALARS = bbs.messagesToScalars(MSGS);
  const GENS = bbs.createGenerators(MSGS.length + 1);
  const UNDISCLOSED = bbs.complementIndexes(MSGS.length, DISCLOSED);
  type Ctx = { PK?: Uint8Array; header?: Uint8Array; ph?: Uint8Array; dmsgs?: Uint8Array[]; disclosed?: number[] };
  const verifyP = (proof: Uint8Array, o: Ctx = {}) =>
    bbs.proofVerify(o.PK ?? PK, proof, o.header ?? HEADER, o.ph ?? PH, o.dmsgs ?? DMSGS, o.disclosed ?? DISCLOSED);

  console.log('\n=== Group 4: ProofVerify rejects any change to the proof or its context ===');
  {
    assert.equal(verifyP(PROOF), true);
    let variants = 0;
    for (let i = 0; i < PROOF.length; i++) {
      // the first byte of each point (Abar, Bbar, D) also gets its three flag bits flipped
      const masks = i < 3 * 48 && i % 48 === 0 ? [0x01, 0x20, 0x40, 0x80] : [0x01];
      for (const m of masks) {
        const bad = PROOF.slice();
        bad[i] ^= m;
        assert.equal(verifyP(bad), false, `byte ${i} ^ 0x${m.toString(16)}`);
        variants++;
      }
    }
    ok(`changing any one of the ${PROOF.length} proof bytes is rejected (${variants} variants, incl. point flag bits)`);
  }
  {
    const withScalar = (offset: number, v: bigint) => { const b = PROOF.slice(); b.set(bbs.i2osp(v, 32), offset); return b; };
    const eHat = bbs.os2ip(PROOF.subarray(144, 176));
    assert.equal(verifyP(withScalar(144, eHat + R)), false, 'e^ + r (non-canonical scalar)');
    assert.equal(verifyP(withScalar(144, 0n)), false, 'e^ = 0');
    assert.equal(verifyP(withScalar(PROOF.length - 32, 0n)), false, 'c = 0');
    assert.equal(verifyP(withScalar(PROOF.length - 32, R)), false, 'c = r');
    ok('scalars equal to 0, equal to r, or given as s + r are rejected');
  }
  {
    assert.equal(verifyP(PROOF.subarray(0, PROOF.length - 1)), false);
    assert.equal(verifyP(PROOF.subarray(0, PROOF.length - 32)), false);
    assert.equal(verifyP(bbs.concatBytes(PROOF, new Uint8Array(32))), false);
    assert.equal(verifyP(bbs.concatBytes(PROOF, bbs.i2osp(1n, 32))), false);
    assert.equal(verifyP(bbs.concatBytes(PROOF, new Uint8Array(1))), false);
    assert.equal(verifyP(PROOF.subarray(0, 271)), false);
    assert.equal(verifyP(new Uint8Array(0)), false);
    assert.equal(verifyP(new Uint8Array(400).fill(0xff)), false);
    assert.equal(verifyP(new Uint8Array(272 + 32 * (bbs.MAX_MESSAGES + 1))), false, 'over the message cap');
    ok('truncated, extended, empty, garbage and oversized proofs are rejected');
  }
  {
    const otherPK = hex(V.signature.wrongPublicKey.PK);
    const idPK = new Uint8Array(96); idPK[0] = 0xc0;
    assert.equal(verifyP(PROOF, { ph: new Uint8Array(0) }), false, 'other ph');
    assert.equal(verifyP(PROOF, { header: new Uint8Array(0) }), false, 'other header');
    assert.equal(verifyP(PROOF, { PK: otherPK }), false, 'other PK');
    assert.equal(verifyP(PROOF, { PK: idPK }), false, 'identity PK');
    assert.equal(verifyP(PROOF, { PK: new Uint8Array(96) }), false, 'zero-byte PK');
    assert.equal(verifyP(PROOF, { dmsgs: [MSGS[1], ...DMSGS.slice(1)] }), false, 'other disclosed message');
    assert.equal(verifyP(PROOF, { dmsgs: DMSGS.slice(0, 3) }), false, 'fewer messages than indexes');
    assert.equal(verifyP(PROOF, { disclosed: [1, 2, 4, 6] }), false, 'other index');
    assert.equal(verifyP(PROOF, { disclosed: [2, 0, 4, 6], dmsgs: [DMSGS[1], DMSGS[0], DMSGS[2], DMSGS[3]] }), false, 'unsorted indexes');
    assert.equal(verifyP(PROOF, { disclosed: [0, 0, 4, 6] }), false, 'repeated index');
    assert.equal(verifyP(PROOF, { disclosed: [0, 2, 4, 16] }), false, 'index out of range');
    ok('another ph, header, PK, disclosed message or index set is rejected (unsorted and repeated indexes too)');
  }

  console.log('\n=== Group 5: strict decoding ===');
  {
    const sigOct = hex(V.signature.single.signature);
    const withE = (e: bigint) => bbs.concatBytes(sigOct.subarray(0, 48), bbs.i2osp(e, 32));
    assert.throws(() => bbs.octetsToSignature(sigOct.subarray(0, 79)), bbs.BbsError);
    assert.throws(() => bbs.octetsToSignature(bbs.concatBytes(sigOct, new Uint8Array(1))), bbs.BbsError);
    assert.throws(() => bbs.octetsToSignature(withE(0n)), bbs.BbsError);
    assert.throws(() => bbs.octetsToSignature(withE(R)), bbs.BbsError);
    const e = bbs.os2ip(sigOct.subarray(48));
    assert.throws(() => bbs.octetsToSignature(withE(e + R)), bbs.BbsError);
    const identity = new Uint8Array(48); identity[0] = 0xc0;
    assert.throws(() => bbs.octetsToSignature(bbs.concatBytes(identity, sigOct.subarray(48))), bbs.BbsError);
    const t = V.signature.single;
    assert.equal(bbs.verify(hex(t.PK), withE(e + R), hex(t.header), t.messages.map(hex)), false);
    ok('octets_to_signature rejects wrong lengths, e = 0, e = r, e + r and A = identity');
  }
  {
    // (0, 2) is on E1 (y² = x³ + 4) but has order 3, so it is not in G1.
    const x0 = new Uint8Array(48); x0[0] = 0x80;
    assert.throws(() => bbs.octetsToPointE1(x0), bbs.BbsError);
    // Uncompressed encodings are not the ciphersuite's format.
    assert.throws(() => bbs.octetsToPointE1(bbs.P1.toBytes(false)), bbs.BbsError);
    // A non-canonical x: the same point written with x + p (possible when x + p < 2^381).
    const p = bls.fields.Fp.ORDER;
    let P = bbs.G1.BASE, k = 1n;
    while (P.toAffine().x + p >= 1n << 381n) P = bbs.G1.BASE.multiply(++k);
    const canonical = bbs.pointToOctetsE1(P);
    const nonCanonical = bbs.i2osp(P.toAffine().x + p, 48);
    nonCanonical[0] |= canonical[0] & 0xe0;
    let nobleAccepts = false;
    try { nobleAccepts = bbs.G1.fromBytes(nonCanonical).equals(P); } catch { /* noble rejected it itself */ }
    assert.throws(() => bbs.octetsToPointE1(nonCanonical), /non-canonical/);
    const pkId = new Uint8Array(96); pkId[0] = 0xc0;
    assert.throws(() => bbs.octetsToPubkey(pkId), bbs.BbsError);
    assert.throws(() => bbs.octetsToPubkey(hex(V.keyPair.PK).subarray(0, 95)), bbs.BbsError);
    ok(`points: off-subgroup, uncompressed and non-canonical (x + p; noble alone ${nobleAccepts ? 'accepts' : 'rejects'} it) encodings and the identity PK are rejected`);
  }
  {
    assert.deepEqual(toHex(bbs.serialize([1, 2n])), '0000000000000001' + '00'.repeat(31) + '02');
    assert.throws(() => bbs.serialize([R]), bbs.BbsError);
    assert.throws(() => bbs.serialize([-1]), bbs.BbsError);
    assert.throws(() => bbs.serialize([1.5]), bbs.BbsError);
    ok('serialize: 8-octet integers and 32-octet scalars; values out of range rejected');
  }

  console.log('\n=== Group 6: single-use proof state (G-10), fresh randomness, edge sizes ===');
  {
    // Why the state must be single use: two answers from the same random scalars reveal a hidden
    // message, m_j = (m^_j − m^'_j) / (c − c').
    const rs = bbs.seededRandomScalars(SEED, MOCK_DST, 5 + UNDISCLOSED.length);
    const sigObj = bbs.octetsToSignature(SIG);
    const sA = bbs.proofInit(PK, sigObj, GENS, HEADER, SCALARS, DISCLOSED, bbs.API_ID, rs);
    const sB = bbs.proofInit(PK, sigObj, GENS, HEADER, SCALARS, DISCLOSED, bbs.API_ID, rs);
    const pA = bbs.octetsToProof(bbs.proofFinalize(sA, 5n)), pB = bbs.octetsToProof(bbs.proofFinalize(sB, 7n));
    const leaked = bbs.fr.mul(bbs.fr.sub(pA.mHat[0], pB.mHat[0]), bbs.fr.inv(bbs.fr.sub(5n, 7n)));
    assert.equal(leaked, SCALARS[UNDISCLOSED[0]]);

    const state = bbs.proofInit(PK, sigObj, GENS, HEADER, SCALARS, DISCLOSED);
    const c = bbs.proofChallengeCalculate(state.init, state.disclosedIndexes, state.disclosedMessages, PH);
    assert.equal(verifyP(bbs.proofFinalize(state, c)), true);
    assert.throws(() => bbs.proofFinalize(state, c === 1n ? 2n : c - 1n), /already finished.*G-10/);
    assert.throws(() => bbs.proofFinalize(state, c), /already finished.*G-10/);
    const s = state.secrets;
    assert.ok(state.finished);
    assert.ok([s.e, s.r1, s.r2, s.eTilde, s.r1Tilde, s.r3Tilde].every((x) => x === 0n));
    assert.ok(s.undisclosedMessages.every((x) => x === 0n) && [...state.mTilde.values()].every((x) => x === 0n));
    ok('a second proofFinalize throws (G-10), since two answers would reveal m_j; the state\'s secrets are zeroed');
  }
  {
    const sigObj = bbs.octetsToSignature(SIG);
    const rs = bbs.seededRandomScalars(SEED, MOCK_DST, 5 + UNDISCLOSED.length);
    const init = (scalars: readonly bigint[] | bbs.RandomScalarSource, disclosed = DISCLOSED) =>
      bbs.proofInit(PK, sigObj, GENS, HEADER, SCALARS, disclosed, bbs.API_ID, scalars);
    assert.throws(() => init(rs.slice(1)), /5 \+ U/);
    assert.throws(() => init([0n, ...rs.slice(1)]), /r1 or r2 is 0/);
    assert.throws(() => init([rs[0], 0n, ...rs.slice(2)]), /r1 or r2 is 0/);
    assert.throws(() => init([R, ...rs.slice(1)]), bbs.BbsError);
    assert.throws(() => init(rs, [2, 0, 4, 6]), /ascending/);
    assert.throws(() => init(rs, [0, 10]), /not in 0\.\.9/);
    assert.throws(() => bbs.proofInit(PK, sigObj, GENS.slice(1), HEADER, SCALARS, DISCLOSED), /generators/);
    assert.throws(() => bbs.proofFinalize(init(rs), 0n), bbs.BbsError);
    ok('proofInit rejects a wrong number of random scalars, r1 or r2 = 0, out-of-range scalars and bad indexes');
  }
  {
    const pr1 = bbs.proofGen(PK, SIG, HEADER, PH, MSGS, DISCLOSED);
    const pr2 = bbs.proofGen(PK, SIG, HEADER, PH, MSGS, DISCLOSED);
    assert.equal(verifyP(pr1), true);
    assert.equal(verifyP(pr2), true);
    for (let k = 0; k < 3; k++) {
      assert.notEqual(toHex(pr1.subarray(48 * k, 48 * (k + 1))), toHex(pr2.subarray(48 * k, 48 * (k + 1))));
    }
    ok('ProofGen with fresh randomness verifies, and two proofs of one signature share none of Abar, Bbar, D');
  }
  {
    // A fresh key, an empty message list, and an all-hidden proof.
    const SK = bbs.keyGen(randomBytes(32), bbs.utf8('halp-test'));
    const pk = bbs.skToPk(SK);
    const header = bbs.utf8('hdr');
    const s0 = bbs.sign(SK, pk, header, []);
    assert.equal(bbs.verify(pk, s0, header, []), true);
    const p0 = bbs.proofGen(pk, s0, header, PH, [], []);
    assert.equal(p0.length, 272);
    assert.equal(bbs.proofVerify(pk, p0, header, PH, [], []), true);
    const msgs = [bbs.utf8('a'), bbs.utf8('b'), new Uint8Array(0)];
    const s3 = bbs.sign(SK, pk, header, msgs);
    assert.equal(bbs.verify(pk, s3, header, msgs), true);
    assert.equal(bbs.verify(pk, s3, header, [msgs[1], msgs[0], msgs[2]]), false);
    const pHidden = bbs.proofGen(pk, s3, header, PH, msgs, []);
    assert.equal(pHidden.length, 272 + 32 * 3);
    assert.equal(bbs.proofVerify(pk, pHidden, header, PH, [], []), true);
    assert.equal(bbs.proofVerify(pk, pHidden, header, PH, [msgs[0]], [0]), false);
    ok('fresh key: L = 0 signature and proof, and an all-hidden proof of 3 messages, verify');
  }

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
