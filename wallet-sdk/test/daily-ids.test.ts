/**
 * Daily IDs, the wallet side (docs/daily-ids.md): contextHash, its separation from every domainHash,
 * the day check, the ID type pinned per website, and the permanent ID unchanged.
 *
 * Every rule has a positive control: the same attack without the rule works.
 * The master secrets here are public test constants.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/daily-ids.test.js
 */
import { strict as assert } from 'node:assert';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import {
  DAY_GRACE_MS, DAY_MS, DayMismatchError, DomainError, DomainMismatchError, canonicalizeDomain, dayEndMs, loginDay, utcDay,
} from '../src/domain';
import { IdScopeMismatchError, IdScopePins, loginTarget } from '../src/id-scope';
import { PoseidonHash, poseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';
import { NullifierManager } from '../src/nullifier-manager';
import { JsonlLog, MemoryLog, StorageError } from '../src/storage';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
const Q = FieldOperations.FIELD_MODULUS;
const hex = (x: bigint) => x.toString(16).padStart(64, '0');
const quiet = <T>(fn: () => T): T => { const l = console.log; console.log = () => {}; try { return fn(); } finally { console.log = l; } };

/** Computed with the code of a1-migration (bb3063f) BEFORE any daily-ID change: scratch/daily-ids/kat-before.mjs. */
const PERMANENT_KAT: ReadonlyArray<readonly [domain: string, ms: string, domainHash: string, nf: string]> = [
  ["bank.example", '09a267423ab476b7b51c8e7814e79ec18b7648f0821df32a40ca129b7825714d', '6e01a38fe51438aa3976f7edfb1c05f11f6a13d0c325b81f483846198d4089de', '1107091504cc967b73f66df7785f194728b0e90107e35636a50ecc7375cbb41d'],
  ["localhost", '0000000000000000000000000000000000000000000000000000000000000005', '1aca1cfec967acb99f748bbabebc7836485052fe97243d26f0defd252c4b8a37', '44a675b51f231fd794ddd8666ba131eeafe143e7c4eb00c01c822a741f1f38bb'],
  ["[::1]", '5edaf7dbd1f5414d489abb832a397ac7e713b204be70b355c89e617b8ceecdbe', '1a598547a91676b9984a50eb4e77923e9639b18080031577bd4d57ae0710f419', '3b168d7c99b5bf00ac9cde1443f46cfa30087ac9790c99a2ee92fea9c63c1c1b'],
  ["xn--bcher-kva.example", '2604b196f0120a015408fc487c487fe1baa1227141ab90befe8bfd131c1bf412', '419fe67d1188e7fd80b7e6ca76bef6885ef370dce68171e87e6e01e05c68c6d9', '5327bd1d80ac5c620f8e0f8249bd91cad8544709591cd83ef4f52d62dbb330d4'],
  ["aaaaaaaaaaaaaaaaaaaaaaa.example", '70dd3f3f173539ed5d3e912244ec63a98528b3665963fd7180a93ca79b22ec89', '6e1d36277f36ff51639d8660002f7f57866bb780a0bd4b868ce58b4ec6184e49', '4eb1a87ac33ffbd7ba96be2d5701af8b5cd353a13ec4b66b29ccae84c23055ac'],
  ["news-and-articles-for-everyone.example", '0d214719c957cb1ded5f43181f158ed2ff722ed765706984b366a34bb4f51f99', '26ac9f098fd468f4f818229464b160c7d3bb49a09ae5a6e50bd9946e4289ecdf', '53331ee6fc6fd94d034318d019d1b25ef8ca19f4aeb82532be04f6e5dd064ebb'],
  ["tttttttttttttttttttttttttttttttttttttttttttttttttttttttttttt.example", '63a5be87ea25d8ae30a2b012be3bfe9e51af192209583f0e64601ca804e0571c', '332c94024f52f02d47498d9fc49533095ab621fd1cbba9a90b13e9bcae6c69fe', '62a25c8840c6e7b91e27cfc348ee3789125140041bd5267bfebc32765a3e8833'],
  ["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.ttttttttttttttttttttt.example", '2830952940294ba76eb60f0b8fc26725d269cd5f623b5553694fdf198cb075d6', '5d104b0ecf5ebb3d5ae3d35c5d330c6002c62bee3db9745714fd36f61d28119d', '00b887cdcae2b113923727db8a160dbd9c4fd395f323bf3b3b7daeae96ec409e'],
  ["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.tttttttttttttttttttttt.example", '6ce64360cb9bf5afd2a67acf155a0c8716f0e75a054afa23b70a9382163d859b', '0a2737b0ed93b286c792308793d12c9816fe9ccf283e417afca4305fc5f818cc', '23119a8725d3793bea29860fd54d34aa23a57129cab6420587aea5ef223e8595'],
  ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", '5ba1e5ec783f1d4023bb2bbff7ca67cbe14152aab99ae167aa8a194af13a8137', '0964c81c6f19422fd84a6e4d6b75b8039ec980f4ae0789369f38caf6c0ef014b', '6ce381e0642fa17fdf11ec50a5bf53e26d132fe5daa438c3ea466efb35896c39'],
];

/** Daily IDs. contextHash is also checked against the circuit's own Poseidon in daily-login.test.mjs. */
const DAILY_KAT: ReadonlyArray<readonly [domain: string, ms: string, day: number, contextHash: string, nfDay: string]> = [
  ["bank.example", '09a267423ab476b7b51c8e7814e79ec18b7648f0821df32a40ca129b7825714d', 20813, '3d9b57a5cc8accec662b08659200879c74d5895218920aaf196a93a6cea938f9', '6312f13e18129db2480ac6041eb34c9c85b32ab249ea885e149c18d21c89f797'],
  ["bank.example", '09a267423ab476b7b51c8e7814e79ec18b7648f0821df32a40ca129b7825714d', 20814, '1aaa9add87bfde3ee6568971233d7e959b64b1fa2b806e544a9a401ceaf22273', '004fc0e020a311dc311ef99026df49fb1bbfbe322c2e5040efcbbc8b0e666792'],
  ["localhost", '0000000000000000000000000000000000000000000000000000000000000005', 0, '65aade0851c7b67fdf8d8aef626ad26895e3f161ff9bfa8831e729ec3186b8b4', '6b764b315cdec9e4cb5c0bbc1f0a456e3bfde7e62b3f750aca635efc541e1cfa'],
  ["xn--bcher-kva.example", '2604b196f0120a015408fc487c487fe1baa1227141ab90befe8bfd131c1bf412', 20813, '6f9614ffb1be6bcfd1e9e35bb1225679420c5dd6ec1f14df007369f40521f7f7', '2eb33328fbc9f8331c612018d6b958fdc9273cfa7fe2dd41234fe7be684851e5'],
  ["tttttttttttttttttttttttttttttttttttttttttttttttttttttttttttt.example", '63a5be87ea25d8ae30a2b012be3bfe9e51af192209583f0e64601ca804e0571c', 20813, '0bcd431a4f2c32ac736256283b2ea3fab392ae8266da007a66666db2e6bcade7', '151217368cbed0f5adfc8a509d5dd95614b704f18c18b34610fed9bf340143bb'],
  ["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.ttttttttttttttttttttt.example", '2830952940294ba76eb60f0b8fc26725d269cd5f623b5553694fdf198cb075d6', 20813, '4eb605c479917c08c120cec14fb3e469b948aba9ad6ee416215f45ce92a4c6c3', '2f87c9e3c2f5f6601b32d5776555f16fd294e09b6934e673fbc91beeff8e618f'],
  ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", '5ba1e5ec783f1d4023bb2bbff7ca67cbe14152aab99ae167aa8a194af13a8137', 99999999, '0482030f57b1c624f5dcaa92d0ba97c0cfa8c19945f49cb1b064ee358f1c470e', '153d55117631e21baef1377465f377f51d0b3096a570510bbf6077ea488298dc'],
];

const DAY = 20813; // 2026-12-26
const at = (day: number, msIntoDay = 12 * 3_600_000) => day * DAY_MS + msIntoDay;

function main() {
  console.log('\n=== Group 1: permanent IDs are bit for bit what they were ===');
  for (const [domain, ms, dh, nf] of PERMANENT_KAT) {
    assert.equal(hex(PoseidonHash.domainHash(domain)), dh, domain);
    assert.equal(hex(PoseidonHash.deriveNullifier(BigInt('0x' + ms), PoseidonHash.domainHash(domain))), nf, domain);
    const t = loginTarget(`https://${domain}`.replace('https://localhost', 'http://localhost').replace('https://[::1]', 'http://[::1]'), { domain }, new IdScopePins(), at(DAY));
    assert.equal(hex(t.contextHash), dh, 'loginTarget for a permanent ID is the old domainHash');
    assert.equal(t.idScope, 'permanent');
    assert.equal(quiet(() => NullifierManager.deriveNullifier(BigInt('0x' + ms), domain)).nullifier, nf);
  }
  ok(`${PERMANENT_KAT.length} known answers from before the change (1 to 9 chunks): domainHash and Nf identical; loginTarget and NullifierManager agree`);
  {
    const [domain, ms, , nf] = PERMANENT_KAT[0];
    const old = PoseidonHash.deriveNullifier(BigInt('0x' + ms), PoseidonHash.hashString(domain)); // what NullifierManager did before
    assert.notEqual(hex(old), nf);
    assert.notEqual(hex(PoseidonHash.deriveNullifier(BigInt('0x' + ms), PoseidonHash.contextHash(domain, DAY))), nf);
    ok('control: the old NullifierManager formula (hashString), and a daily hash, both miss the known answer');
  }

  console.log('\n=== Group 2: daily IDs ===');
  for (const [domain, ms, day, ctx, nf] of DAILY_KAT) {
    assert.equal(hex(PoseidonHash.contextHash(domain, day)), ctx);
    assert.equal(hex(PoseidonHash.deriveNullifier(BigInt('0x' + ms), PoseidonHash.contextHash(domain, day))), nf);
    const m = quiet(() => NullifierManager.deriveDailyNullifier(BigInt('0x' + ms), domain, day));
    assert.equal(m.nullifier, nf);
    assert.equal(m.day, day);
  }
  assert.ok(DAILY_KAT.length > 0);
  ok(`${DAILY_KAT.length} daily known answers: contextHash and Nf_day`);
  {
    const holders = Array.from({ length: 12 }, () => FieldOperations.randomMasterSecret());
    const domains = ['bank.example', 'news.example', 'login.news.example', 't'.repeat(63) + '.example', 'z'.repeat(63) + '.example'];
    const days = [0, 1, DAY - 1, DAY, DAY + 1, DAY + 365];
    const seen = new Map<bigint, string>();
    for (const [h, ms] of holders.entries()) for (const d of domains) {
      const ids: Array<[string, bigint]> = [[`${h}|${d}|permanent`, PoseidonHash.deriveNullifier(ms, PoseidonHash.domainHash(d))]];
      for (const day of days) {
        const id = PoseidonHash.deriveNullifier(ms, PoseidonHash.contextHash(d, day));
        // any time of that day, any spelling of the domain: the same ID
        for (const t of [0, 1, DAY_MS / 2, DAY_MS - 1]) assert.equal(utcDay(day * DAY_MS + t), day);
        assert.equal(PoseidonHash.deriveNullifier(ms, PoseidonHash.contextHash(d.toUpperCase() + '.', day)), id);
        ids.push([`${h}|${d}|${day}`, id]);
      }
      for (const [k, id] of ids) {
        assert.ok(!seen.has(id), `${k} equals ${seen.get(id)}`);
        seen.set(id, k);
      }
    }
    assert.equal(seen.size, holders.length * domains.length * (days.length + 1));
    ok(`same ID all day; ${seen.size} IDs (holder × website × {permanent, 6 days}) are all different`);
  }
  assert.throws(() => PoseidonHash.contextHash('bank.example', 1.5), DomainError);
  assert.throws(() => PoseidonHash.contextHash('bank.example', -1), DomainError);
  assert.throws(() => PoseidonHash.scopeHash('bank.example', 'daily'), DomainError);
  assert.throws(() => PoseidonHash.scopeHash('bank.example', 'permanent', DAY), /no day/);
  assert.throws(() => PoseidonHash.scopeHash('bank.example', 'weekly' as never, DAY), /idScope/);
  ok('a day that is not a whole number ≥ 0, a daily ID without a day, a permanent ID with one, and an unknown type are refused');

  console.log('\n=== Group 3: a contextHash is never a domainHash ===');
  const TAG = PoseidonHash.TAG_DAILY;
  assert.equal(TAG, BigInt('0x48414c505f4441494c595f5631'));
  const ALPHABET = [...'abcdefghijklmnopqrstuvwxyz0123456789-.[]:'].map((c) => c.charCodeAt(0));
  {
    // Smallest and largest chunk for every possible first byte; the 32nd byte is always 0.
    const chunk = (first: number, rest: number) => BigInt('0x' + Buffer.from([first, ...Array(30).fill(rest), 0]).toString('hex'));
    const top = Math.max(...ALPHABET);
    let min = Q;
    for (const b of ALPHABET) {
      const [lo, hi] = [chunk(b, 0), chunk(b, top)];
      assert.equal(lo / Q, hi / Q, 'all chunks with one first byte wrap the same number of times, so lo % Q is the smallest');
      assert.equal(lo / Q, b >= 0x74 ? 1n : 0n, 'exactly the first bytes t…z wrap, once');
      if (lo % Q < min) min = lo % Q;
    }
    assert.equal(min, 0x74n * (1n << 248n) - Q);
    assert.ok(min > 1n << 244n && min < 1n << 245n && TAG < 1n << 104n);
    ok('every chunk of a canonical domain is ≥ 0x74·2^248 − q ≈ 2^244.2 after the reduction; TAG_DAILY < 2^104');
  }
  {
    // Second argument, for ANY bytes: a chunk is a multiple of 256 below 2^256, so TAG = chunk mod q needs TAG + k·q ≡ 0 (mod 256), k ≤ 2.
    assert.equal(3n * Q > 1n << 256n, true);
    for (const k of [0n, 1n, 2n]) assert.notEqual((TAG + k * Q) % 256n, 0n);
    ok('independently of the alphabet: TAG_DAILY + k·q (k = 0, 1, 2) is never a multiple of 256, and every chunk is');
  }
  {
    // canonicalizeDomain lets only that alphabet through.
    const inputs = ['BÜCHER.example', 'ｂａｎｋ.example', '例え.テスト', 'пример.испытание', 'ß.example', '[2001:DB8::1]', '192.168.0.1', 'a_b.example', 'a%00b.example', 'x\u0000y.example'];
    let accepted = 0, tried = 0;
    const rnd = () => String.fromCodePoint(Math.floor(Math.random() * 0x2fff) + 1);
    for (const s of [...inputs, ...Array.from({ length: 4000 }, () => rnd() + rnd() + 'a.example')]) {
      tried++;
      let c: string;
      try { c = canonicalizeDomain(s); } catch (e) { assert.ok(e instanceof DomainError); continue; }
      accepted++;
      for (const ch of Buffer.from(c, 'utf8')) assert.ok(ALPHABET.includes(ch), `byte ${ch} in ${c}`);
      for (const x of PoseidonHash.domainChunks(c)) assert.ok(x !== TAG && x > 1n << 244n);
    }
    assert.ok(accepted > 100, `only ${accepted} accepted`);
    ok(`canonical domains use only a–z 0–9 - . [ ] : (${tried} odd inputs, random ones included; all accepted ones checked)`);
  }
  {
    const three = 'z'.repeat(63) + '.' + 't'.repeat(20) + '.example'; // 92 bytes = 3 chunks
    const c = PoseidonHash.domainChunks(three);
    assert.equal(c.length, 3);
    // Control: domainHash of a 3-chunk domain IS Poseidon of 3 inputs, the same function as contextHash.
    // Only the tag keeps them apart: with this domain's first chunk as the tag they would collide.
    assert.equal(PoseidonHash.hash3(c[0], c[1], c[2]), PoseidonHash.domainHash(three));
    assert.notEqual(PoseidonHash.hash3(TAG, c[1], c[2]), PoseidonHash.domainHash(three));
    ok('control: with a chunk as the tag, contextHash would equal the domainHash of a 63–93 byte domain; with TAG_DAILY it does not');
  }
  {
    // Every (domain, day) and every domain gives another value, over all chunk counts.
    const names = PERMANENT_KAT.map(([d]) => d);
    const all = new Set<bigint>();
    for (const d of names) { all.add(PoseidonHash.domainHash(d)); for (let k = 0; k < 40; k++) all.add(PoseidonHash.contextHash(d, DAY + k)); }
    assert.equal(all.size, names.length * 41);
    // Control: without the day, or without the domain, in the hash, values repeat.
    const noDay = new Set(names.flatMap((d) => [0, 1].map(() => poseidonHash([TAG, PoseidonHash.domainHash(d)]))));
    assert.equal(noDay.size, names.length);
    ok(`${all.size} values (10 domains of 1–9 chunks: domainHash and 40 days each) are all different`);
  }

  console.log('\n=== Group 4: the day comes from the wallet\'s own clock ===');
  {
    assert.equal(utcDay(Date.UTC(2026, 11, 26, 23, 59, 59, 999)), DAY);
    assert.equal(utcDay(Date.UTC(2026, 11, 27)), DAY + 1);
    assert.equal(dayEndMs(DAY), Date.UTC(2026, 11, 27));
    assert.equal(DAY_GRACE_MS, 5 * 60 * 1000);
    ok('day = floor(unix seconds / 86400), UTC (2026-12-26 = day 20813)');

    const noon = at(DAY);
    assert.equal(loginDay(DAY, noon), DAY);
    for (const d of [DAY - 1, DAY + 1, DAY - 7, DAY + 365, 0]) assert.throws(() => loginDay(d, noon), DayMismatchError);
    ok('at noon only today is accepted; yesterday, tomorrow and any other day are refused');

    const midnight = DAY * DAY_MS;
    // just after midnight: yesterday is still accepted, tomorrow is not
    for (const t of [0, 1, DAY_GRACE_MS]) { assert.equal(loginDay(DAY - 1, midnight + t), DAY - 1); assert.equal(loginDay(DAY, midnight + t), DAY); assert.throws(() => loginDay(DAY + 1, midnight + t), DayMismatchError); }
    assert.throws(() => loginDay(DAY - 1, midnight + DAY_GRACE_MS + 1), DayMismatchError);
    // just before midnight: tomorrow is accepted, yesterday is not
    const next = midnight + DAY_MS;
    for (const t of [1, DAY_GRACE_MS]) { assert.equal(loginDay(DAY + 1, next - t), DAY + 1); assert.equal(loginDay(DAY, next - t), DAY); assert.throws(() => loginDay(DAY - 1, next - t), DayMismatchError); }
    assert.throws(() => loginDay(DAY + 1, next - DAY_GRACE_MS - 1), DayMismatchError);
    // never two days away, even at midnight
    assert.throws(() => loginDay(DAY - 2, midnight), DayMismatchError);
    assert.throws(() => loginDay(DAY + 2, next - 1), DayMismatchError);
    ok('within 5 minutes of midnight the neighbouring day is accepted, 1 ms later it is refused; never two days away');

    for (const bad of [undefined, null, String(DAY), DAY + 0.5, NaN, Infinity, -1, 1e12, {}, [DAY]]) assert.throws(() => loginDay(bad, noon), DayMismatchError);
    ok('a missing day, or one that is not a whole number, is refused');
  }
  {
    // The attack: today the website asks for yesterday's ID and compares it with what it saw yesterday.
    const ms = BigInt('0x' + PERMANENT_KAT[0][1]);
    const sawYesterday = PoseidonHash.deriveNullifier(ms, loginTarget('https://news.example', { idScope: 'daily', day: DAY - 1 }, new IdScopePins(), at(DAY - 1)).contextHash);
    const attack = { domain: 'news.example', idScope: 'daily', day: DAY - 1 };
    assert.throws(() => loginTarget('https://news.example', attack, new IdScopePins(), at(DAY)), DayMismatchError);
    const withoutCheck = PoseidonHash.deriveNullifier(ms, PoseidonHash.contextHash('news.example', attack.day)); // a wallet that trusts the challenge
    assert.equal(withoutCheck, sawYesterday);
    ok('control: a wallet that takes the day from the challenge shows yesterday\'s ID again, so the two days are linked; loginTarget refuses');
  }

  console.log('\n=== Group 5: one ID type per website ===');
  {
    const pins = new IdScopePins();
    const daily = { domain: 'news.example', idScope: 'daily', day: DAY };
    const t = loginTarget('https://news.example', daily, pins, at(DAY));
    assert.deepEqual({ ...t, contextHash: hex(t.contextHash) }, { domain: 'news.example', idScope: 'daily', day: DAY, contextHash: hex(PoseidonHash.contextHash('news.example', DAY)) });
    assert.equal(loginTarget('https://news.example', { ...daily, day: DAY + 1 }, pins, at(DAY + 1)).day, DAY + 1);
    for (const ask of [{ domain: 'news.example' }, {}, { idScope: 'permanent' }, { domain: 'NEWS.example.', idScope: null }]) {
      assert.throws(() => loginTarget('https://news.example', ask, pins, at(DAY)), IdScopeMismatchError, JSON.stringify(ask));
    }
    assert.throws(() => loginTarget('https://News.Example:443/x', {}, pins, at(DAY)), IdScopeMismatchError, 'spellings share the pin');
    ok('a website that got daily IDs never gets the permanent ID (also when it leaves the type out)');

    loginTarget('https://bank.example', {}, pins, at(DAY));
    assert.throws(() => loginTarget('https://bank.example', { idScope: 'daily', day: DAY }, pins, at(DAY)), IdScopeMismatchError);
    ok('and the reverse: a website that got the permanent ID never gets a daily one');
    assert.deepEqual(pins.list(), [{ domain: 'news.example', idScope: 'daily' }, { domain: 'bank.example', idScope: 'permanent' }]);

    // control: a wallet without the pin gives both
    const free = [loginTarget('https://news.example', daily, new IdScopePins(), at(DAY)), loginTarget('https://news.example', {}, new IdScopePins(), at(DAY))];
    assert.deepEqual(free.map((x) => x.idScope), ['daily', 'permanent']);
    assert.notEqual(free[0].contextHash, free[1].contextHash);
    ok('control: without the pin the same website gets both IDs');

    assert.equal(pins.reset('news.example'), true);
    assert.equal(pins.reset('news.example'), false);
    assert.equal(loginTarget('https://news.example', {}, pins, at(DAY)).idScope, 'permanent');
    ok('only the user\'s explicit reset() lets a website change type');
  }
  {
    const pins = new IdScopePins();
    assert.throws(() => loginTarget('https://news.example', { idScope: 'daily', day: DAY - 1 }, pins, at(DAY)), DayMismatchError);
    assert.throws(() => loginTarget('https://evil.example', { domain: 'news.example', idScope: 'daily', day: DAY }, pins, at(DAY)), DomainMismatchError);
    assert.throws(() => loginTarget('http://news.example', { idScope: 'daily', day: DAY }, pins, at(DAY)), DomainError);
    assert.throws(() => loginTarget('https://news.example', { idScope: 'weekly', day: DAY }, pins, at(DAY)), DomainError);
    assert.throws(() => loginTarget('https://news.example', { idScope: 'permanent', day: DAY }, pins, at(DAY)), /no day/);
    assert.throws(() => loginTarget('https://news.example', { day: DAY }, pins, at(DAY)), /no day/);
    assert.throws(() => loginTarget('https://news.example', {}, undefined as never, at(DAY)), /pins are required/);
    assert.deepEqual(pins.list(), []);
    ok('another day, another domain, plain http, an unknown type, a permanent ID with a day: refused, and nothing is pinned');
  }
  {
    const dir = mkdtempSync(join(tmpdir(), 'halp-pins-'));
    try {
      const file = join(dir, 'id-scopes.jsonl');
      const p1 = new IdScopePins(new JsonlLog(file));
      p1.pin('news.example', 'daily'); p1.pin('bank.example', 'permanent'); p1.pin('poll.example', 'daily'); p1.reset('poll.example');
      const p2 = new IdScopePins(new JsonlLog(file)); // restart
      assert.throws(() => loginTarget('https://news.example', {}, p2, at(DAY)), IdScopeMismatchError);
      assert.throws(() => loginTarget('https://bank.example', { idScope: 'daily', day: DAY }, p2, at(DAY)), IdScopeMismatchError);
      assert.equal(p2.get('poll.example'), undefined);
      for (const line of ['{"op":"pin","domain":"news.example","idScope":"weekly","at":1}', '{"op":"pin","domain":"NEWS.example","idScope":"daily","at":1}', '{"op":"x","domain":"news.example"}', '{}', 'null']) {
        writeFileSync(file, line + '\n');
        assert.throws(() => new IdScopePins(new JsonlLog(file)), StorageError, line);
      }
      // a pin that cannot be written is not given: the wallet refuses instead of showing an unpinned ID
      const full = new MemoryLog<any>();
      full.append = () => { throw new Error('disk full'); };
      const p3 = new IdScopePins(full);
      assert.throws(() => loginTarget('https://news.example', { idScope: 'daily', day: DAY }, p3, at(DAY)), /disk full/);
      assert.equal(p3.get('news.example'), undefined);
      ok('pins and resets survive a restart; a damaged pin file is refused; no login without a written pin');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  console.log('\n=== Group 6: NullifierManager prints no secret ===');
  {
    const lines: string[] = [];
    const l = console.log;
    console.log = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
    let nonce = 0n;
    const ms = BigInt('0x' + PERMANENT_KAT[3][1]);
    try { NullifierManager.deriveNullifier(ms, 'bank.example'); nonce = NullifierManager.generateSessionNonce(); } finally { console.log = l; }
    const text = lines.join('\n');
    for (const x of [ms, nonce]) assert.ok(!text.includes(x.toString().slice(0, 12)) && !text.includes(hex(x).slice(0, 12)));
    assert.ok(`printed ${nonce.toString().substring(0, 25)}...`.includes(nonce.toString().slice(0, 12)));
    ok('neither ms nor the session nonce is printed, not even a prefix (control: the old line, which printed 25 digits of the nonce, is caught)');
  }

  console.log(`\n${passed} passed`);
}

main();
