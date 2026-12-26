// Every daily-ID formula, name and constant in HALP_SYSTEM_OVERVIEW.md against the SDK, the verifier
// service and the e2e results. Run from wallet-sdk/ after `npm run build` and the measurements:
//   node ../scratch/daily-ids/check-overview.mjs
import { strict as assert } from 'node:assert';
import { existsSync, readFileSync } from 'fs';
import { resolve } from 'path';
import { ROOT, SDK, PoseidonHash, require, toHex, verifierService, quiet, readJson, ao, FieldOperations } from '../../wallet-sdk/test/lib/a1-fixtures.mjs';
const sdk = require(resolve(SDK, 'dist/index.js'));
const md = readFileSync(resolve(ROOT, 'HALP_SYSTEM_OVERVIEW.md'), 'utf8');
const flat = md.replace(/<br\/>/g, ' ').replace(/\s+/g, ' ');
let n = 0;
const says = (t) => assert.ok(flat.includes(t.replace(/\s+/g, ' ')), `the overview does not say: ${t}`);
const check = (name, f) => { f(); n++; console.log(`  ✓ ${name}`); };
await PoseidonHash.init();
const ms = FieldOperations.randomMasterSecret(), dom = 'bank.example', day = 20813, H = PoseidonHash;
check('contextHash = Poseidon(TAG_DAILY, domainHash(domain), day)', () => { says('`Poseidon(TAG_DAILY, domainHash(domain), day)`'); assert.equal(H.contextHash(dom, day), H.hash3(H.TAG_DAILY, H.domainHash(dom), BigInt(day))); });
check('Nf_day = Poseidon(ms, contextHash), Nf = Poseidon(ms, domainHash)', () => {
  says('Nf_day = Poseidon(ms, contextHash)'); says('Nf = Poseidon(ms, domainHash)');
  assert.equal(sdk.NullifierManager.deriveDailyNullifier(ms, dom, day).nullifierRaw, H.hash2(ms, H.contextHash(dom, day)));
  assert.equal(H.deriveNullifier(ms, H.domainHash(dom)), H.hash2(ms, H.domainHash(dom)));
});
check('TAG_DAILY is the ASCII text HALP_DAILY_V1', () => { says('`TAG_DAILY` is the ASCII text `HALP_DAILY_V1`'); assert.equal(H.TAG_DAILY, BigInt('0x' + Buffer.from('HALP_DAILY_V1').toString('hex'))); });
check('2026-12-26 is day 20813; day = floor(unix seconds / 86400)', () => { says('2026-12-26 is day 20813'); says('floor(unix seconds / 86400), UTC'); const t = Date.parse('2026-12-26T13:00:00Z'); assert.equal(sdk.utcDay(t), 20813); assert.equal(sdk.utcDay(t), Math.floor(t / 1000 / 86400)); });
check('grace 5 minutes; bans pruned 10 minutes after the day', () => {
  says('accepted within 5 minutes of midnight'); says('deleted 10 minutes after the day ends'); assert.equal(sdk.DAY_GRACE_MS, 300000);
  assert.equal(verifierService().r('services/daily-bans.ts').PRUNE_AFTER_MS, 600000);
});
check('both ends use the same function; permanent = domainHash', () => { assert.equal(H.scopeHash(dom, 'permanent'), H.domainHash(dom)); assert.equal(H.scopeHash(dom, 'daily', day), H.contextHash(dom, day)); });
const vs = verifierService();
const cm = new vs.ChallengeManager();
const chd = await quiet(() => cm.generateChallenge({ domain: dom, idScope: 'daily' })), chp = await quiet(() => cm.generateChallenge({ domain: dom }));
check('challenge fields: idScope and day for daily only', () => { assert.deepEqual([chd.idScope, chd.day], ['daily', sdk.utcDay(chd.createdAt)]); assert.ok(!('idScope' in chp) && !('day' in chp)); });
check('the wire field is still called domainHash and the label is still V4', () => { says('**in the field `domainHash`**'); assert.ok(readFileSync(resolve(SDK, 'src/auth-orchestrator.ts'), 'utf8').includes("'HALP_AUTH_V4'")); });
check('every e2e case and test file it names exists', () => {
  const src = readFileSync(resolve(SDK, 'e2e-halp.mjs'), 'utf8');
  const sec = md.slice(md.indexOf('### 5.7'), md.indexOf('### 5.8'));
  const names = [...sec.matchAll(/`([A-Za-z0-9-]+)`/g)].map((m) => m[1]).filter((x) => /(Rejected|Refused|Expires|Accepts|Nullifier|AnotherDay)$/.test(x) || /^splice/.test(x));
  assert.ok(names.length > 25);
  for (const x of names) assert.ok(src.includes(`out.${x} =`), x);
  for (const t of ['daily-login', 'daily-ids', 'ban-check', 'ms-leak']) assert.ok(existsSync(resolve(SDK, `test/${t}.test.mjs`)) || existsSync(resolve(SDK, `test/${t}.test.ts`)), t);
  const e2e = readJson(resolve(ROOT, 'scratch/daily-ids/measure/halp-1core/bench-results.json'));
  says('22 cases, and 9 more for daily IDs'); assert.equal(Object.keys(e2e.negativeTests).length, 22); assert.equal(Object.keys(e2e.dailyCases).length, 9);
  assert.ok([...Object.values(e2e.negativeTests), ...Object.values(e2e.dailyCases)].every((x) => x === true));
});
check('files it names exist', () => { for (const f of ['wallet-sdk/src/id-scope.ts', 'verifier-service/src/services/daily-bans.ts', 'docs/daily-ids.md']) assert.ok(existsSync(resolve(ROOT, f)), f); });
console.log(`\n${n} checks passed`);
process.exit(0);
