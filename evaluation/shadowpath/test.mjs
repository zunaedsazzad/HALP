/** The port accepts honest presentations and refuses the attacks the paper names. Also: what an issuer can link. */
import { readFileSync } from 'fs';
import { join } from 'path';
import { H, OUT, Q, Registry, betaOf, credential, lookup, present, require, rnd } from './lib.mjs';
const snarkjs = require('snarkjs'), log = console.log;
console.log = (...a) => { if (!/Error in template/.test(String(a[0]))) log(...a); };
let failed = 0; const check = (n, ok) => { if (!ok) failed++; log(`${ok ? '✓' : '✗'} ${n}`); };
const wtns = async (i) => { const w = { type: 'mem' }; await snarkjs.wtns.calculate(i, join(OUT, 'shadowpath-smt_js/shadowpath-smt.wasm'), w); return w; };
const accepts = async (i) => { try { await wtns(i); return true; } catch (e) { if (!/Assert Failed/.test(e.message)) throw e; return false; } };

const empty = new Registry(), reg = new Registry(), users = Array.from({ length: 6 }, credential);
for (let i = 0; i < 100; i++) reg.revoke(lookup(credential().vcid));
let ok = true; for (const u of users) ok &&= (await accepts(present(empty, u))) && (await accepts(present(reg, u)));
check('6 valid credentials accepted, with 0 and with 100 revocations', ok);
const taken = users[1], t = lookup(taken.vcid); reg.revoke({ fp: t.fp ^ 1n, idx: t.idx });
check('accepted when another fingerprint sits at the same position', await accepts(present(reg, taken)));
const before = present(reg, users[0]); reg.revoke(lookup(users[0].vcid));
const after = present(reg, users[0]);
check('revoked credential refused under the new root', !(await accepts(after)));
check('revoked credential refused with leaf 0 or its old path', !(await accepts({ ...after, leaf: 0n })) && !(await accepts({ ...before, root: reg.root })));
check('revoked credential refused with another person\'s path', !(await accepts({ ...after, ...reg.path(lookup(users[2].vcid).idx) })));
const good = present(reg, users[2]); let any = false;
for (const k of ['root', 'epoch', 'challenge', 'r', 'beta', 'ls', 'nonce', 'leaf']) any ||= await accepts({ ...good, [k]: (good[k] + 1n) % Q });
any ||= await accepts({ ...good, siblings: good.siblings.map((x, i) => (i === 49 ? x + 1n : x)) });
check('every changed value refused', !any);

const vk = JSON.parse(readFileSync(join(OUT, 'smt.vkey.json'), 'utf8'));
const { proof, publicSignals } = await snarkjs.groth16.prove(join(OUT, 'smt.zkey'), await wtns(good));
check('public signals are (R, e, c, r, beta)', publicSignals.join() === [good.root, good.epoch, good.challenge, good.r, good.beta].join());
check('real proof verifies; refused for another challenge', (await snarkjs.groth16.verify(vk, publicSignals, proof)) && !(await snarkjs.groth16.verify(vk, publicSignals.map((x, i) => (i === 2 ? '5' : x)), proof)));

// Issuer + websites (outside ShadowPath's model, §4.3 and Appendix G): the issuer stores every VCid; (e, c, r, beta) are public.
const issued = users.map((u) => u.vcid), seen = users.slice(1).flatMap((u, i) => [present(reg, u), present(reg, u)].map((x) => ({ who: i + 1, x })));
const found = seen.map(({ x }) => issued.findIndex((id) => betaOf(id, x.challenge, x.epoch, x.r) === x.beta));
check(`desktop relation: an issuer that kept VCid names the credential behind ${found.filter((f, i) => f === seen[i].who).length} of ${seen.length} presentations`, found.every((f, i) => f === seen[i].who));
process.exit(failed ? 1 : 0);
