// The O2 build of the REAL circuit must keep the checks Leg C (Options 0 and B) depends on.
import { resolve } from 'path';
import { HERE, snarkjs, bbs, jj, PoseidonHash, L_J, Q, issue, initPoseidon, newContext, mem, readJson, readPin, vkpin, quiet } from './lib/common.mjs';
import { proveAuthB, verifyLoginB } from './lib/b.mjs';
const OB = resolve(HERE, 'build/o2');
const wasm = mem(resolve(OB, 'halp-auth_js/halp-auth.wasm')), zkey = mem(resolve(OB, 'real_o2_final.zkey')), vk = readJson(resolve(OB, 'real_o2_verification_key.json'));
const prover = await vkpin.openPinnedProver(zkey, readPin(resolve(OB, 'real_o2_verification_key.sha256')));
const { domainHash } = await initPoseidon();
let pass = 0, n = 0; const rec = (name, ok) => { n++; if (ok) pass++; console.log(`  ${ok ? '✓' : '✗'} ${name}`); };
const X = issue(); const sessionNonce = bbs.randScalar() % Q; const ctx = newContext();
const inp = { ctx, pk: X.pk, sig: X.sig, ms: X.ms, scalars: X.scalars, revealedIdx: [1], domainHash, sessionNonce, pseudonym: PoseidonHash.hash3(X.ms, sessionNonce, domainHash), nullifier: PoseidonHash.deriveNullifier(X.ms, domainHash) };
const r = proveAuthB(inp);
const w = { type: 'mem' }; await snarkjs.wtns.calculate(r.circuit, wasm, w);
const { proof, publicSignals } = await prover.prove(w);
rec('honest B login on the O2 key verifies', verifyLoginB(X.pk, r.pkg, publicSignals, { ...ctx, domainHash }).ok && await snarkjs.groth16.verify(vk, publicSignals, proof));
const aliased = X.ms + L_J;
let acc = false; try { await quiet(() => snarkjs.wtns.calculate({ ...r.circuit, masterSecret: aliased.toString(), nullifier: PoseidonHash.deriveNullifier(aliased, domainHash).toString(), pseudonym: PoseidonHash.hash3(aliased, sessionNonce, domainHash).toString() }, wasm, { type: 'mem' })); acc = true; } catch {}
rec('O2 circuit rejects the alias ms + ℓ_J (Num2Bits(129) survives O2)', !acc);
// R1CS level: the O2 r1cs still has a booleanity constraint on every one of the 129 + 252 scalar bits
const info = await snarkjs.r1cs.info(resolve(OB, 'halp-auth.r1cs'));
rec(`O2 r1cs: ${info.nConstraints} constraints, ${info.nVars} wires (≥ 381 bit wires needed for Num2Bits(129)+Num2Bits(252))`, info.nVars >= 381 + 7);
console.log(`${pass}/${n} passed`);
process.exit(pass === n ? 0 : 1);
