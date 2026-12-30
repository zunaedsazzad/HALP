//! The rebuilt circuit accepts an honest age proof and refuses each kind of cheating; then one real proof end to end.
use bellpepper_core::{ConstraintSystem, Index, LinearCombination, SynthesisError, Variable};
use ff::Field;
use p256::ecdsa::SigningKey;
use rand::rngs::OsRng;
use std::sync::Arc;
use vega_bench::*;
use vega_prover::{traits::circuit::VegaCircuit, vega_mc_zkp::VegaMcZkSNARK};

/// Counts constraints and checks each one as it is added.
struct Check { inp: Vec<F>, aux: Vec<F>, n: usize, bad: usize }
impl Check { fn eval(&self, l: &LinearCombination<F>) -> F { l.iter().map(|(v, c)| *c * match v.get_unchecked() { Index::Input(i) => self.inp[i], Index::Aux(i) => self.aux[i] }).sum() } }
impl ConstraintSystem<F> for Check {
    type Root = Self;
    fn alloc<G: FnOnce() -> Result<F, SynthesisError>, A: FnOnce() -> R, R: Into<String>>(&mut self, _: A, f: G) -> Result<Variable, SynthesisError> { self.aux.push(f()?); Ok(Variable::new_unchecked(Index::Aux(self.aux.len() - 1))) }
    fn alloc_input<G: FnOnce() -> Result<F, SynthesisError>, A: FnOnce() -> R, R: Into<String>>(&mut self, _: A, f: G) -> Result<Variable, SynthesisError> { self.inp.push(f()?); Ok(Variable::new_unchecked(Index::Input(self.inp.len() - 1))) }
    fn enforce<A: FnOnce() -> R, R: Into<String>, X: FnOnce(LinearCombination<F>) -> LinearCombination<F>, Y: FnOnce(LinearCombination<F>) -> LinearCombination<F>, Z: FnOnce(LinearCombination<F>) -> LinearCombination<F>>(&mut self, _: A, a: X, b: Y, c: Z) {
        let z = LinearCombination::zero; let (a, b, c) = (self.eval(&a(z())), self.eval(&b(z())), self.eval(&c(z()))); self.n += 1; if a * b != c { self.bad += 1 }
    }
    fn push_namespace<N: Into<String>, M: FnOnce() -> N>(&mut self, _: M) {}
    fn pop_namespace(&mut self) {}
    fn get_root(&mut self) -> &mut Self { self }
}
fn sat<C: VegaCircuit<E>>(c: &C) -> (bool, usize) {
    let mut cs = Check { inp: vec![F::ONE], aux: vec![], n: 0, bad: 0 };
    let ch: Vec<F> = (0..c.num_challenges()).map(|_| F::random(&mut OsRng)).collect();
    let s = c.shared(&mut cs).unwrap(); let p = c.precommitted(&mut cs, &s).unwrap(); c.synthesize(&mut cs, &s, &p, Some(&ch)).unwrap();
    (cs.bad == 0, cs.n)
}
const T: &str = "2035-08-17T12:34:56Z";
fn cred(len: usize, birth: &str, until: &str) -> Holder {
    let device = SigningKey::random(&mut OsRng);
    Holder { c: Credential::new(16, len, &SigningKey::random(&mut OsRng), &device, birth, until).into(), device }
}
fn all(h: &Holder, core: &Core) -> bool { sat(core).0 && h.steps().iter().all(|s| sat(s).0) }

#[test] fn honest_at_many_lengths() { for len in [500, 503, 504, 512, 700, 887] { let h = cred(len, "1980-06-15", T); assert!(all(&h, &h.login()), "{len}"); } }
#[test] fn age_and_expiry() {
    let ok = |b: &str, u: &str| { let h = cred(600, b, u); sat(&h.login()).0 }; // today is 2026-12-30
    assert!(ok("2008-12-30", T)); assert!(!ok("2008-12-31", T)); assert!(!ok("2015-01-01", T));
    assert!(ok("1980-06-15", "2026-12-31T00:00:00Z")); assert!(!ok("1980-06-15", "2026-12-30T00:00:00Z"));
}
#[test] fn device_binding() {
    let h = cred(600, "1980-06-15", T); let other = h.login();
    let mut c = h.login(); c.device_sig = other.device_sig.clone(); assert!(!sat(&c).0, "signature of another nonce");
    let mut c = h.login(); c.device_sig = sign(&SigningKey::random(&mut OsRng), &c.nonce_digest); assert!(!sat(&c).0, "another device");
}
#[test] fn issuer_signature() {
    let h = cred(600, "1980-06-15", T);
    let mut c = (*h.c).clone(); c.issuer_pk = cred(600, "1980-06-15", T).c.issuer_pk; let mut k = h.login(); k.c = c.into(); assert!(!sat(&k).0, "another issuer");
    let mut c = (*h.c).clone(); c.msg[5] ^= 1; c.rehash(); let c = Arc::new(c); let mut k = h.login(); k.c = c; assert!(!sat(&k).0, "changed MSO");
}
#[test] fn changed_birth_date_and_hidden_changes() {
    let h = cred(600, "2015-06-15", T); let y = h.c.at[3] + 46;
    let mut c = (*h.c).clone(); c.msg[y..y + 4].copy_from_slice(b"1980"); let stale = Arc::new(c.clone()); c.rehash();
    let mut k = h.login(); k.c = c.into(); assert!(!sat(&k).0, "item no longer matches the digest in the MSO");
    let mut k = h.login(); k.c = stale.clone(); assert!(sat(&k).0, "the core alone does not hash");
    assert!((0..16).any(|i| !sat(&Step { c: stale.clone(), i }).0), "the step circuits catch it");
}
#[test] fn field_outside_the_message() {
    let h = cred(400, "1980-06-15", "2020-08-17T12:34:56Z"); // expired; a valid-looking field is planted behind the signed bytes
    let mut c = (*h.c).clone(); let f = c.msg[c.at[1]..][..33].to_vec(); c.msg[600..633].copy_from_slice(&f); c.msg[613..617].copy_from_slice(b"2035"); c.at[1] = 600; c.rehash();
    let h = Holder { c: c.into(), device: h.device }; assert!(!all(&h, &h.login()));
}
#[test] fn sizes() {
    let h = Holder::new(32, 1900); let (s, c) = (sat(&h.steps()[3]), sat(&h.login())); println!("32 blocks: step {} core {}", s.1, c.1);
    let h = Holder::new(16, 876); println!("16 blocks: step {} core {}", sat(&h.steps()[3]).1, sat(&h.login()).1);
    assert!(s.0 && c.0 && s.1 <= 1 << 15 && c.1 <= 1 << 15);
}
#[test] fn proof_end_to_end() {
    let h = Holder::new(16, 800); let (steps, k1, k2) = (h.steps(), h.login(), h.login());
    let (pk, vk) = VegaMcZkSNARK::<E>::setup(&steps[0], &k1, 16).unwrap();
    let prep = VegaMcZkSNARK::prep_prove(&pk, &steps, &k1, false).unwrap();
    let (p1, prep) = VegaMcZkSNARK::prove(&pk, &steps, &k1, prep, false).unwrap(); let (p2, prep) = VegaMcZkSNARK::prove(&pk, &steps, &k2, prep, false).unwrap();
    for (p, k) in [(&p1, &k1), (&p2, &k2)] { let (si, co) = p.verify(&vk, 16).unwrap(); assert_eq!(co, k.public_values().unwrap()); for (i, s) in si.iter().enumerate() { assert_eq!(s, &vec![F::from(i as u64)]); } }
    // another holder can use the same key (lengths are hidden); a wrong device signature does not verify
    let g = Holder::new(16, 555); let k = g.login(); let q = VegaMcZkSNARK::prep_prove(&pk, &g.steps(), &k, false).unwrap();
    assert!(VegaMcZkSNARK::prove(&pk, &g.steps(), &k, q, false).unwrap().0.verify(&vk, 16).is_ok());
    let mut bad = h.login(); bad.device_sig = k1.device_sig.clone();
    assert!(!matches!(VegaMcZkSNARK::prove(&pk, &steps, &bad, prep, false).map(|(p, _)| p.verify(&vk, 16).is_ok()), Ok(true)));
}
