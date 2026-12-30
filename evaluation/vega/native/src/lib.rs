//! Vega's multi-circuit age proof over an mDL (Kaviani, Setty, IEEE S&P 2026, Figs. 4-9), rebuilt from the paper.
#![allow(deprecated)]
//!
//! The authors publish the prover (github.com/microsoft/vega-prover) but not the credential circuits, so this file is
//! OURS and the authors have not checked it. It is written to measure cost, not for use: docs/vega-comparison.md §7 lists the gaps.
//!
//! B blocks of 64 bytes: B-2 for the MSO, 2 for the birth_date item. 1920-byte MSO: B = 32. 896 bytes: B = 16.
//!   shared        all message bytes and all intermediate digests (32-bit words)
//!   step i        one SHA-256 compression: H_(i+1) = compress(H_i, M_i), the block picked by a one-hot vector (Fig. 4)
//!   core, reused  digest selection (Fig. 5), issuer signature (Fig. 6), field values, prefixes, birth_date digest
//!   core, online  the lookup argument, device signature, expiry and age against today's date (Figs. 7 and 9b)
use bellpepper::gadgets::{sha256::sha256_compression_function, uint32::UInt32};
use bellpepper_core::{boolean::{AllocatedBit, Boolean}, num::AllocatedNum, ConstraintSystem, LinearCombination, SynthesisError};
#[allow(unused_imports)]
use ff::{Field, PrimeField};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use p256::elliptic_curve::{point::Double, sec1::ToEncodedPoint};
use rand::{rngs::OsRng, Rng, RngCore};
use sha2::{Digest, Sha256};
use vega_prover::{provider::T256HyraxEngine, traits::{circuit::VegaCircuit, Engine}};

pub type E = T256HyraxEngine;
pub type F = <E as Engine>::Scalar;
type Res<T> = Result<T, SynthesisError>;
const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const B_HEX: &str = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
const DOB_BLOCKS: usize = 2;

// ---------------------------------------------------------------- values and linear combinations
fn hex(s: &str) -> [u8; 32] { std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()) }
/// Big-endian bytes to a field element, reduced modulo p.
pub fn fe(b: &[u8]) -> F { b.iter().fold(F::ZERO, |a, x| a * F::from(256) + F::from(*x as u64)) }
fn be(x: F) -> [u8; 32] { let mut r: [u8; 32] = x.to_repr().as_ref().try_into().unwrap(); r.reverse(); r }
fn bits_of(b: &[u8]) -> Vec<bool> { b.iter().flat_map(|x| (0..8).rev().map(move |i| x >> i & 1 == 1)).collect() }

/// A linear combination together with its value. Additions cost no constraint.
#[derive(Clone)]
struct V { lc: LinearCombination<F>, v: F }
impl V {
    fn k<CS: ConstraintSystem<F>>(c: F) -> V { V { lc: LinearCombination::zero() + (c, CS::one()), v: c } }
    fn n(a: &AllocatedNum<F>) -> V { V { lc: LinearCombination::zero() + a.get_variable(), v: a.get_value().unwrap_or(F::ZERO) } }
    fn zero() -> V { V { lc: LinearCombination::zero(), v: F::ZERO } }
    fn add(&self, o: &V) -> V { V { lc: self.lc.clone() + &o.lc, v: self.v + o.v } }
    fn sub(&self, o: &V) -> V { V { lc: self.lc.clone() - &o.lc, v: self.v - o.v } }
    fn mul(&self, c: F) -> V { V { lc: LinearCombination::zero() + (c, &self.lc), v: self.v * c } }
    fn alloc<CS: ConstraintSystem<F>>(cs: &mut CS, v: F) -> Res<V> { Ok(V::n(&AllocatedNum::alloc(cs.namespace(|| "v"), || Ok(v))?)) }
}
fn enforce<CS: ConstraintSystem<F>>(cs: &mut CS, a: &V, b: &V, c: &V) { cs.enforce(|| "e", |_| a.lc.clone(), |_| b.lc.clone(), |_| c.lc.clone()) }
fn eq<CS: ConstraintSystem<F>>(cs: &mut CS, a: &V, b: &V) { enforce(cs, &a.sub(b), &V::k::<CS>(F::ONE), &V::zero()) }
fn times<CS: ConstraintSystem<F>>(cs: &mut CS, a: &V, b: &V) -> Res<V> { let c = V::alloc(cs, a.v * b.v)?; enforce(cs, a, b, &c); Ok(c) }
/// a / b, for b that is not zero.
fn div<CS: ConstraintSystem<F>>(cs: &mut CS, a: &V, b: &V) -> Res<V> {
    let c = V::alloc(cs, a.v * b.v.invert().unwrap_or(F::ZERO))?; enforce(cs, &c, b, a); Ok(c)
}
fn bit<CS: ConstraintSystem<F>>(cs: &mut CS, b: bool) -> Res<V> {
    let b = V::alloc(cs, F::from(b as u64))?; enforce(cs, &b, &V::k::<CS>(F::ONE).sub(&b), &V::zero()); Ok(b)
}
fn pack(bits: &[V], base: u64) -> V { // most significant first; one pass, so the combination stays linear in size
    let (mut c, mut lc, mut v) = (F::ONE, LinearCombination::zero(), F::ZERO);
    for b in bits.iter().rev() { lc = lc + (c, &b.lc); v += b.v * c; c *= F::from(base); }
    V { lc, v }
}
/// n bits of x, most significant first; also the check that x < 2^n.
fn bits<CS: ConstraintSystem<F>>(cs: &mut CS, x: &V, n: usize) -> Res<Vec<V>> {
    let all = bits_of(&be(x.v));
    let b = all[256 - n..].iter().map(|b| bit(cs, *b)).collect::<Res<Vec<_>>>()?;
    let p = pack(&b, 2); eq(cs, &p, x); Ok(b)
}
fn one_hot<CS: ConstraintSystem<F>>(cs: &mut CS, n: usize, at: usize) -> Res<(Vec<V>, V)> {
    let b = (0..n).map(|j| bit(cs, j == at)).collect::<Res<Vec<_>>>()?;
    let sum = b.iter().fold(V::zero(), |a, x| a.add(x)); eq(cs, &sum, &V::k::<CS>(F::ONE));
    let idx = b.iter().enumerate().fold(V::zero(), |a, (j, x)| a.add(&x.mul(F::from(j as u64))));
    Ok((b, idx))
}

// ---------------------------------------------------------------- ECDSA over P-256, native in this field (Fig. 6)
type P = (V, V);
fn point_k<CS: ConstraintSystem<F>>(p: (F, F)) -> P { (V::k::<CS>(p.0), V::k::<CS>(p.1)) }
fn coords(p: p256::ProjectivePoint) -> (F, F) { let e = p.to_affine().to_encoded_point(false); (fe(e.x().unwrap()), fe(e.y().unwrap())) }
/// Incomplete addition, 3 constraints.
fn add<CS: ConstraintSystem<F>>(cs: &mut CS, p: &P, q: &P) -> Res<P> {
    let l = div(cs, &q.1.sub(&p.1), &q.0.sub(&p.0))?;
    let l2 = times(cs, &l, &l)?; let x = l2.sub(&p.0).sub(&q.0);
    let t = times(cs, &l, &p.0.sub(&x))?; Ok((x, t.sub(&p.1)))
}
/// Doubling, 4 constraints.
fn dbl<CS: ConstraintSystem<F>>(cs: &mut CS, p: &P) -> Res<P> {
    let xx = times(cs, &p.0, &p.0)?;
    let l = div(cs, &xx.mul(F::from(3)).sub(&V::k::<CS>(F::from(3))), &p.1.mul(F::from(2)))?;
    let l2 = times(cs, &l, &l)?; let x = l2.sub(&p.0.mul(F::from(2)));
    let t = times(cs, &l, &p.0.sub(&x))?; Ok((x, t.sub(&p.1)))
}
struct Offset { t: (F, F), minus_t256: (F, F), minus_t257: (F, F) }
/// A fixed start point T with no zero cases for honest inputs: k*P is computed as 2^256*T + k*P.
fn offset() -> &'static Offset {
    static O: std::sync::OnceLock<Offset> = std::sync::OnceLock::new();
    O.get_or_init(|| {
        let s = <p256::Scalar as p256::elliptic_curve::ops::Reduce<p256::U256>>::reduce_bytes(&Sha256::digest(b"vega-bench offset"));
        let t = p256::ProjectivePoint::GENERATOR * s;
        let t256 = (0..256).fold(t, |a, _| a.double());
        Offset { t: coords(t), minus_t256: coords(-t256), minus_t257: coords(-t256.double()) }
    })
}
/// 2^256*T + k*P by double-and-add, 9 constraints for each of the 256 bits.
fn mul<CS: ConstraintSystem<F>>(cs: &mut CS, k: &[V], p: &P) -> Res<P> {
    let mut a = point_k::<CS>(offset().t);
    for b in k {
        let d = dbl(cs, &a)?; let s = add(cs, &d, p)?;
        let x = times(cs, b, &s.0.sub(&d.0))?; let y = times(cs, b, &s.1.sub(&d.1))?;
        a = (V::alloc(cs, d.0.v + x.v)?, V::alloc(cs, d.1.v + y.v)?); // fresh variables keep the combinations short
        eq(cs, &a.0, &d.0.add(&x)); eq(cs, &a.1, &d.1.add(&y));
    }
    Ok(a)
}
/// Appendix A: 0 < x < n, one constraint per bit.
fn below_n<CS: ConstraintSystem<F>>(cs: &mut CS, x: &V) -> Res<Vec<V>> {
    let b = bits(cs, x, 256)?; let one = V::k::<CS>(F::ONE);
    let (mut e, mut lt) = (one.clone(), V::zero());
    for (b, n) in b.iter().zip(bits_of(&hex(N_HEX))) {
        if n { let t = times(cs, &e, b)?; lt = lt.add(&e).sub(&t); e = t; } else { e = times(cs, &e, &one.sub(b))?; }
    }
    eq(cs, &lt, &one); let i = V::alloc(cs, x.v.invert().unwrap_or(F::ZERO))?; enforce(cs, x, &i, &one);
    Ok(b)
}
fn on_curve<CS: ConstraintSystem<F>>(cs: &mut CS, p: &P) -> Res<()> {
    let xx = times(cs, &p.0, &p.0)?;
    let y2 = times(cs, &p.1, &p.1)?; let r = y2.sub(&V::k::<CS>(fe(&hex(B_HEX))));
    enforce(cs, &xx.sub(&V::k::<CS>(F::from(3))), &p.0, &r); Ok(())
}
#[derive(Clone, Debug)]
pub struct Sig { r: [u8; 32], sinv: [u8; 32] }
pub fn sign(k: &SigningKey, digest: &[u8; 32]) -> Sig {
    let s: Signature = k.sign_prehash(digest).unwrap();
    let inv: p256::Scalar = Option::from(s.s().invert()).unwrap();
    Sig { r: s.r().to_bytes().into(), sinv: inv.to_bytes().into() }
}
/// sinv * (z*G + r*Q) has x-coordinate r modulo n. z is given as 256 bits.
fn ecdsa<CS: ConstraintSystem<F>>(cs: &mut CS, sig: &Sig, z: &[V], q: &P) -> Res<()> {
    let o = offset();
    on_curve(cs, q)?;
    let r = V::alloc(cs, fe(&sig.r))?; let sinv = V::alloc(cs, fe(&sig.sinv))?;
    let (rb, sb) = (below_n(cs, &r)?, below_n(cs, &sinv)?);
    let g = point_k::<CS>(coords(p256::ProjectivePoint::GENERATOR));
    let p1 = mul(cs, z, &g)?; let p2 = mul(cs, &rb, q)?;
    let p3 = add(cs, &p1, &p2)?; let p3 = add(cs, &p3, &point_k::<CS>(o.minus_t257))?;
    let x = mul(cs, &sb, &p3)?; let x = add(cs, &x, &point_k::<CS>(o.minus_t256))?.0;
    let c = bit(cs, x.v != r.v)?; // the quotient is 0 or 1 because p < 2n
    eq(cs, &x.sub(&c.mul(fe(&hex(N_HEX)))), &r); Ok(())
}

// ---------------------------------------------------------------- the credential
/// A synthetic mDL: the CBOR fields the circuit reads, in the real encoding, surrounded by filler.
#[derive(Clone, Debug)]
pub struct Credential {
    pub blocks: usize,
    pub msg: Vec<u8>,       // the padded MSO, zeros, then the padded birth_date item; 64 * blocks bytes
    pub h: Vec<[u32; 8]>,   // the digest after each block
    pub len: [usize; 2],    // true lengths of the two messages
    pub at: [usize; 4],     // where each field starts in msg
    pub issuer_sig: Sig,
    pub issuer_pk: (F, F),
}
const FIELD: [usize; 4] = [85, 33, 35, 66]; // deviceKey, validUntil (both as in Fig. 8), digest entry, birth_date item
fn known(f: usize) -> Vec<Option<u8>> { // the prefix bytes; None = data
    let s = |x: &[u8]| x.iter().map(|b| Some(*b)).collect::<Vec<_>>();
    let mut v = vec![];
    match f {
        0 => { v.extend(s(b"\x69deviceKey\xa4\x01\x02\x20\x01\x21\x58\x20")); v.extend([None; 32]); v.extend(s(b"\x22\x58\x20")); v.extend([None; 32]); }
        1 => { v.extend(s(b"\x6avalidUntil\xc0\x74")); v.extend([None; 20]); }
        2 => { v.push(None); v.extend(s(b"\x58\x20")); v.extend([None; 32]); }
        _ => { v.extend(s(b"\x71elementIdentifier\x6abirth_date\x6celementValue\xd9\x03\xec\x6a")); v.extend([None; 10]); v.extend(s(b"\x68digestID")); v.push(None); }
    }
    assert_eq!(v.len(), FIELD[f]); v
}
fn fill(f: usize, data: &[u8]) -> Vec<u8> { let mut d = data.iter(); known(f).iter().map(|b| b.unwrap_or_else(|| *d.next().unwrap())).collect() }
fn compress(h: [u32; 8], b: &[u8]) -> [u32; 8] { let mut h = h; sha2::compress256(&mut h, &[*sha2::digest::generic_array::GenericArray::from_slice(b)]); h }
impl Credential {
    pub fn new(blocks: usize, mso_len: usize, issuer: &SigningKey, device: &SigningKey, birth: &str, until: &str) -> Self {
        let mso_max = 64 * (blocks - DOB_BLOCKS); assert!(mso_len + 9 <= mso_max);
        let mut rng = OsRng; let id = 7u8;
        let mut dob = b"\xa4\x66random\x50".to_vec(); let mut salt = [0u8; 16]; rng.fill_bytes(&mut salt); dob.extend(salt);
        let dob_at = dob.len(); let mut d = birth.as_bytes().to_vec(); d.push(id); dob.extend(fill(3, &d));
        let pk = device.verifying_key().to_encoded_point(false);
        let mut mso = vec![0u8; mso_len]; rng.fill_bytes(&mut mso); // filler: the other digests of a real MSO look random too
        let at = [mso_len / 2, mso_len - 60, 60 + rng.gen_range(0..100)];
        mso[at[0]..][..85].copy_from_slice(&fill(0, &[pk.x().unwrap().as_slice(), pk.y().unwrap()].concat()));
        mso[at[1]..][..33].copy_from_slice(&fill(1, until.as_bytes()));
        mso[at[2]..][..35].copy_from_slice(&fill(2, &[&[id][..], &Sha256::digest(&dob)].concat()));
        let pad = |m: &[u8], to: usize| { let mut p = m.to_vec(); p.push(0x80); while p.len() % 64 != 56 { p.push(0) } p.extend((8 * m.len() as u64).to_be_bytes()); p.resize(to, 0); p };
        let msg = [pad(&mso, mso_max), pad(&dob, 64 * DOB_BLOCKS)].concat();
        let ipk = issuer.verifying_key().to_encoded_point(false);
        let mut c = Self { blocks, msg, h: vec![], len: [mso_len, dob.len()], at: [at[0], at[1], at[2], mso_max + dob_at],
            issuer_sig: sign(issuer, &Sha256::digest(&mso).into()), issuer_pk: (fe(ipk.x().unwrap()), fe(ipk.y().unwrap())) };
        c.rehash(); c
    }
    /// Recomputes the digest chain after a change of `msg` (used by the tests to cheat).
    pub fn rehash(&mut self) {
        self.h.clear();
        for (i, b) in self.msg.chunks(64).enumerate() { let p = if i == 0 || i == self.blocks - DOB_BLOCKS { IV } else { self.h[i - 1] }; self.h.push(compress(p, b)); }
    }
}
/// Bytes, then digest words. The same variables in every circuit, committed once.
fn alloc_shared<CS: ConstraintSystem<F>>(cs: &mut CS, c: &Credential) -> Res<Vec<AllocatedNum<F>>> {
    c.msg.iter().map(|b| *b as u64).chain(c.h.iter().flatten().map(|w| *w as u64))
        .map(|x| AllocatedNum::alloc(cs.namespace(|| "s"), || Ok(F::from(x)))).collect()
}

// ---------------------------------------------------------------- step circuit (Fig. 4)
#[derive(Clone, Debug)]
pub struct Step { pub c: std::sync::Arc<Credential>, pub i: usize }
impl VegaCircuit<E> for Step {
    fn public_values(&self) -> Res<Vec<F>> { Ok(vec![F::from(self.i as u64)]) }
    fn shared<CS: ConstraintSystem<F>>(&self, cs: &mut CS) -> Res<Vec<AllocatedNum<F>>> { alloc_shared(cs, &self.c) }
    fn precommitted<CS: ConstraintSystem<F>>(&self, cs: &mut CS, sh: &[AllocatedNum<F>]) -> Res<Vec<AllocatedNum<F>>> {
        let (c, i, n) = (&*self.c, self.i, self.c.blocks); let one = CS::one();
        let (hot, idx) = one_hot(cs, n, i)?;
        let pi = AllocatedNum::alloc_input(cs.namespace(|| "i"), || Ok(F::from(i as u64)))?; eq(cs, &idx, &V::n(&pi));
        let alloc = |cs: &mut CS, bytes: &[u8]| bits_of(bytes).into_iter().map(|b| Ok(Boolean::from(AllocatedBit::alloc(cs.namespace(|| "b"), Some(b))?))).collect::<Res<Vec<_>>>();
        let num = |b: &[Boolean]| { let (mut k, mut lc, mut v) = (F::ONE, LinearCombination::zero(), F::ZERO);
            for x in b.iter().rev() { lc = lc + &x.lc(one, k); if x.get_value().unwrap_or(false) { v += k } k = k.double(); } V { lc, v } };
        let block = alloc(cs, &c.msg[64 * i..64 * i + 64])?;
        for (k, byte) in block.chunks(8).enumerate() { let m = num(byte); for j in 0..n { enforce(cs, &hot[j], &V::n(&sh[64 * j + k]).sub(&m), &V::zero()); } }
        let first = |j: usize| j == 0 || j == n - DOB_BLOCKS;
        let prev = if first(i) { IV } else { c.h[i - 1] };
        let prev = alloc(cs, &prev.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<_>>())?;
        let word = |j: usize, w: usize| V::n(&sh[64 * n + 8 * j + w]);
        for (w, b) in prev.chunks(32).enumerate() { let m = num(b);
            for j in 0..n { let s = if first(j) { V::k::<CS>(F::from(IV[w] as u64)) } else { word(j - 1, w) }; enforce(cs, &hot[j], &s.sub(&m), &V::zero()); } }
        let prev = prev.chunks(32).map(UInt32::from_bits_be).collect::<Vec<_>>();
        let next = sha256_compression_function(cs.namespace(|| "sha"), &block, &prev)?;
        for (w, x) in next.into_iter().enumerate() { let m = num(&x.into_bits_be()); for j in 0..n { enforce(cs, &hot[j], &word(j, w).sub(&m), &V::zero()); } }
        Ok(vec![])
    }
    fn num_challenges(&self) -> usize { 0 }
    fn synthesize<CS: ConstraintSystem<F>>(&self, _: &mut CS, _: &[AllocatedNum<F>], _: &[AllocatedNum<F>], _: Option<&[F]>) -> Res<()> { Ok(()) }
}

// ---------------------------------------------------------------- core circuit (Figs. 5-7 and 9b)
#[derive(Clone, Debug)]
pub struct Core { pub c: std::sync::Arc<Credential>, pub device_sig: Sig, pub nonce_digest: [u8; 32], pub today: u64, pub age: u64 }
impl Core {
    /// (address, length) of the nine looked-up runs: four fields, then 0x80 and the bit length of each message.
    fn runs(c: &Credential) -> Vec<(usize, usize)> {
        let mut r: Vec<_> = (0..4).map(|f| (c.at[f], FIELD[f])).collect();
        for (base, len) in [(0, c.len[0]), (64 * (c.blocks - DOB_BLOCKS), c.len[1])] { r.push((base + len, 1)); r.push((base + (len + 9).div_ceil(64) * 64 - 8, 8)); }
        r
    }
}
impl VegaCircuit<E> for Core {
    /// Issuer key, device digest (two halves), today, age limit.
    fn public_values(&self) -> Res<Vec<F>> {
        Ok(vec![self.c.issuer_pk.0, self.c.issuer_pk.1, fe(&self.nonce_digest[..16]), fe(&self.nonce_digest[16..]), F::from(self.today), F::from(self.age)])
    }
    fn shared<CS: ConstraintSystem<F>>(&self, cs: &mut CS) -> Res<Vec<AllocatedNum<F>>> { alloc_shared(cs, &self.c) }

    /// Everything that does not depend on the website. Returns what `synthesize` needs, in the order read there.
    fn precommitted<CS: ConstraintSystem<F>>(&self, cs: &mut CS, sh: &[AllocatedNum<F>]) -> Res<Vec<AllocatedNum<F>>> {
        let c = &*self.c; let n = c.blocks; let mut out = vec![];
        let runs = Self::runs(c); let mut mult = vec![0u64; 64 * n];
        let num = |cs: &mut CS, v: F| AllocatedNum::alloc(cs.namespace(|| "n"), || Ok(v));
        // looked-up values: free witnesses here, tied to the message by the lookup in `synthesize`
        let (mut addr, mut vals) = (vec![], vec![]);
        for (a, len) in &runs {
            let x = num(cs, F::from(*a as u64))?; addr.push(V::n(&x)); out.push(x);
            let mut r = vec![]; for k in 0..*len { mult[a + k] += 1; let x = num(cs, F::from(c.msg[a + k] as u64))?; r.push(V::n(&x)); out.push(x); }
            vals.push(r);
        }
        for f in 0..4 { for (v, k) in vals[f].iter().zip(known(f)) { if let Some(k) = k { eq(cs, v, &V::k::<CS>(F::from(k as u64))); } } }
        // digest selection, padding and field ranges for both messages
        let mut digest = vec![];
        for (m, (base, cnt)) in [(0, n - DOB_BLOCKS), (n - DOB_BLOCKS, DOB_BLOCKS)].into_iter().enumerate() {
            let (hot, d) = one_hot(cs, cnt, (c.len[m] + 9).div_ceil(64) - 1)?;
            let words = (0..8).map(|w| { let mut s = V::zero(); for j in 0..cnt { s = s.add(&times(cs, &hot[j], &V::n(&sh[64 * n + 8 * (base + j) + w]))?); } Ok(s) }).collect::<Res<Vec<_>>>()?;
            digest.push(words);
            let start = V::k::<CS>(F::from(64 * base as u64)); let (end, size) = (&addr[4 + 2 * m], &addr[5 + 2 * m]);
            eq(cs, size, &d.mul(F::from(64)).add(&start).add(&V::k::<CS>(F::from(56)))); // the length sits at the end of block d
            bits(cs, &size.sub(end).sub(&V::k::<CS>(F::ONE)), 6)?; // and 0x80 less than one block before it
            eq(cs, &vals[4 + 2 * m][0], &V::k::<CS>(F::from(0x80)));
            let len = pack(&vals[5 + 2 * m], 256); eq(cs, &len, &end.sub(&start).mul(F::from(8)));
            for f in if m == 0 { 0..3 } else { 3..4 } { // every field lies inside the signed message
                bits(cs, &end.sub(&addr[f]).sub(&V::k::<CS>(F::from(FIELD[f] as u64))), 12)?; bits(cs, &addr[f].sub(&start), 12)?;
            }
        }
        // birth_date item: its digest and its digestID are the ones in the MSO
        for w in 0..8 { let x = pack(&vals[2][3 + 4 * w..7 + 4 * w], 256); eq(cs, &x, &digest[1][w]); }
        eq(cs, &vals[2][0], &vals[3][65]);
        // issuer signature on the MSO digest
        let mut z = vec![]; for w in &digest[0] { z.extend(bits(cs, w, 32)?); }
        let (qx, qy) = (num(cs, c.issuer_pk.0)?, num(cs, c.issuer_pk.1)?);
        ecdsa(cs, &c.issuer_sig, &z, &(V::n(&qx), V::n(&qy)))?;
        out.push(qx); out.push(qy);
        for m in mult { out.push(num(cs, F::from(m))?); } // fixed before the challenge
        Ok(out)
    }
    fn num_challenges(&self) -> usize { 2 }

    fn synthesize<CS: ConstraintSystem<F>>(&self, cs: &mut CS, sh: &[AllocatedNum<F>], pre: &[AllocatedNum<F>], ch: Option<&[F]>) -> Res<()> {
        let c = &*self.c; let table = 64 * c.blocks;
        let mut pubs = vec![]; for v in self.public_values()? { pubs.push(V::n(&AllocatedNum::alloc_input(cs.namespace(|| "pub"), || Ok(v))?)); }
        let ch = ch.map(|c| c.to_vec()).unwrap_or(vec![F::ONE; 2]);
        let a = V::n(&AllocatedNum::alloc_input(cs.namespace(|| "alpha"), || Ok(ch[0]))?); let b = V::n(&AllocatedNum::alloc_input(cs.namespace(|| "beta"), || Ok(ch[1]))?);
        let mut it = pre.iter().map(V::n); let (mut vals, mut balance) = (vec![], V::zero());
        // logup: sum over lookups of 1/(alpha - v - beta*addr) = sum over the table of m/(alpha - t - beta*i)
        for (_, len) in Self::runs(c) {
            let addr = it.next().unwrap(); let ba = times(cs, &b, &addr)?; let mut r = vec![];
            for k in 0..len { let v = it.next().unwrap(); let den = a.sub(&v).sub(&ba).sub(&b.mul(F::from(k as u64)));
                balance = balance.add(&div(cs, &V::k::<CS>(F::ONE), &den)?); r.push(v); }
            vals.push(r);
        }
        let q = (it.next().unwrap(), it.next().unwrap()); eq(cs, &q.0, &pubs[0]); eq(cs, &q.1, &pubs[1]);
        for i in 0..table { let m = it.next().unwrap(); let den = a.sub(&V::n(&sh[i])).sub(&b.mul(F::from(i as u64))); balance = balance.sub(&div(cs, &m, &den)?); }
        eq(cs, &balance, &V::zero());
        // device signature with the key found in the MSO
        let coord = |cs: &mut CS, s: &[V]| -> Res<V> { let p = pack(s, 256); let x = V::alloc(cs, p.v)?; eq(cs, &x, &p); Ok(x) };
        let dk = (coord(cs, &vals[0][18..50])?, coord(cs, &vals[0][53..85])?);
        let mut z = bits(cs, &pubs[2], 128)?; z.extend(bits(cs, &pubs[3], 128)?);
        ecdsa(cs, &self.device_sig, &z, &dk)?;
        // dates as the number YYYYMMDD; the issuer is trusted to write digits
        let date = |s: &[V]| pack(&[0, 1, 2, 3, 5, 6, 8, 9].map(|i| s[i].sub(&V::k::<CS>(F::from(48)))), 10);
        bits(cs, &date(&vals[1][13..]).sub(&pubs[4]).sub(&V::k::<CS>(F::ONE)), 27)?; // validUntil > today
        bits(cs, &pubs[4].sub(&date(&vals[3][46..])).sub(&pubs[5].mul(F::from(10_000))), 27)?; // age >= limit
        Ok(())
    }
}

/// One holder: credential, device key and the circuits for a login with a new nonce.
pub struct Holder { pub c: std::sync::Arc<Credential>, pub device: SigningKey }
impl Holder {
    pub fn new(blocks: usize, mso_len: usize) -> Self {
        let device = SigningKey::random(&mut OsRng);
        Self { c: Credential::new(blocks, mso_len, &SigningKey::random(&mut OsRng), &device, "1980-06-15", "2035-08-17T12:34:56Z").into(), device }
    }
    pub fn steps(&self) -> Vec<Step> { (0..self.c.blocks).map(|i| Step { c: self.c.clone(), i }).collect() }
    pub fn login(&self) -> Core {
        let mut nonce = [0u8; 32]; OsRng.fill_bytes(&mut nonce); let d: [u8; 32] = Sha256::digest(nonce).into();
        Core { c: self.c.clone(), device_sig: sign(&self.device, &d), nonce_digest: d, today: 20_261_230, age: 18 }
    }
}
