//! NACRE's level-I field Fp2, p = 3*2^324 - 1, as a field of zo0k. Arithmetic: sqisign-rs, as in the paper (section 10).
//! Reed-Solomon points: the 2-power roots of unity of Fp2 in bit-reversed order, so the first 2^m points are a subgroup.
use sqisign_verify::{Fp2, P324_3};
use std::{iter::Sum, ops::*, sync::OnceLock};
use zo0k::{Digest, Field, Hasher, RsField, hash::Domain};

type E = Fp2<P324_3>;
/// The limbs of an `Fp2`, which is `repr(C)` over two `repr(transparent)` arrays of six words, but not `Copy`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Q([u64; 12]);
const _: () = assert!(size_of::<E>() == size_of::<Q>() && align_of::<E>() == align_of::<Q>() && !std::mem::needs_drop::<E>());
impl Q {
    #[inline(always)]
    fn e(&self) -> &E { unsafe { &*(self as *const Q as *const E) } }
    #[inline(always)]
    fn of(e: E) -> Q { unsafe { std::mem::transmute(e) } }
}
impl Default for Q { fn default() -> Q { Q([0; 12]) } }
impl PartialEq for Q { fn eq(&self, o: &Q) -> bool { self.e().ct_equal(o.e()).into() } } // the limbs are not canonical
impl Eq for Q {}
impl Add for Q { type Output = Q; #[inline(always)] fn add(self, o: Q) -> Q { Q::of(self.e().add(o.e())) } }
impl Sub for Q { type Output = Q; #[inline(always)] fn sub(self, o: Q) -> Q { Q::of(self.e().sub(o.e())) } }
impl Mul for Q { type Output = Q; #[inline(always)] fn mul(self, o: Q) -> Q { Q::of(self.e().mul(o.e())) } }
impl Neg for Q { type Output = Q; fn neg(self) -> Q { Q::of(self.e().neg()) } }
impl AddAssign for Q { #[inline(always)] fn add_assign(&mut self, o: Q) { *self = *self + o } }
impl SubAssign for Q { #[inline(always)] fn sub_assign(&mut self, o: Q) { *self = *self - o } }
impl MulAssign for Q { #[inline(always)] fn mul_assign(&mut self, o: Q) { *self = *self * o } }
impl Sum for Q { fn sum<I: Iterator<Item = Q>>(i: I) -> Q { i.fold(Q::ZERO, Add::add) } }
impl<'a> Sum<&'a Q> for Q { fn sum<I: Iterator<Item = &'a Q>>(i: I) -> Q { i.copied().sum() } }

impl Field for Q {
    const ZERO: Q = Q([0; 12]);
    const ONE: Q = { let mut l = [0; 12]; l[0] = 0x0555_5555_5555_5555; l[5] = 0x10; Q(l) }; // R mod p; checked in the tests
    const BITS: u32 = 651; // 2*log2(3*2^324) = 651.17
    const BYTES: usize = 82;
    const NAME: &'static str = "p324_3^2";
    fn from_integer(n: usize) -> Q { Q::of(E::from_small(n as u64)) }
    fn inverse(self) -> Q { assert_ne!(self, Q::ZERO); Q::of(self.e().inv()) }
    fn square(self) -> Q { Q::of(self.e().sqr()) }
    fn write_bytes(self, b: &mut [u8]) { b.copy_from_slice(self.e().encode().as_ref()) }
    fn from_bytes(b: &[u8]) -> Option<Q> { E::decode(b).map(Q::of) }
    fn sample(mut fill: impl FnMut(&mut [u8])) -> Q {
        let mut b = [0; 82]; // each half has 326 bits: 40 bytes and 6 bits; p > 3/4 * 2^326, so few draws are refused
        loop { fill(&mut b); b[40] &= 63; b[81] &= 63; if let Some(q) = Q::from_bytes(&b) { return q } }
    }
}

const K: u32 = 18; // largest code: 2^18 points
/// point(i) = w^(i with its K bits reversed), w of order 2^K
fn points() -> &'static [Q] {
    static T: OnceLock<Vec<Q>> = OnceLock::new();
    T.get_or_init(|| {
        // p^2 - 1 = 3 * 2^325 * (3*2^323 - 1); raise to (p^2 - 1) / 2^K
        let sq = |mut x: Q, n: u32| { for _ in 0..n { x = x.square() } x };
        let w = (1u64..).find_map(|a| {
            let g = Q::of(E::i_element()) + Q::from_integer(a as usize);
            let h = g.pow(3); let w = sq(sq(h.pow(3), 323) * h.inverse(), 325 - K);
            (sq(w, K - 1) == -Q::ONE).then_some(w)
        }).unwrap();
        let mut t = vec![Q::ONE; 1 << K]; let mut x = Q::ONE;
        for i in 0..1u32 << K { t[(i.reverse_bits() >> (32 - K)) as usize] = x; x *= w }
        t
    })
}
impl RsField for Q {
    fn point(i: usize) -> Q { points()[i] }
    fn encode(c: &[Q], len: usize) -> Vec<Q> {
        let (n, t) = (c.len(), points()); assert!(n <= len && len <= t.len());
        if n == 0 { return vec![Q::ZERO; len] }
        let b = n.next_power_of_two(); let mut v = vec![Q::ZERO; len.div_ceil(b) * b];
        for (j, v) in v.chunks_mut(b).enumerate() {
            v[..n].copy_from_slice(c);
            // on a block of 2h points from s, x^h is point(s/h) on the first half and its negative on the second
            let mut h = b / 2;
            while h > 0 {
                for (k, v) in v.chunks_exact_mut(2 * h).enumerate() {
                    let w = t[j * b / h + 2 * k]; let (r, q) = v.split_at_mut(h);
                    for (r, q) in r.iter_mut().zip(q) { let y = *q * w; let x = *r; *r = x + y; *q = x - y }
                }
                h /= 2;
            }
        }
        v.truncate(len); v
    }
    fn evaluate_at(c: &[Q], i: usize) -> Q { let x = points()[i]; c.iter().rev().fold(Q::ZERO, |v, &c| v * x + c) }
}

/// SHAKE128 with 32-byte digests, the hash of NACRE at level I.
#[derive(Clone)]
pub struct Shake(sha3::Shake128);
impl Hasher for Shake {
    const NAME: &'static str = "shake128";
    fn new(d: Domain) -> Shake { use sha3::digest::Update; let mut h = sha3::Shake128::default(); h.update(&[d as u8; 32]); Shake(h) }
    fn update(&mut self, b: &[u8]) { sha3::digest::Update::update(&mut self.0, b) }
    fn finalize(self) -> Digest { use sha3::digest::{ExtendableOutput, XofReader}; let mut o = [0; 32]; self.0.finalize_xof().read(&mut o); o }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zo0k::Rng;
    #[test]
    fn field() {
        assert_eq!(Q::ONE, Q::of(E::one())); assert_eq!(Q::from_integer(7), (0..7).map(|_| Q::ONE).sum());
        let mut g = Rng::from_seed([3; 32]);
        for _ in 0..200 {
            let (a, b, c): (Q, Q, Q) = (g.field(), g.field(), g.field());
            assert_eq!(a * (b + c), a * b + a * c); assert_eq!((a * b) * c, a * (b * c)); assert_eq!(a - b, a + -b);
            assert_eq!(a * a.inverse(), Q::ONE); assert_eq!(a.square(), a * a); assert_ne!(a, b);
            let mut e = [0; 82]; a.write_bytes(&mut e); assert_eq!(Q::from_bytes(&e), Some(a));
        }
        assert_eq!(Q::from_bytes(&[255; 82]), None);
    }
    #[test]
    fn code() {
        let mut g = Rng::from_seed([4; 32]);
        for (n, len) in [(1, 8), (5, 64), (64, 64), (100, 1000), (190, 32768), (8283, 65536)] {
            let c: Vec<Q> = g.fields(n); let v = Q::encode(&c, len); assert_eq!(v.len(), len);
            for i in (0..len).step_by(len / 8).chain([1, 3, len - 1]) { assert_eq!(v[i], Q::evaluate_at(&c, i), "{n} {len} {i}") }
        }
        let mut p: Vec<Vec<u8>> = (0..4096).map(|i| { let mut e = vec![0; 82]; Q::point(i).write_bytes(&mut e); e }).collect();
        p.sort(); p.dedup(); assert_eq!(p.len(), 4096);
    }
}
