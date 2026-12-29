//! What docs/fab-comparison-plan.md §3 says about the FAB code, checked on the code itself, and the controls that make
//! the benchmark numbers meaningful. Run: cargo test --release
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::crh::{poseidon::constraints::{CRHGadget, CRHParametersVar}, CRHSchemeGadget};
use ark_crypto_primitives::sponge::poseidon::{find_poseidon_ark_and_mds, PoseidonConfig};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_r1cs_std::{convert::ToBitsGadget, eq::EqGadget, fields::fp::FpVar, prelude::*, uint::UInt};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError};
use ark_snark::SNARK;
use fab_bench::*;

const D: usize = 12;

fn poseidon() -> PoseidonConfig<Fr> {
    let (ark, mds) = find_poseidon_ark_and_mds(Fr::MODULUS_BIT_SIZE as u64, 2, 8, 31, 0);
    PoseidonConfig::new(8, 31, 5, mds, ark, 2, 1)
}

/// The published R^block circuit (zkproofs/block.rs), constraint for constraint, with ONE difference in the witness:
/// the six "is odd" bits are all set to 0 instead of being computed.
struct Forged { ps: Fr, seed: Fr, seed2: Fr, root: Fr, lower: Fr, upper: Fr, path: Vec<Fr>, index: u128, x: Fr }
impl ConstraintSynthesizer<Fr> for Forged {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let input = |v: Fr| FpVar::new_input(cs.clone(), || Ok(v));
        let wit = |v: Fr| FpVar::new_witness(cs.clone(), || Ok(v));
        let (ps, seed, seed2, root) = (input(self.ps)?, input(self.seed)?, input(self.seed2)?, input(self.root)?);
        let (lower, upper, x) = (wit(self.lower)?, wit(self.upper)?, wit(self.x)?);
        let path = self.path.iter().map(|p| wit(*p)).collect::<Result<Vec<_>, _>>()?;
        let index = UInt::<128, u128, Fr>::new_witness(cs.clone(), || Ok(self.index))?;
        let params = CRHParametersVar { parameters: poseidon() };
        let h = |a: &FpVar<Fr>, b: &FpVar<Fr>| CRHGadget::<Fr>::evaluate(&params, &[a.clone(), b.clone()]);
        let ps_computed = h(&x, &seed)?;
        let ps2 = h(&x, &seed2)?;
        let mut node = h(&lower, &upper)?;
        let bits = index.to_bits_le()?;
        for (i, p) in path.iter().enumerate() {
            let left = CondSelectGadget::conditionally_select(&bits[i], p, &node)?;
            let right = CondSelectGadget::conditionally_select(&bits[i], &node, p)?;
            node = h(&left, &right)?;
        }
        ps_computed.enforce_equal(&ps)?;
        node.enforce_equal(&root)?;
        let _ = ps2; // used by the published circuit only in the linear part that adds no constraint
        for _ in 0..2 {
            let bit = || Boolean::new_witness(cs.clone(), || Ok(false));
            let (a, b, diff) = (bit()?, bit()?, bit()?);
            (&a ^ &b).enforce_equal(&diff)?;
        }
        Ok(())
    }
}

macro_rules! blocked_user { ($v:ident) => {{
    use $v::*;
    let keys = Keys::new(D);
    let ip = IdentityProvider::new();
    let pk = ip.get_schnorr_public();
    let (user, target, mut trusted) = (register(&ip), realm(D), realm(D));
    let id2 = CryptoUtils::pseudonym(&user.x, &trusted.realm_info.seed);
    trusted.block(&id2).unwrap();
    let trusted = vec![trusted];
    assert!(prove(&keys, &user, &pk, &target, &trusted).is_none(), "the honest client finds no path");
    let (honest, _) = prove(&keys, &user, &pk, &target, &[]).unwrap();
    // any leaf of the list will do: take the one that covers the value 1
    let path = trusted[0].realm_info.acc.get_merkle_proof(vec![1]).unwrap();
    (keys, pk, user, target, trusted, honest, path)
}}}

#[test]
fn f1_published_blocked_user_logs_in() {
    let (keys, pk, user, target, trusted, honest, path) = blocked_user!(published);
    let fr = published::CryptoUtils::bytes_to_fr;
    let forged = Forged {
        ps: fr(&honest.ps), seed: fr(&target.realm_info.seed), seed2: fr(&trusted[0].realm_info.seed), root: path.root,
        lower: path.lower, upper: path.upper, path: path.path.clone(), index: path.index as u128, x: fr(&user.x),
    };
    let proof = Groth16::<Bls12_381>::prove(&keys.block.zk_scheme_keys.proving_key, forged, &mut rand::thread_rng()).unwrap();
    let sent = published::Sent { ps: honest.ps, auth: honest.auth, blocks: vec![proof] };
    assert!(published::verify(&keys, &sent, &pk, &target, &trusted, &mut Login::default()),
        "expected the published verifier to accept the blocked user");
}

#[test]
fn f1_corrected_refuses_blocked_user() {
    let (keys, pk, user, target, trusted, honest, path) = blocked_user!(corrected);
    let proof = keys.block.prove(&honest.ps, &target.realm_info.seed, &trusted[0].realm_info.seed, path, &user.x).unwrap();
    let sent = corrected::Sent { ps: honest.ps, auth: honest.auth, blocks: vec![proof] };
    assert!(!corrected::verify(&keys, &sent, &pk, &target, &trusted, &mut Login::default()));
}

/// The corrected circuit takes the bit from to_bits_le: neither a flipped bit nor the bits of x + q satisfy it.
#[test]
fn f1_corrected_bit_is_bound() {
    let run = |x: Fr, forge: Option<Vec<bool>>| {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let v = FpVar::new_input(cs.clone(), || Ok(x)).unwrap();
        v.to_bits_le().unwrap();
        cs.finalize();
        assert!(cs.is_satisfied().unwrap());
        if let Some(bits) = forge {
            let mut c = cs.borrow_mut().unwrap();
            for (w, b) in c.witness_assignment.iter_mut().zip(&bits) { *w = Fr::from(*b) }
        }
        cs.is_satisfied().unwrap()
    };
    let x = Fr::from(12345u64);
    let mut flipped = x.into_bigint().to_bits_le(); flipped[0] ^= true;
    let mut alias = x.into_bigint(); assert!(!alias.add_with_carry(&Fr::MODULUS));
    assert!(alias.num_bits() <= 255);
    assert!(run(x, Some(x.into_bigint().to_bits_le()[..255].to_vec())), "the honest bits, written back, still satisfy it");
    assert!(!run(x, Some(flipped[..255].to_vec())));
    assert!(!run(x, Some(alias.to_bits_le()[..255].to_vec())));
}

macro_rules! bad_paths { ($v:ident, $n:expr) => {{
    use $v::*;
    let mut r = realm(D);
    for _ in 0..$n { r.block(&rand::random::<[u8; 32]>()).unwrap() }
    let trials = 200;
    let bad = (0..trials).filter(|_| {
        let p = r.realm_info.acc.get_merkle_proof(rand::random::<[u8; 32]>().to_vec()).unwrap();
        let mut node = CryptoUtils::hash(p.lower, p.upper);
        for (i, s) in p.path.iter().enumerate() {
            node = if p.index >> i & 1 == 1 { CryptoUtils::hash(*s, node) } else { CryptoUtils::hash(node, *s) };
        }
        node != p.root
    }).count();
    (bad, trials)
}}}

#[test]
fn f2_tree_update() {
    let (bad, n) = bad_paths!(published, 100);
    println!("F2 published: {bad} of {n} honest users get a wrong path after 100 blocks");
    assert!(bad > 0);
    assert_eq!(bad_paths!(corrected, 1000).0, 0);
}

macro_rules! controls { ($v:ident) => {{
    use $v::*;
    let keys = Keys::new(D);
    let ip = IdentityProvider::new();
    let pk = ip.get_schnorr_public();
    let user = register(&ip);
    let mut target = realm(D);
    let trusted: Vec<_> = (0..3).map(|_| { let mut r = realm(D); r.block(&rand::random::<[u8; 32]>()).unwrap(); r }).collect();
    let (sent, _) = prove(&keys, &user, &pk, &target, &trusted).unwrap();
    let ok = |s: &Sent, pk: &SchnorrPubkey, t: &_, tr: &[_]| verify(&keys, s, pk, t, tr, &mut Login::default());
    assert!(ok(&sent, &pk, &target, &trusted));
    assert!(!ok(&sent, &IdentityProvider::new().get_schnorr_public(), &target, &trusted), "other issuer");
    assert!(!ok(&sent, &pk, &realm(D), &trusted), "other target realm");
    let mut other: Vec<_> = trusted.iter().cloned().collect(); other[1] = realm(D);
    assert!(!ok(&sent, &pk, &target, &other), "other trusted realm");
    let mut later: Vec<_> = trusted.iter().cloned().collect(); later[2].block(&rand::random::<[u8; 32]>()).unwrap();
    assert!(!ok(&sent, &pk, &target, &later), "old list root");
    let mut ps = sent.ps.clone(); ps[31] ^= 1;
    assert!(!ok(&Sent { ps, auth: sent.auth.clone(), blocks: sent.blocks.clone() }, &pk, &target, &trusted), "other ID");
    let mut blocks = sent.blocks.clone(); blocks.swap(0, 1);
    assert!(!ok(&Sent { ps: sent.ps.clone(), auth: sent.auth.clone(), blocks }, &pk, &target, &trusted), "swapped proofs");
    assert!(ok(&sent, &pk, &target, &trusted), "no challenge: the same bytes are accepted again");
    target.block(&sent.ps).unwrap();
    assert!(!ok(&sent, &pk, &target, &trusted), "blocked at the target realm");
}}}
#[test] fn controls_published() { controls!(published) }
#[test] fn controls_tuned() { controls!(tuned) }
#[test] fn controls_corrected() { controls!(corrected) }
