//! FAB logins as the paper's Fig. 9 describes them, on the three versions of the authors' code:
//!   published   unchanged
//!   tuned       no constraint tracing, Poseidon constants computed once; the harness prepares the keys once and
//!               checks all proofs of a login in one multi-pairing; compressed points on the wire
//!   corrected   tuned + an enforced range check and a correct tree update (docs/fab-comparison-plan.md, F1 and F2)
//! The `fab_client` crate is not used (it brings an HTTP client); its few lines of login code are repeated here.
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective};
use ark_ec::{pairing::{Pairing, PairingOutput}, CurveGroup, VariableBaseMSM};
use ark_ff::{UniformRand, Zero};
use ark_groth16::{Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::time::Instant;

pub type P = Proof<Bls12_381>;
pub type Vk = VerifyingKey<Bls12_381>;
type G2Prep = <Bls12_381 as Pairing>::G2Prepared;

pub fn ms(t: Instant) -> f64 { t.elapsed().as_secs_f64() * 1e3 }

/// A verification key with everything that does not depend on the proof computed once.
pub struct Prepared { ic: Vec<G1Affine>, alpha: G1Affine, beta: G2Prep, gamma: G2Prep, delta: G2Prep }
impl Prepared {
    pub fn new(vk: &Vk) -> Self {
        Prepared { ic: vk.gamma_abc_g1.clone(), alpha: vk.alpha_g1, beta: vk.beta_g2.into(), gamma: vk.gamma_g2.into(), delta: vk.delta_g2.into() }
    }
}

/// One check for all proofs of a login: a random linear combination of the Groth16 equations with 128-bit
/// coefficients. `groups` holds (key, [(public inputs, proof)]). n + 3·(keys) Miller loops, one final exponentiation.
pub fn verify_batch(groups: &[(&Prepared, Vec<(Vec<Fr>, &P)>)]) -> bool {
    let mut rng = rand::thread_rng();
    let (mut g1, mut g2): (Vec<G1Affine>, Vec<G2Prep>) = (vec![], vec![]);
    let mut first = true;
    for (key, items) in groups {
        if items.is_empty() { continue }
        let mut sum_r = Fr::zero();
        let mut ic = vec![Fr::zero(); key.ic.len()];
        let (mut rs, mut cs) = (vec![], vec![]);
        for (inputs, proof) in items {
            if inputs.len() + 1 != key.ic.len() { return false }
            let r = if first { Fr::from(1u8) } else { Fr::from(u128::rand(&mut rng)) };
            first = false;
            sum_r += r;
            ic[0] += r;
            for (s, x) in ic[1..].iter_mut().zip(inputs) { *s += r * x }
            g1.push((proof.a * r).into_affine());
            g2.push(proof.b.into());
            rs.push(r); cs.push(proof.c);
        }
        let x = G1Projective::msm(&key.ic, &ic).unwrap();
        let c = G1Projective::msm(&cs, &rs).unwrap();
        for (p, q) in [((-(key.alpha * sum_r)).into_affine(), &key.beta), ((-x).into_affine(), &key.gamma), ((-c).into_affine(), &key.delta)] {
            g1.push(p); g2.push(q.clone());
        }
    }
    Bls12_381::multi_pairing(g1, g2) == PairingOutput::<Bls12_381>::zero()
}

/// The compact login: ID and compressed proofs. The realm knows the issuer key and the seeds.
pub fn encode_compact(ps: &[u8], proofs: &[P]) -> Vec<u8> {
    let mut out = ps.to_vec();
    for p in proofs { p.serialize_compressed(&mut out).unwrap() }
    out
}
pub fn decode_compact(b: &[u8]) -> (Vec<u8>, Vec<P>) {
    let mut r = &b[32..];
    let mut proofs = vec![];
    while !r.is_empty() { proofs.push(P::deserialize_compressed(&mut r).unwrap()) }
    (b[..32].to_vec(), proofs)
}

#[derive(Clone, Default)]
pub struct Login {
    pub prove_auth: f64, pub prove_block: f64, pub path: f64, pub prove: f64,
    pub parse: f64, pub verify: f64, pub verify_each: f64, pub bytes: usize,
}

macro_rules! variant {
    ($name:ident, $core:ident, $published:expr) => {
        pub mod $name {
            use super::*;
            pub use $core::{crypto::{merkle::merkle_tree::MerkleTreeConfig, schnorr_signature::{SchnorrPubkey, SchnorrSignature}, utils::CryptoUtils},
                identity_provider::IdentityProvider, model::{auth_request::AuthRequest, realm::Realm},
                zkproofs::{auth::ZKAuthManager, block::ZKBlockManager}};

            pub struct User { pub x: Vec<u8>, pub sig: SchnorrSignature }
            /// Register: the user hashes x, the identity provider signs the hash.
            pub fn register(ip: &IdentityProvider) -> User {
                let x: [u8; 32] = rand::random();
                User { sig: ip.sign(&CryptoUtils::hash_single(&x)), x: x.to_vec() }
            }
            pub fn realm(depth: usize) -> Realm { Realm::new(b"realm", MerkleTreeConfig::new(depth)).unwrap() }

            pub struct Keys { pub auth: ZKAuthManager, pub block: ZKBlockManager, pub pauth: Prepared, pub pblock: Prepared }
            impl Keys {
                pub fn new(depth: usize) -> Self {
                    let (auth, block) = (ZKAuthManager::new_with_setup().unwrap(), ZKBlockManager::new_with_setup(MerkleTreeConfig::new(depth)).unwrap());
                    let (pauth, pblock) = (Prepared::new(&auth.zk_scheme_keys.verifying_key), Prepared::new(&block.zk_scheme_keys.verifying_key));
                    Keys { auth, block, pauth, pblock }
                }
            }

            pub struct Sent { pub ps: Vec<u8>, pub auth: P, pub blocks: Vec<P> }
            /// Auth (Fig. 9): None if a trusted realm's list has the user (no path exists).
            pub fn prove(k: &Keys, u: &User, pk: &SchnorrPubkey, target: &Realm, trusted: &[Realm]) -> Option<(Sent, Login)> {
                let mut t = Login::default();
                let t0 = Instant::now();
                let ps = CryptoUtils::pseudonym(&u.x, &target.realm_info.seed);
                let t1 = Instant::now();
                let auth = k.auth.prove(&ps, &target.realm_info.seed, &u.x, pk, &u.sig).unwrap();
                t.prove_auth = ms(t1);
                let mut blocks = vec![];
                for r in trusted {
                    let t1 = Instant::now();
                    let path = r.realm_info.acc.get_merkle_proof(CryptoUtils::pseudonym(&u.x, &r.realm_info.seed)).ok()?;
                    t.path += ms(t1);
                    let t1 = Instant::now();
                    blocks.push(k.block.prove(&ps, &target.realm_info.seed, &r.realm_info.seed, path, &u.x).unwrap());
                    t.prove_block += ms(t1);
                }
                t.prove = ms(t0);
                Some((Sent { ps, auth, blocks }, t))
            }

            fn inputs(ps: &[u8], pk: &SchnorrPubkey, target: &Realm, trusted: &[Realm]) -> (Vec<Fr>, Vec<Vec<Fr>>) {
                let fr = CryptoUtils::bytes_to_fr;
                let (id, s, a) = (fr(ps), fr(&target.realm_info.seed), pk.0.into_affine());
                (vec![id, s, a.x, a.y], trusted.iter().map(|r| vec![id, s, fr(&r.realm_info.seed), r.realm_info.acc.root()]).collect())
            }

            /// The realm's side on the bytes it gets. Returns the verdict; fills parse, verify, verify_each, bytes.
            pub fn verify(k: &Keys, sent: &Sent, pk: &SchnorrPubkey, target: &Realm, trusted: &[Realm], t: &mut Login) -> bool {
                let listed = |ps: &[u8]| target.realm_info.acc.get_merkle_proof(ps.to_vec()).is_err();
                if $published {
                    // as fab_client: uncompressed AuthRequest; key prepared again for every proof
                    let mut wire = vec![];
                    AuthRequest { pseudonym: sent.ps.clone(), issuer_pk: pk.clone(), auth_proof: sent.auth.clone(), block_proofs: sent.blocks.clone() }
                        .serialize_uncompressed(&mut wire).unwrap();
                    t.bytes = wire.len();
                    let t0 = Instant::now();
                    let req = AuthRequest::deserialize_uncompressed(&*wire).unwrap();
                    t.parse = ms(t0);
                    let t0 = Instant::now();
                    let (ps, seed) = (&req.pseudonym, &target.realm_info.seed);
                    let mut ok = !listed(ps) && req.block_proofs.len() == trusted.len();
                    ok &= k.auth.verify(req.auth_proof, ps, seed, &req.issuer_pk).unwrap();
                    for (r, p) in trusted.iter().zip(req.block_proofs) {
                        ok &= k.block.verify(p, ps, seed, &r.realm_info.seed, r.realm_info.acc.root()).unwrap();
                    }
                    t.verify = ms(t0); t.verify_each = t.verify;
                    return ok;
                }
                let wire = encode_compact(&sent.ps, &[&[sent.auth.clone()], &sent.blocks[..]].concat());
                t.bytes = wire.len();
                let t0 = Instant::now();
                let (ps, proofs) = decode_compact(&wire);
                t.parse = ms(t0);
                let t0 = Instant::now();
                let (ia, ib) = inputs(&ps, pk, target, trusted);
                let ok = !listed(&ps) && proofs.len() == trusted.len() + 1
                    && verify_batch(&[(&k.pauth, vec![(ia.clone(), &proofs[0])]), (&k.pblock, ib.iter().cloned().zip(&proofs[1..]).collect())]);
                t.verify = ms(t0);
                let t0 = Instant::now();
                let each = verify_batch(&[(&k.pauth, vec![(ia, &proofs[0])])])
                    && ib.into_iter().zip(&proofs[1..]).all(|x| verify_batch(&[(&k.pblock, vec![x])]));
                t.verify_each = ms(t0);
                assert_eq!(ok, each && !listed(&ps), "batched and single verification disagree");
                ok
            }
        }
    };
}
variant!(published, fab_published, true);
variant!(tuned, fab_tuned, false);
variant!(corrected, fab_corrected, false);

