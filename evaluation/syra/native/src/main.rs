//! syra-bench: the authors' SyRA code (docknetwork/crypto, crate `syra`), measured the way evaluation/vega/halp-native measures HALP.
//!   syra-bench login <threads> <out.json>                    a SyRA signature ("login"): the paper's construction and the alt variant
//!   syra-bench issue <t> <n> <iters> <known|shared> <threads> <out.json>   threshold issuance, all t issuers simulated in one process
//! One thread is pinned to CORE (default 2). Nothing in the authors' code is changed; do_phase1/do_phase2 follow their benches/syra.rs.
#![allow(non_snake_case)]
use ark_bls12_381::{Bls12_381 as Bls, Fr, G1Affine, G2Affine};
use ark_ff::One;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use blake2::Blake2b512;
use dock_crypto_utils::hashing_utils::affine_group_elem_from_try_and_incr;
use oblivious_transfer_protocols::ot_based_multiplication::{
    base_ot_multi_party_pairwise::BaseOTOutput, dkls18_mul_2p::MultiplicationOTEParams, dkls19_batch_mul_2p::GadgetVector,
};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use schnorr_pok::compute_random_oracle_challenge;
use secret_sharing_and_dkg::{common::ParticipantId, shamir_ss::{deal_random_secret, deal_secret}};
use serde_json::{json, Value};
use sha3::Shake256;
use std::{collections::BTreeSet, time::Instant};
use syra::{
    pseudonym::{PseudonymGenProtocol, PseudonymProof},
    pseudonym_alt,
    setup::{IssuerPublicKey, IssuerSecretKey, PreparedIssuerPublicKey, PreparedSetupParams, SetupParams, UserSecretKey},
    threshold_issuance::{Phase1, Phase1Output, Phase2, UserSecretKeyShare},
};

// the authors' parameters (benches/syra.rs)
const BASE_OT_KEY_SIZE: u16 = 128;
const KAPPA: u16 = 256;
const STAT: u16 = 80;
const OTE: MultiplicationOTEParams<KAPPA, STAT> = MultiplicationOTEParams::<KAPPA, STAT> {};
const RUNS: usize = 15;

fn ms(t: Instant) -> f64 { t.elapsed().as_secs_f64() * 1e3 }
fn stats(a: &[f64]) -> Value {
    let mut s = a.to_vec(); s.sort_by(|x, y| x.partial_cmp(y).unwrap()); let n = s.len();
    let q = |p: f64| s[((p * n as f64).ceil() as usize).max(1).min(n) - 1];
    json!({ "n": n, "median": if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }, "p05": q(0.05), "p95": q(0.95), "raw": a })
}
fn pool(threads: usize) -> rayon::ThreadPool {
    let core = std::env::var("CORE").map(|c| c.parse().unwrap()).unwrap_or(2usize);
    rayon::ThreadPoolBuilder::new().num_threads(threads).start_handler(move |_| if threads == 1 { unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed(); libc::CPU_SET(core, &mut set);
        assert_eq!(libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set), 0);
    } }).build().unwrap()
}
fn chal(bytes: &[u8], msg: &[u8]) -> Fr { compute_random_oracle_challenge::<Fr, Blake2b512>(&[bytes, msg].concat()) }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "login" => login(a[2].parse().unwrap(), &a[3]),
        "issue" => issue(a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap(), a[5] == "shared", a[6].parse().unwrap(), &a[7]),
        _ => panic!("usage: see the top of main.rs"),
    }
}

fn login(threads: usize, out: &str) {
    let mut rng = StdRng::from_entropy();
    let params = SetupParams::<Bls>::new::<Blake2b512>(b"syra-bench");
    let pp = PreparedSetupParams::<Bls>::from(params.clone());
    let isk = IssuerSecretKey::new(&mut rng);
    let ipk = IssuerPublicKey::new(&mut rng, &isk, &params);
    let pipk = PreparedIssuerPublicKey::new(ipk.clone(), params.clone()); // done once per issuer key, by every verifier
    // a low-entropy identity, as in the paper (e.g. a national ID number), mapped to a scalar
    let s = compute_random_oracle_challenge::<Fr, Blake2b512>(b"national-id:123-45-6789");
    let alt_ipk = pseudonym_alt::IssuerPublicKey::new(&isk, &params);

    let r = pool(threads).install(|| {
        // user secret key (single issuer, for the key itself; threshold issuance is measured by `issue`)
        let (mut kgen, mut kver) = (vec![], vec![]);
        for _ in 0..RUNS { let t = Instant::now(); let k = UserSecretKey::new(s, &isk, pp.clone()); kgen.push(ms(t));
            let t = Instant::now(); k.verify(s, &ipk, pp.clone()).unwrap(); kver.push(ms(t)); }
        let usk = UserSecretKey::new(s, &isk, pp.clone());
        assert!(usk.verify(s + Fr::one(), &ipk, pp.clone()).is_err());

        // ---- the paper's construction (Fig. 9 / 10; pseudonym.rs) ----
        let sign = |rng: &mut StdRng, ctx: &[u8], msg: &[u8]| -> PseudonymProof<Bls> {
            let Z = affine_group_elem_from_try_and_incr::<G1Affine, Blake2b512>(ctx);
            let p = PseudonymGenProtocol::init(rng, Z, s, None, &usk, pipk.clone(), pp.clone());
            let mut b = vec![]; p.challenge_contribution(&Z, &mut b).unwrap(); p.gen_proof(&chal(&b, msg))
        };
        let verify = |ctx: &[u8], msg: &[u8], p: &PseudonymProof<Bls>| -> bool {
            let Z = affine_group_elem_from_try_and_incr::<G1Affine, Blake2b512>(ctx);
            let mut b = vec![]; p.challenge_contribution(&Z, &mut b).unwrap(); p.verify(&chal(&b, msg), Z, pipk.clone(), pp.clone()).is_ok()
        };
        let (mut pr, mut pa, mut ve, mut vp, mut bytes) = (vec![], vec![], vec![], vec![], 0);
        for i in 0..=RUNS {
            let mut nonce = [0u8; 32]; rng.fill_bytes(&mut nonce);
            let t = Instant::now(); let p = sign(&mut rng, b"example.com", &nonce); let tp = ms(t);
            let mut w = vec![]; p.serialize_compressed(&mut w).unwrap(); bytes = w.len();
            let t0 = Instant::now(); let q = PseudonymProof::<Bls>::deserialize_compressed(&w[..]).unwrap(); let t1 = Instant::now();
            assert!(verify(b"example.com", &nonce, &q)); let t2 = Instant::now();
            if i == 0 {
                // refused: other message, other context, changed pseudonym, each changed response
                assert!(!verify(b"example.com", &[0u8; 32], &q)); assert!(!verify(b"other.org", &nonce, &q));
                let mut x = q.clone(); x.T += pp.pairing; assert!(!verify(b"example.com", &nonce, &x));
                for k in 0..7 { let mut x = q.clone(); let f = [&mut x.resp_alpha, &mut x.resp_beta, &mut x.resp_s, &mut x.resp_beta_times_s, &mut x.resp_r1, &mut x.resp_r2, &mut x.resp_r3]; *f.into_iter().nth(k).unwrap() += Fr::one(); assert!(!verify(b"example.com", &nonce, &x)); }
                // same context -> same pseudonym; other context -> other pseudonym
                assert_eq!(sign(&mut rng, b"example.com", b"m2").T, q.T); assert_ne!(sign(&mut rng, b"other.org", b"m").T, q.T);
            } else { pr.push(tp); pa.push((t1 - t0).as_secs_f64() * 1e3); ve.push((t2 - t1).as_secs_f64() * 1e3); vp.push((t2 - t0).as_secs_f64() * 1e3); }
        }

        // ---- the alt variant (pseudonym_alt.rs: "doesn't have a security proof yet") ----
        let ausk = pseudonym_alt::UserSecretKey::new(&s, &isk, &params);
        let asign = |rng: &mut StdRng, ctx: &[u8], msg: &[u8]| -> pseudonym_alt::PseudonymProof<Bls> {
            let Z = affine_group_elem_from_try_and_incr::<G2Affine, Blake2b512>(ctx);
            let p = pseudonym_alt::PseudonymGenProtocol::init(rng, Z, s, None, ausk.clone(), &params);
            let mut b = vec![]; p.challenge_contribution(&Z, &alt_ipk, &params.g, &mut b).unwrap(); p.gen_proof(&chal(&b, msg))
        };
        let averify = |ctx: &[u8], msg: &[u8], p: &pseudonym_alt::PseudonymProof<Bls>| -> bool {
            let Z = affine_group_elem_from_try_and_incr::<G2Affine, Blake2b512>(ctx);
            let mut b = vec![]; p.challenge_contribution(&Z, &alt_ipk, &params.g, &mut b).unwrap(); p.verify(&chal(&b, msg), Z, &alt_ipk, pp.clone()).is_ok()
        };
        let (mut apr, mut ave, mut avp, mut abytes) = (vec![], vec![], vec![], 0);
        for i in 0..=RUNS {
            let mut nonce = [0u8; 32]; rng.fill_bytes(&mut nonce);
            let t = Instant::now(); let p = asign(&mut rng, b"example.com", &nonce); let tp = ms(t);
            let mut w = vec![]; p.serialize_compressed(&mut w).unwrap(); abytes = w.len();
            let t0 = Instant::now(); let q = pseudonym_alt::PseudonymProof::<Bls>::deserialize_compressed(&w[..]).unwrap(); let t1 = Instant::now();
            assert!(averify(b"example.com", &nonce, &q)); let t2 = Instant::now();
            if i == 0 {
                assert!(!averify(b"example.com", &[0u8; 32], &q)); assert!(!averify(b"other.org", &nonce, &q));
                let mut x = q.clone(); x.T += pp.pairing; assert!(!averify(b"example.com", &nonce, &x));
                assert_eq!(asign(&mut rng, b"example.com", b"m2").T, q.T);
            } else { apr.push(tp); ave.push((t1 - t0).as_secs_f64() * 1e3); avp.push((t2 - t0).as_secs_f64() * 1e3); }
        }
        json!({ "threads": threads,
            "uskGen": stats(&kgen), "uskVerify": stats(&kver),
            "paper": { "prove": stats(&pr), "parse": stats(&pa), "verify": stats(&ve), "verifyWithParse": stats(&vp), "bytes": bytes },
            "alt": { "prove": stats(&apr), "parse": stats(&ave), "verifyWithParse": stats(&avp), "bytes": abytes } })
    });
    let m = |p: &str, k: &str| r[p][k]["median"].as_f64().unwrap();
    println!("SyRA, {threads} threads: paper prove {:.2} verify+parse {:.2} (parse {:.2}) ms, {} B | alt prove {:.2} verify+parse {:.2} ms, {} B | usk gen {:.2} verify {:.2} ms",
        m("paper", "prove"), m("paper", "verifyWithParse"), m("paper", "parse"), r["paper"]["bytes"], m("alt", "prove"), m("alt", "verifyWithParse"), r["alt"]["bytes"],
        r["uskGen"]["median"].as_f64().unwrap(), r["uskVerify"]["median"].as_f64().unwrap());
    std::fs::write(out, serde_json::to_string_pretty(&r).unwrap()).unwrap();
}

// ---------------- threshold issuance, following the authors' benches/syra.rs ----------------
fn do_phase1(rng: &mut StdRng, t: ParticipantId, pid: Vec<u8>) -> Vec<Phase1Output<Fr>> {
    let set = (1..=t).collect::<BTreeSet<_>>();
    let (mut ph, mut comms) = (vec![], vec![]);
    for i in 1..=t { let mut o = set.clone(); o.remove(&i); let (p, c) = Phase1::<Fr, 256>::init::<_, Blake2b512>(rng, i, o, pid.clone()).unwrap(); ph.push(p); comms.push(c); }
    for i in 1..=t { for j in 1..=t { if i != j { ph[i as usize - 1].receive_commitment(j, comms[j as usize - 1].get(&i).unwrap().clone()).unwrap(); } } }
    for i in 1..=t { for j in 1..=t { if i != j {
        let z = ph[j as usize - 1].get_comm_shares_and_salts_for_zero_sharing_protocol_with_other(&i);
        ph[i as usize - 1].receive_shares::<Blake2b512>(j, z).unwrap(); } } }
    ph.into_iter().map(|p| p.finish::<Blake2b512>().unwrap()).collect()
}
#[allow(clippy::too_many_arguments)]
fn do_phase2(rng: &mut StdRng, t: ParticipantId, gv: &GadgetVector<Fr, KAPPA, STAT>, pp: &PreparedSetupParams<Bls>, ot: &[BaseOTOutput],
             p1: &[Phase1Output<Fr>], isk: &[IssuerSecretKey<Fr>], id: Option<Fr>, id_shares: &[Fr]) -> Vec<UserSecretKeyShare<Bls>> {
    let (mut ph, mut m1) = (vec![], vec![]);
    for i in 1..=t {
        let k = i as usize - 1;
        let (p, m) = match id {
            Some(s) => Phase2::init_for_user_id::<_, Shake256>(rng, i, &isk[k], s, p1[k].clone(), ot[k].clone(), OTE, gv, b"syra-bench").unwrap(),
            None => Phase2::init_for_shared_user_id::<_, Shake256>(rng, i, &isk[k], id_shares[k], p1[k].clone(), ot[k].clone(), OTE, gv, b"syra-bench").unwrap(),
        };
        ph.push(p); m1.push((i, m));
    }
    let mut m2 = vec![];
    for (from, ms) in m1 { for (to, m) in ms { m2.push((to, from, ph[to as usize - 1].receive_message1::<Blake2b512, Shake256>(from, m, gv).unwrap())); } }
    for (from, to, m) in m2 { ph[to as usize - 1].receive_message2::<Blake2b512>(from, m, gv).unwrap(); }
    ph.into_iter().map(|p| p.finish::<Bls>(pp.clone())).collect()
}

fn issue(t: u16, n: u16, iters: usize, shared: bool, threads: usize, out: &str) {
    let mut rng = StdRng::from_entropy();
    let params = SetupParams::<Bls>::new::<Blake2b512>(b"syra-bench");
    let pp = PreparedSetupParams::<Bls>::from(params.clone());
    let gv = GadgetVector::<Fr, KAPPA, STAT>::new::<Blake2b512>(OTE, b"syra-bench-gadget-vector");
    // one-time setup, as in the authors' bench: dealer key shares (a DKG in practice) and pairwise base OTs.
    // The base OTs run on all cores (rayon's global pool): they are not part of an issuance and take minutes on one core for t = 150.
    let (sk, shares, _) = deal_random_secret::<_, Fr>(&mut rng, t, n).unwrap();
    let isk: Vec<_> = shares.0.into_iter().map(|s| IssuerSecretKey(s.share)).collect();
    let ipk = IssuerPublicKey::new(&mut rng, &IssuerSecretKey(sk), &params);
    let t0 = Instant::now();
    let ot = test_utils::ot::do_pairwise_base_ot::<BASE_OT_KEY_SIZE>(&mut rng, OTE.num_base_ot(), t, (1..=t).collect());
    let base_ot_ms = ms(t0);
    let r = pool(threads).install(|| {
        let (mut a1, mut a2, mut ag, mut sh, mut kv) = (vec![], vec![], vec![], vec![], vec![]);
        for _ in 0..iters {
            let s = compute_random_oracle_challenge::<Fr, Blake2b512>(&rng.next_u64().to_le_bytes());
            let t0 = Instant::now();
            // user's side of Fig. 6 that the code has: Shamir-share s (no commitments, no NIZK, no personhood proof)
            let id_shares: Vec<Fr> = if shared { deal_secret::<_, Fr>(&mut rng, s, t, n).unwrap().0 .0.into_iter().map(|x| x.share).collect() } else { vec![] };
            sh.push(ms(t0));
            let t0 = Instant::now(); let p1 = do_phase1(&mut rng, t, b"syra-bench".to_vec()); a1.push(ms(t0));
            let t0 = Instant::now(); let us = do_phase2(&mut rng, t, &gv, &pp, &ot, &p1, &isk, if shared { None } else { Some(s) }, &id_shares); a2.push(ms(t0));
            let t0 = Instant::now(); let usk = UserSecretKeyShare::aggregate(us, pp.clone()); ag.push(ms(t0));
            let t0 = Instant::now(); usk.verify(s, &ipk, pp.clone()).unwrap(); kv.push(ms(t0));
            assert!(usk.verify(s + Fr::one(), &ipk, pp.clone()).is_err());
        }
        json!({ "t": t, "n": n, "shared": shared, "threads": threads, "baseOtSetupMs": base_ot_ms, "baseOtSetupOnAllCores": true,
            "shareId": stats(&sh), "phase1": stats(&a1), "phase2": stats(&a2), "aggregate": stats(&ag), "userKeyVerify": stats(&kv) })
    });
    let m = |k: &str| r[k]["median"].as_f64().unwrap();
    println!("SyRA issuance {t}-of-{n} ({}), {threads} threads: phase1 {:.1} phase2 {:.1} ms, user aggregate {:.2} + key check {:.2} ms; base OT setup {:.0} ms",
        if shared { "shared id" } else { "known id" }, m("phase1"), m("phase2"), m("aggregate"), m("userKeyVerify"), r["baseOtSetupMs"].as_f64().unwrap());
    std::fs::write(out, serde_json::to_string_pretty(&r).unwrap()).unwrap();
}
