//! halp-native <halp-auth.r1cs> <halp.wtns> <threads> <out.json>
//! halp-native check <halp-auth.r1cs> <dir>      the Rust witness against every .wtns file of js-vectors.mjs, all wires
//! A HALP login in Rust (arkworks): P and Nf, BBS+ proof with a hidden ms, D-link, circuit witness, Groth16 with ms as a
//! committed input, self-check; by the formulas of HALP_SYSTEM_OVERVIEW.md 5.4 and 5.5. A BENCHMARK PROTOTYPE to compare
//! HALP with Vega in one language, NOT the product: the product is wallet-sdk (TypeScript). 10 signed messages, 1 shown,
//! as in e2e-halp.mjs. Every login has a new nonce and session nonce. One thread is pinned to CORE (2).
//! From <halp.wtns> it takes only one ms and one domainHash (the wallet can keep a site's domainHash; not timed).
//! Differences from the product: a shorter transcript (no labels, key pin, purpose or challenge id) and a test key with gamma = 1.
mod witness;
use ark_bls12_381::{Bls12_381 as Bls, Fr, G1Affine as G1, G1Projective as P1, G2Affine as G2};
use ark_ec::{pairing::Pairing, scalar_mul::variable_base::VariableBaseMSM, AffineRepr, CurveGroup, Group};
use ark_ff::{Field, PrimeField, UniformRand, Zero};
use ark_groth16::{Groth16, Proof};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::time::Instant;
use witness::{Plan, CH, DH, MS, NF, NONCE, P as PSEUDONYM};

const L: usize = 10; const SHOWN: usize = 1; // message 0 is ms, message 1 is shown
type Wire = (Vec<G1>, Vec<Fr>, Proof<Bls>, Vec<Fr>); // A' Abar d C1 C2 D T_D; e r2 r3 s m_i(hidden) z_v; A B C'; P Nf domainHash sessionNonce m_shown
fn msm(b: &[G1], s: &[Fr]) -> P1 { P1::msm(b, s).unwrap() }
fn hidden() -> impl Iterator<Item = usize> { (0..L).filter(|i| *i != SHOWN) }
fn fr() -> Fr { Fr::rand(&mut OsRng) }
/// The two challenges of one transcript: c for the Schnorr proofs, ch for the circuit (overview 5.4). `publics`: see Wire.
fn challenges(nonce: &[u8], w: &G2, pts: &[G1], publics: &[Fr]) -> (Fr, Fr) {
    let mut b = nonce.to_vec(); w.serialize_compressed(&mut b).unwrap(); pts.serialize_compressed(&mut b).unwrap(); publics.serialize_compressed(&mut b).unwrap();
    (Fr::from_be_bytes_mod_order(&Sha512::digest(&b)), Fr::from_be_bytes_mod_order(&Sha256::digest([&b"HALP_SNARK_BIND_V2"[..], &b].concat())))
}
fn plan(r1cs: &str, wtns: &str) -> (Plan, Vec<Fr>) {
    let circuit = zkp_bench::circom::Circuit::read(&std::fs::read(r1cs).unwrap(), &std::fs::read(wtns).unwrap());
    let cs = ConstraintSystem::<Fr>::new_ref(); circuit.generate_constraints(cs.clone()).unwrap(); assert!(cs.is_satisfied().unwrap());
    cs.finalize(); let z = { let c = cs.borrow().unwrap(); [&c.instance_assignment[..], &c.witness_assignment[..]].concat() };
    (Plan::new(&cs.to_matrices().unwrap()), z)
}
/// Every wire must be equal, the public ones (P, Nf, ch, domainHash, sessionNonce, ms) included.
fn check(r1cs: &str, dir: &str) {
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()).filter(|f| f.extension().is_some_and(|e| e == "wtns")).collect(); files.sort(); assert!(!files.is_empty());
    let mut wires = 0;
    for f in &files {
        let (p, js) = plan(r1cs, f.to_str().unwrap()); let mut z = p.start(js[MS], js[NONCE], js[DH]);
        assert_eq!((z[PSEUDONYM], z[NF]), (js[PSEUDONYM], js[NF]), "P, Nf in {f:?}"); p.finish(&mut z, js[CH]);
        assert_eq!(z, js, "{f:?}"); assert!(p.satisfied(&z)); wires = z.len();
        z[PSEUDONYM] += Fr::from(1u64); assert!(!p.satisfied(&z), "a wrong P must not satisfy the circuit");
    }
    println!("{} witnesses, {wires} wires each: Rust and JavaScript agree on every wire, P and Nf included", files.len());
}
fn stats(a: &[f64]) -> Value {
    let mut s = a.to_vec(); s.sort_by(|x, y| x.partial_cmp(y).unwrap()); let n = s.len();
    let q = |p: f64| s[((p * n as f64).ceil() as usize).max(1).min(n) - 1];
    json!({ "n": n, "median": if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }, "p05": q(0.05), "p95": q(0.95), "raw": a })
}
fn main() {
    let a: Vec<String> = std::env::args().collect(); if a[1] == "check" { return check(&a[2], &a[3]) }
    let threads: usize = a[3].parse().unwrap();
    let core = std::env::var("CORE").map(|c| c.parse().unwrap()).unwrap_or(2usize);
    let (plan, old) = plan(&a[1], &a[2]); let (ms, dh) = (old[MS], old[DH]);
    let pk = Groth16::<Bls>::generate_parameters_with_qap(plan.circuit(old), fr(), fr(), Fr::from(1u64), fr(), P1::generator(), ark_bls12_381::G2Projective::generator(), &mut OsRng).unwrap();
    let pvk = Groth16::<Bls>::process_vk(&pk.vk).unwrap(); let (ic, delta1) = (pk.vk.gamma_abc_g1.clone(), pk.delta_g1); let ic_ms = ic[6];
    // issuer key, generators and one credential
    let (g1, g2) = (G1::generator(), G2::generator()); let h: Vec<G1> = (0..=L).map(|_| P1::rand(&mut OsRng).into_affine()).collect(); // h[0] for s, h[i+1] for m_i
    let sk = fr(); let w = (g2 * sk).into_affine(); let mut m: Vec<Fr> = (0..L).map(|_| fr()).collect(); m[0] = ms;
    let (e, s) = (fr(), fr()); let b = (msm(&h, &[&[s][..], &m[..]].concat()) + g1).into_affine(); let sig = (b * (sk + e).inverse().unwrap()).into_affine();
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).start_handler(move |_| if threads == 1 { unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed(); libc::CPU_SET(core, &mut set); assert_eq!(libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set), 0);
    } }).build().unwrap();

    let prove = |nonce: &[u8], t: &mut [Vec<f64>; 5]| -> Wire {
        let t0 = Instant::now();
        let mut z_w = plan.start(ms, fr(), dh); let publics = vec![z_w[PSEUDONYM], z_w[NF], dh, z_w[NONCE], m[SHOWN]]; let tw = t0.elapsed();
        let b = msm(&h, &[&[s][..], &m[..]].concat()) + g1;
        let (r1, r2) = (fr(), fr()); let r3 = r1.inverse().unwrap();
        let ap = sig * r1; let abar = b * r1 - ap * e; let d = b * r1 - h[0] * r2; let st = s - r2 * r3;
        let (ne, n2, n3, ns, rv, v) = (fr(), fr(), fr(), fr(), fr(), fr()); let rho: Vec<Fr> = hidden().map(|_| fr()).collect();
        let hb: Vec<G1> = hidden().map(|i| h[i + 1]).collect();
        let c1 = h[0] * n2 - ap * ne; let c2 = d * n3 - h[0] * ns - msm(&hb, &rho);
        let dd = ic_ms * ms + delta1 * v; let td = ic_ms * rho[0] + delta1 * rv;
        let pts = P1::normalize_batch(&[ap, abar, d, c1, c2, dd, td]);
        let (c, ch) = challenges(nonce, &w, &pts, &publics);
        let mut z = vec![ne + c * e, n2 + c * r2, n3 + c * r3, ns + c * st]; z.extend(hidden().zip(&rho).map(|(i, r)| *r + c * m[i])); z.push(rv + c * v);
        let t1 = Instant::now(); plan.finish(&mut z_w, ch); let x = z_w[1..=MS].to_vec(); let circuit = plan.circuit(z_w); let t2 = Instant::now();
        let mut p = Groth16::<Bls>::prove(&pk, circuit, &mut OsRng).unwrap(); let t3 = Instant::now();
        assert!(Groth16::<Bls>::verify_with_processed_vk(&pvk, &x, &p).unwrap()); // the G-15 self-check
        let t4 = Instant::now(); p.c = (p.c.into_group() - g1 * v).into_affine(); let total = t0.elapsed();
        for (to, d) in t.iter_mut().zip([total, tw + (t2 - t1), (t1 - t0) - tw, t3 - t2, t4 - t3]) { to.push(d.as_secs_f64() * 1e3) }
        (pts, z, p, publics)
    };
    let verify = |nonce: &[u8], (p, z, g, u): &Wire| -> bool {
        if u[2] != dh { return false } // the website's own value
        let (c, ch) = challenges(nonce, &w, p, u); let shown = u[4]; let one = Fr::from(1u64); let n = z.len();
        let leg1 = msm(&[p[0], h[0], p[3], p[1], p[2]], &[-z[0], z[1], -one, -c, c]).is_zero();
        let mut hb = vec![p[2], h[0], p[4], g1, h[SHOWN + 1]]; hb.extend(hidden().map(|i| h[i + 1]));
        let mut sc = vec![z[2], -z[3], -one, -c, -c * shown]; sc.extend(z[4..n - 1].iter().map(|m| -*m));
        let leg2 = msm(&hb, &sc).is_zero();
        let link = msm(&[ic_ms, delta1, p[6], p[5]], &[z[4], z[n - 1], -one, -c]).is_zero();
        let signed = !p[0].is_zero() && Bls::multi_pairing([p[0], -p[1]], [w, g2]).is_zero();
        let k = (msm(&ic[1..6], &[u[0], u[1], ch, u[2], u[3]]) + ic[0] + p[5]).into_affine();
        leg1 && leg2 && link && signed && Groth16::<Bls>::verify_proof_with_prepared_inputs(&pvk, g, &k.into()).unwrap()
    };
    let out = pool.install(|| {
        let (mut t, mut parse, mut ver, mut both, mut bytes) = (<[Vec<f64>; 5]>::default(), vec![], vec![], vec![], 0);
        for i in 0..=15 {
            let mut nonce = [0u8; 32]; OsRng.fill_bytes(&mut nonce); let msg = prove(&nonce, &mut t);
            let mut wire = vec![]; for q in &msg.0 { q.serialize_compressed(&mut wire).unwrap() } for q in &msg.1 { q.serialize_compressed(&mut wire).unwrap() } msg.2.serialize_compressed(&mut wire).unwrap(); for q in &msg.3 { q.serialize_compressed(&mut wire).unwrap() }
            bytes = wire.len(); let t0 = Instant::now(); let mut r = &wire[..]; // decoding checks curve and subgroup
            let got: Wire = ((0..7).map(|_| G1::deserialize_compressed(&mut r).unwrap()).collect(), (0..msg.1.len()).map(|_| Fr::deserialize_compressed(&mut r).unwrap()).collect(), Proof::deserialize_compressed(&mut r).unwrap(), (0..5).map(|_| Fr::deserialize_compressed(&mut r).unwrap()).collect()); assert!(r.is_empty());
            let t1 = Instant::now(); assert!(verify(&nonce, &got)); let t2 = Instant::now();
            // refused: another nonce, and every changed point, scalar, public value and proof element
            if i == 0 {
                assert!(!verify(&[0; 32], &got));
                for k in 0..7 { let mut q = got.clone(); q.0[k] = (q.0[k] + g1).into_affine(); assert!(!verify(&nonce, &q)); }
                for k in 0..got.1.len() { let mut q = got.clone(); q.1[k] += Fr::from(1u64); assert!(!verify(&nonce, &q)); }
                for k in 0..5 { let mut q = got.clone(); q.3[k] += Fr::from(1u64); assert!(!verify(&nonce, &q)); }
                let mut q = got.clone(); q.2.c = (q.2.c + g1).into_affine(); assert!(!verify(&nonce, &q)); t.iter_mut().for_each(|v| v.clear());
            } else { parse.push((t1 - t0).as_secs_f64() * 1e3); ver.push((t2 - t1).as_secs_f64() * 1e3); both.push((t2 - t0).as_secs_f64() * 1e3); }
        }
        json!({ "threads": threads, "witnessIncluded": true, "termsInCircuit": plan.terms(), "prove": stats(&t[0]), "witness": stats(&t[1]), "legAandLink": stats(&t[2]), "groth16": stats(&t[3]), "selfCheck": stats(&t[4]), "parse": stats(&parse), "verify": stats(&ver), "verifyWithParse": stats(&both), "loginBytes": bytes })
    });
    let f = |k: &str| out[k]["median"].as_f64().unwrap();
    println!("HALP in Rust, {threads} threads: prove {:.1} (witness {:.2}, BBS+ and link {:.1}, Groth16 {:.1}, self-check {:.1})  verify+parse {:.2} (parse {:.2}) ms, {} B", f("prove"), f("witness"), f("legAandLink"), f("groth16"), f("selfCheck"), f("verifyWithParse"), f("parse"), bytes_of(&out));
    std::fs::write(&a[4], serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
fn bytes_of(v: &Value) -> u64 { v["loginBytes"].as_u64().unwrap() }
