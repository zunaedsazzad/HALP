//! nacre-floor <out.json> [runs]
//! What of NACRE can be run from public code, level I: (1) the zero-knowledge opening of its proof (zo0k at the paper's commit,
//! field, hash, code rates and security), which is only a part of a NACRE presentation, so a floor for it;
//! (2) SQIsign round 3, which is NACRE's issuance up to the hash; (3) one multiplication in Fp2, to compare machines.
mod field;
use field::{Q, Shake};
use serde_json::{Value, json};
use std::{hint::black_box, time::Instant};
use zo0k::{Field, Parameters, Proof, Protocol, Rng, StageParameters, Variant, tuning};

fn stats(mut a: Vec<f64>) -> Value {
    let raw = a.clone(); a.sort_by(f64::total_cmp); let n = a.len();
    let q = |p: f64| a[((p * n as f64).ceil() as usize).clamp(1, n) - 1];
    json!({ "n": n, "median": if n % 2 == 1 { a[n / 2] } else { (a[n / 2 - 1] + a[n / 2]) / 2.0 }, "p05": q(0.05), "p95": q(0.95), "raw": raw })
}
fn ms(t: Instant) -> f64 { t.elapsed().as_secs_f64() * 1e3 }

/// Tables of 2^n entries, three stages that fold eight rows, codes of rate 2^-r: sections 9.3 and B.6 of the paper.
fn params(n: usize, rates: [u32; 3], pow: u32) -> Parameters {
    let stages = (0..3).map(|i| StageParameters::new(3, 1 << (n as u32 - 3 * (i as u32 + 1) + rates[i]), 1)).collect();
    let mut p = Parameters { num_variables: n, stages, security_bits: 128, pow_bits: pow, base_case_pow_bits: 0, johnson_slack: 0.0002 };
    tuning::optimize_queries(&mut p, Variant::ZeroKnowledge, Q::SIZE).unwrap(); p
}
fn opening(name: &str, p: Parameters, runs: usize) -> Value {
    let queries: Vec<usize> = p.stages.iter().map(|s| s.queries).collect(); let n = p.num_variables;
    let z = Protocol::<Q, Shake>::new(p).unwrap(); let mut g = Rng::from_entropy();
    let (table, point): (Vec<Q>, Vec<Q>) = (g.fields(1 << n), g.fields(n));
    let (mut c, mut o, mut t, mut v, mut b) = (vec![], vec![], vec![], vec![], vec![]);
    for i in 0..=runs {
        let table = table.clone(); let t0 = Instant::now();
        let (com, wit) = z.commit(table, &mut g).unwrap(); let tc = ms(t0);
        let (y, pr) = z.prove(&com, wit, &point, &mut g).unwrap(); let tp = ms(t0);
        let t1 = Instant::now(); z.verify(&com, &point, y, &pr).unwrap(); let tv = ms(t1);
        if i == 0 { // refused: another value, another point, changed bytes
            assert!(z.verify(&com, &point, y + Q::ONE, &pr).is_err());
            let mut q = point.clone(); q[0] += Q::ONE; assert!(z.verify(&com, &q, y, &pr).is_err());
            for k in (0..pr.0.len()).step_by(pr.0.len() / 40) { let mut q = pr.0.clone(); q[k] ^= 1; assert!(z.verify(&com, &point, y, &Proof(q)).is_err()); }
        } else { c.push(tc); o.push(tp - tc); t.push(tp); v.push(tv); b.push((pr.0.len() + 32) as f64) }
    }
    let r = json!({ "name": name, "tableLog2": n, "queries": queries, "commit": stats(c), "open": stats(o), "prove": stats(t), "verify": stats(v), "bytes": stats(b) });
    let f = |k: &str| r[k]["median"].as_f64().unwrap();
    println!("opening {name}: queries {queries:?}  commit {:.0}  open {:.0}  total {:.0}  verify {:.1} ms  {:.1} kB", f("commit"), f("open"), f("prove"), f("verify"), f("bytes") / 1024.0);
    r
}
fn sqisign(runs: usize) -> Value {
    use sqisign_rs::{Level1, PublicKey, Signature, SigningKey, generate}; use rand_core::OsRng;
    let (mut k, mut s, mut v) = (vec![], vec![], vec![]); let mut size = (0, 0);
    for i in 0..=runs {
        let t = Instant::now(); let (pk, sk): (PublicKey<Level1>, SigningKey<Level1>) = generate(&mut OsRng); let tk = ms(t);
        let m = i.to_le_bytes(); let t = Instant::now(); let sig = sk.sign(&m, &mut OsRng).unwrap(); let ts = ms(t);
        let (pb, sb) = (pk.to_bytes(), sig.to_bytes()); size = (AsRef::<[u8]>::as_ref(&pb).len(), AsRef::<[u8]>::as_ref(&sb).len());
        let t = Instant::now(); let sg = Signature::<Level1>::from_bytes(sb.as_ref()).unwrap(); pk.verify(&m, &sg).unwrap(); let tv = ms(t);
        assert!(pk.verify(b"other", &sig).is_err());
        if i > 0 { k.push(tk); s.push(ts); v.push(tv) }
    }
    let r = json!({ "keygen": stats(k), "sign": stats(s), "verify": stats(v), "publicKeyBytes": size.0, "signatureBytes": size.1 });
    let f = |k: &str| r[k]["median"].as_f64().unwrap();
    println!("SQIsign level I: keygen {:.1}  sign {:.1}  verify {:.2} ms  key {} B  signature {} B", f("keygen"), f("sign"), f("verify"), size.0, size.1); r
}
fn main() {
    let a: Vec<String> = std::env::args().collect(); let runs = a.get(2).map_or(15, |s| s.parse().unwrap());
    let mut g = Rng::from_entropy(); let (mut x, y): (Q, Q) = (g.field(), g.field()); let n = 2_000_000;
    let mul = stats((0..9).map(|_| { let t = Instant::now(); for _ in 0..n { x = x * y } black_box(x); t.elapsed().as_secs_f64() * 1e9 / n as f64 }).collect());
    println!("Fp2 multiplication: {:.1} ns ({})", mul["median"].as_f64().unwrap(), sqisign_verify::fp::arithmetic_backend());
    let t = Instant::now(); let _ = <Q as zo0k::RsField>::point(0); println!("table of roots, once: {:.0} ms", ms(t));
    let open: Vec<Value> = [("balanced", [3, 5, 8], 0), ("balanced, 16-bit grinding", [3, 5, 8], 16), ("fast", [3, 4, 7], 0), ("small", [4, 6, 8], 0)]
        .into_iter().map(|(s, r, pow)| opening(s, params(16, r, pow), runs)).collect();
    let q = |i: usize| open[i]["queries"].clone();
    assert_eq!((q(0), q(1)), (json!([86, 54, 35]), json!([76, 47, 30])), "not the query counts of the paper, section 9.3");
    let out = json!({ "fp2MulNs": mul, "backend": sqisign_verify::fp::arithmetic_backend(), "openings": open, "sqisign": sqisign(runs) });
    std::fs::write(&a[1], serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
