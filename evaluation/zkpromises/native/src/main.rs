//! zkp-bench <published|tuned> <out.json>        measure one copy of the code, on one core and on all threads
//! zkp-bench export <dir>                        the exact circuits and N witnesses each, as circom files for snarkjs
//! zkp-bench halp <r1cs> <wtns> <out.json>       HALP's circuit on this Rust prover
//!
//! Environment: REPS (15), REPS_BIG (3, for batches of 8 and more), CORE (2), BATCHES (2,4,8,16), WITNESSES (16).
//! Keys are made on all threads; the one-core figures run in a one-thread pool pinned to CORE.
use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{prepare_verifying_key, Groth16, Proof};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, OptimizationGoal};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use rayon::{ThreadPool, ThreadPoolBuilder};
use serde_json::{json, Value};
use std::time::Instant;
use zkp_bench::*;

type G = Groth16<Bls12_381>;

fn env(name: &str, default: usize) -> usize { std::env::var(name).map(|s| s.parse().unwrap()).unwrap_or(default) }
/// The same statistics as wallet-sdk/bench-nym.mjs.
fn stats(a: &[f64]) -> Value {
    let mut s = a.to_vec();
    s.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let n = s.len();
    let q = |p: f64| s[((p * n as f64).ceil() as usize).max(1).min(n) - 1];
    let median = if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 };
    json!({ "n": n, "median": median, "p05": q(0.05), "p95": q(0.95), "mean": a.iter().sum::<f64>() / n as f64, "raw": a })
}
fn pinned() -> ThreadPool {
    let core = env("CORE", 2);
    ThreadPoolBuilder::new().num_threads(1).start_handler(move |_| unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(core, &mut set);
        assert_eq!(libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set), 0, "cannot pin");
    }).build().unwrap()
}
/// The finished constraint system, as the prover sees it.
fn synthesize<C: ConstraintSynthesizer<Fr>>(c: C) -> ark_relations::r1cs::ConstraintSystemRef<Fr> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    c.generate_constraints(cs.clone()).unwrap();
    cs.finalize();
    assert!(cs.is_satisfied().unwrap());
    cs
}

/// One step: `make` builds its inputs (fresh each time), then prove, encode, decode and verify.
fn measure<C: ConstraintSynthesizer<Fr> + Clone + Send>(name: &str, reps: usize, make: impl Fn() -> C + Send + Sync) -> Value {
    let mut rng = rand::thread_rng();
    let cs = synthesize(make());
    let (n, public, private) = (cs.num_constraints(), cs.num_instance_variables() - 1, cs.num_witness_variables());
    drop(cs);
    let t = Instant::now();
    let pk = G::generate_random_parameters_with_reduction(make(), &mut rng).unwrap();
    let setup = ms(t);
    let pvk = prepare_verifying_key(&pk.vk);
    let run = || {
        let mut rng = rand::thread_rng();
        let (mut inputs_ms, mut synth, mut prove, mut parse, mut verify, mut verify_published) = (vec![], vec![], vec![], vec![], vec![], vec![]);
        for i in 0..reps + 1 {
            let t = Instant::now(); let c = make(); let a = ms(t);
            // building the constraint system alone; `prove` contains it again
            let t = Instant::now();
            let cs = ConstraintSystem::<Fr>::new_ref();
            c.clone().generate_constraints(cs.clone()).unwrap(); cs.finalize();
            let s = ms(t);
            let public: Vec<Fr> = cs.borrow().unwrap().instance_assignment[1..].to_vec();
            drop(cs);
            let t = Instant::now(); let proof = G::create_random_proof_with_reduction(c, &pk, &mut rng).unwrap(); let p = ms(t);
            let mut wire = vec![]; proof.serialize_compressed(&mut wire).unwrap();
            assert_eq!(wire.len(), 192);
            let t = Instant::now(); let got = Proof::<Bls12_381>::deserialize_compressed(&wire[..]).unwrap(); let d = ms(t);
            let t = Instant::now(); let ok = G::verify_with_processed_vk(&pvk, &public, &got).unwrap(); let v = ms(t);
            let t = Instant::now(); let ok2 = G::verify(&pk.vk, &public, &got).unwrap(); let v2 = ms(t); // as the authors' benchmark
            assert!(ok && ok2, "an honest proof was refused");
            let mut other = public.clone(); other[0] += Fr::from(1u8);
            assert!(!G::verify_with_processed_vk(&pvk, &other, &got).unwrap(), "a proof for another input was accepted");
            if i > 0 { inputs_ms.push(a); synth.push(s); prove.push(p); parse.push(d); verify.push(v); verify_published.push(v2) }
        }
        let both: Vec<f64> = parse.iter().zip(&verify).map(|(a, b)| a + b).collect();
        json!({ "inputs": stats(&inputs_ms), "synthesis": stats(&synth), "prove": stats(&prove), "parse": stats(&parse), "verify": stats(&verify),
            "verifyWithParse": stats(&both), "verifyAsPublished": stats(&verify_published) })
    };
    let one = pinned().install(&run);
    let all = run();
    eprintln!("  {name:<16} {n:>8} constraints  prove {:>8.1} ms one core, {:>7.1} ms all threads  verify {:>5.2} ms", one["prove"]["median"].as_f64().unwrap(),
        all["prove"]["median"].as_f64().unwrap(), one["verify"]["median"].as_f64().unwrap());
    json!({ "constraints": n, "public": public, "private": private, "provingKeyBytes": pk.uncompressed_size(), "verifyingKeyBytes": pk.vk.uncompressed_size(),
        "setupMs": setup, "proofBytes": 192, "oneCore": one, "allThreads": all })
}

const BOARDS: [Board; 4] = [Board::Sig, Board::Tree(16), Board::Tree(32), Board::Tree(64)];
macro_rules! common {
    ($v:ident, $out:ident) => {{
        let reps = env("REPS", 15);
        for b in BOARDS {
            for (k, v) in [
                (format!("show-{}", b.name()), measure(&format!("show {}", b.name()), reps, || $v::show(b))),
                (format!("scan-{}", b.name()), measure(&format!("scan {}", b.name()), reps, || $v::scan(b))),
            ] { $out[k] = v }
        }
        $out["show-only-sig"] = measure("show-only sig", reps, || $v::show_only(Board::Sig));
        // centralised setting: the server signs the new object commitment after every step
        let sign = || {
            let sk = $v::SchnorrPrivkey::gen(rand::thread_rng());
            let cred = $v::UserRecord::new(rand::thread_rng()).commit();
            stats(&(0..reps + 1).map(|_| { let t = Instant::now(); std::hint::black_box(sk.sign(rand::thread_rng(), &cred)); ms(t) }).skip(1).collect::<Vec<_>>())
        };
        pinned().install(sign)
    }};
}

fn export(dir: &str) {
    use tuned::*;
    fn write<C: ConstraintSynthesizer<Fr>>(dir: &str, name: &str, make: impl Fn() -> C) {
        for i in 0..env("WITNESSES", 16) {
            let cs = synthesize(make());
            if i == 0 { std::fs::write(format!("{dir}/{name}.r1cs"), circom::r1cs(&cs.to_matrices().unwrap())).unwrap() }
            let b = cs.borrow().unwrap();
            let w: Vec<Fr> = b.instance_assignment.iter().chain(&b.witness_assignment).copied().collect();
            std::fs::write(format!("{dir}/{name}.{i}.wtns"), circom::wtns(&w)).unwrap();
        }
    }
    write(dir, "show-only-sig", || show_only(Board::Sig));
    write(dir, "show-sig", || show(Board::Sig));
    write(dir, "show-tree32", || show(Board::Tree(32)));
    write(dir, "scan-sig", || scan(Board::Sig));
    write(dir, "scan-tree32", || scan(Board::Tree(32)));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (mut steps, reps) = (json!({}), env("REPS", 15));
    let mut extra = json!({});
    match a.get(1).map(String::as_str) {
        Some("published") => { extra["serverSign"] = common!(published, steps); }
        Some("tuned") => {
            extra["serverSign"] = common!(tuned, steps);
            let (big, list) = (env("REPS_BIG", 3), std::env::var("BATCHES").unwrap_or("2,4,8,16".into()));
            for n in list.split(',').filter(|s| !s.is_empty()) {
                let b = Board::Sig;
                steps[format!("scan{n}-sig")] = match n {
                    "2" => measure("scan-2 sig", reps, || scan_batch::<2>(b)),
                    "4" => measure("scan-4 sig", reps, || scan_batch::<4>(b)),
                    "8" => measure("scan-8 sig", big, || scan_batch::<8>(b)),
                    "16" => measure("scan-16 sig", big, || scan_batch::<16>(b)),
                    _ => panic!("no batch {n}"),
                };
            }
        }
        Some("export") => return export(&a[2]),
        Some("halp") => {
            let c = circom::Circuit::read(&std::fs::read(&a[2]).unwrap(), &std::fs::read(&a[3]).unwrap());
            steps["halp-auth"] = measure("HALP circuit", reps, || c.clone());
        }
        _ => panic!("usage: zkp-bench <published|tuned> <out.json> | export <dir> | halp <r1cs> <wtns> <out.json>"),
    };
    let v = json!({ "variant": a[1], "reps": reps, "core": env("CORE", 2), "threads": rayon::current_num_threads(), "nativeCpuBuild": cfg!(target_feature = "adx"), "steps": steps, "server": extra });
    std::fs::write(a.last().unwrap(), serde_json::to_string_pretty(&v).unwrap()).unwrap();
}
