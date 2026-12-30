//! vega-bench <blocks> <threads> <out.json>     32 blocks = 1920-byte MSO, 16 = 896 bytes; one thread is pinned to CORE (2)
//! vega-bench memory                            peak memory after each phase, 32 blocks
//! vega-bench key <file>                       writes the proving key as bincode (key-parts.py lists what is in it)
//! REPS (15) logins after one warm-up. Every login has a new nonce, device signature and randomness, one holder.
use serde_json::{json, Value};
use std::time::Instant;
use vega_bench::*;
use vega_prover::{traits::circuit::VegaCircuit, vega_mc_zkp::VegaMcZkSNARK};
type S = VegaMcZkSNARK<E>;

fn env(name: &str, d: usize) -> usize { std::env::var(name).map(|s| s.parse().unwrap()).unwrap_or(d) }
/// The same statistics as wallet-sdk/bench-nym.mjs.
fn stats(a: &[f64]) -> Value {
    let mut s = a.to_vec(); s.sort_by(|x, y| x.partial_cmp(y).unwrap()); let n = s.len();
    let q = |p: f64| s[((p * n as f64).ceil() as usize).max(1).min(n) - 1];
    json!({ "n": n, "median": if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }, "p05": q(0.05), "p95": q(0.95), "raw": a })
}
fn timed<T>(to: &mut Vec<f64>, f: impl FnOnce() -> T) -> T { let t = Instant::now(); let r = f(); to.push(t.elapsed().as_secs_f64() * 1e3); r }
fn peak_mb() -> f64 { let s = std::fs::read_to_string("/proc/self/status").unwrap(); s.lines().find(|l| l.starts_with("VmHWM")).unwrap().split_whitespace().nth(1).unwrap().parse::<f64>().unwrap() / 1024.0 }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "memory" {
        let h = Holder::new(32, 1900); let (st, k) = (h.steps(), h.login());
        let (pk, _) = S::setup(&st[0], &k, 32).unwrap(); let m0 = peak_mb();
        let p = S::prep_prove(&pk, &st, &k, false).unwrap(); let m1 = peak_mb();
        S::prove(&pk, &st, &k, p, false).unwrap();
        println!("{}", json!({ "peakMBafter": { "setup": m0, "precompute": m1, "prove": peak_mb() } })); return;
    }
    if a[1] == "key" {
        let h = Holder::new(32, 1900); let (pk, _) = S::setup(&h.steps()[0], &h.login(), 32).unwrap();
        std::fs::write(&a[2], bincode::serialize(&pk).unwrap()).unwrap(); return;
    }
    let (blocks, threads) = (a[1].parse::<usize>().unwrap(), a[2].parse::<usize>().unwrap());
    let core = env("CORE", 2);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).start_handler(move |_| if threads == 1 { unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed(); libc::CPU_SET(core, &mut set);
        assert_eq!(libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set), 0, "cannot pin");
    } }).build().unwrap();
    let out = pool.install(|| {
        let h = Holder::new(blocks, 64 * (blocks - 2) - 20); let mut chain = vec![]; for _ in 0..15 { let mut c = (*h.c).clone(); timed(&mut chain, || c.rehash()); } let (st, k) = (h.steps(), h.login());
        let (mut setup, mut pre, mut prove, mut parse, mut verify, mut both, mut wit) = (vec![], vec![], vec![], vec![], vec![], vec![], vec![]);
        let few = env("REPS_ONCE", 5);
        for _ in 0..few { timed(&mut setup, || S::setup(&st[0], &k, blocks).unwrap()); }
        let (pk, vk) = S::setup(&st[0], &k, blocks).unwrap();
        for _ in 0..few { timed(&mut pre, || S::prep_prove(&pk, &st, &k, false).unwrap()); }
        let mut prep = S::prep_prove(&pk, &st, &k, false).unwrap(); let mut bytes = 0;
        for i in 0..=env("REPS", 15) {
            let k = timed(&mut wit, || h.login()); // the phone's secure element would sign; not part of prove
            let (proof, back) = timed(&mut prove, || S::prove(&pk, &st, &k, prep, false).unwrap()); prep = back;
            let wire = bincode::serialize(&proof).unwrap(); bytes = wire.len(); drop(proof);
            let got: S = timed(&mut parse, || bincode::deserialize(&wire).unwrap());
            timed(&mut verify, || { let (s, c) = got.verify(&vk, blocks).unwrap(); // and the website compares the public values
                assert_eq!(c, k.public_values().unwrap()); assert!(s.iter().enumerate().all(|(i, x)| x[..] == [F::from(i as u64)])); });
            both.push(parse[i] + verify[i]);
            if i == 0 { for v in [&mut wit, &mut prove] { v.clear(); } }
        }
        for v in [&mut parse, &mut verify, &mut both] { v.remove(0); }
        json!({ "blocks": blocks, "msoBytes": 64 * (blocks - 2), "threads": threads, "setup": stats(&setup), "precompute": stats(&pre), "prove": stats(&prove),
            "parse": stats(&parse), "verify": stats(&verify), "verifyWithParse": stats(&both), "notInProve": { "nonceAndDeviceSignature": stats(&wit), "digestChain": stats(&chain) }, "proofBytes": bytes,
            "pkBytes": bincode::serialized_size(&pk).unwrap(), "vkBytes": bincode::serialized_size(&vk).unwrap() })
    });
    let m = |k: &str| out[k]["median"].as_f64().unwrap();
    println!("{blocks} blocks, {threads} threads: setup {:.0} precompute {:.0} prove {:.1} [{:.0}-{:.0}] verify+parse {:.1} ms, proof {} B pk {} vk {}", m("setup"), m("precompute"), m("prove"),
        out["prove"]["p05"].as_f64().unwrap(), out["prove"]["p95"].as_f64().unwrap(), m("verifyWithParse"), out["proofBytes"], out["pkBytes"], out["vkBytes"]);
    std::fs::write(&a[3], serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
