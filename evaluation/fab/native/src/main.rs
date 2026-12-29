//! fab-bench <published|tuned|corrected> <out.json>     measure one variant (one JSON object)
//! fab-bench vectors <out.json>                          Poseidon constants and one login's values, for ../circom
//!
//! Environment: REPS (15), REPS_BIG (5, for R >= 10; two logins for R >= 50, where each has 51 proofs or more), RS, DS, DEPTH (20), FILLS (corrected only).
//! One core: RAYON_NUM_THREADS=1 taskset -c <core> fab-bench ...
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use fab_bench::*;
use serde_json::{json, Value};
use std::time::Instant;

fn env(name: &str, default: &str) -> Vec<usize> {
    std::env::var(name).unwrap_or(default.into()).split(',').filter(|s| !s.is_empty()).map(|s| s.parse().unwrap()).collect()
}
/// The same statistics as wallet-sdk/bench-nym.mjs.
fn stats(a: &[f64]) -> Value {
    let mut s = a.to_vec();
    s.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let n = s.len();
    let q = |p: f64| s[((p * n as f64).ceil() as usize).max(1).min(n) - 1];
    let median = if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 };
    json!({ "n": n, "median": median, "p05": q(0.05), "p95": q(0.95), "mean": a.iter().sum::<f64>() / n as f64, "raw": a })
}
fn size(x: &impl CanonicalSerialize) -> usize { x.uncompressed_size() }

macro_rules! bench {
    ($v:ident) => {{
        use $v::*;
        let ip = IdentityProvider::new();
        let pk = ip.get_schnorr_public();
        let reps = env("REPS", "15")[0];
        let (mut hash, mut sign) = (vec![], vec![]);
        for i in 0..reps + 1 {
            let x: [u8; 32] = rand::random();
            let t = Instant::now(); let h = CryptoUtils::hash_single(&x); let a = ms(t);
            let t = Instant::now(); std::hint::black_box(ip.sign(&h)); let b = ms(t);
            if i > 0 { hash.push(a); sign.push(a + b) }
        }

        // n logins after one warm-up: a new user and a new target realm each time, the same trusted realms.
        let logins = |keys: &Keys, trusted: &[Realm], n: usize| -> Value {
            let mut all = vec![];
            for i in 0..n + 1 {
                let (user, target) = (register(&ip), realm(10));
                let (sent, mut t) = prove(keys, &user, &pk, &target, trusted).expect("the user is not blocked");
                assert!(verify(keys, &sent, &pk, &target, trusted, &mut t), "login refused");
                if i > 0 { all.push(t) }
            }
            let col = |f: fn(&Login) -> f64| stats(&all.iter().map(f).collect::<Vec<_>>());
            json!({ "prove": col(|t| t.prove), "proveAuth": col(|t| t.prove_auth), "proveBlocks": col(|t| t.prove_block), "path": col(|t| t.path),
                "parse": col(|t| t.parse), "verify": col(|t| t.verify), "verifyWithParse": col(|t| t.parse + t.verify),
                "verifyEach": col(|t| t.verify_each), "loginBytes": all[0].bytes })
        };
        let realms = |d: usize, n: usize| -> Vec<Realm> {
            (0..n).map(|_| { let mut r = realm(d); r.block(&rand::random::<[u8; 32]>()).unwrap(); r }).collect()
        };

        let depth = env("DEPTH", "20")[0];
        let keys = Keys::new(depth);
        let (mut by_r, mut by_d, mut by_fill) = (json!({}), json!({}), json!({}));
        for r in env("RS", "0,1,2,5,10,20,100") {
            let v = logins(&keys, &realms(depth, r), if r >= 50 { reps.min(2) } else if r >= 10 { env("REPS_BIG", "5")[0] } else { reps });
            eprintln!("  FAB {:<9} R={r:<3} prove {:>9.1} ms  verify {:>7.2} ms  {:>6} B", stringify!($v), v["prove"]["median"].as_f64().unwrap(), v["verify"]["median"].as_f64().unwrap(), v["loginBytes"]);
            by_r[r.to_string()] = v;
        }
        for d in env("DS", "10,16,20,26,30") {
            let k = Keys::new(d);
            let mut v = logins(&k, &realms(d, 1), reps);
            v["blockProvingKeyBytes"] = json!(size(&k.block.zk_scheme_keys.proving_key));
            eprintln!("  FAB {:<9} d={d:<3} block proof {:>7.1} ms", stringify!($v), v["proveBlocks"]["median"].as_f64().unwrap());
            by_d[d.to_string()] = v;
        }
        // lists with entries (needs the corrected tree); one realm is filled step by step
        if stringify!($v) == "corrected" {
            let mut list = vec![realm(depth)];
            let mut have = 0;
            for n in env("FILLS", "0,1024,4096,16384") {
                while have < n { list[0].block(&rand::random::<[u8; 32]>()).unwrap(); have += 1 }
                let mut v = logins(&keys, &list, reps);
                v["realmStateBytes"] = json!(size(&list[0].realm_info));
                eprintln!("  FAB corrected entries={n:<6} state {:>9} B  path {:>7.3} ms", v["realmStateBytes"], v["path"]["median"].as_f64().unwrap());
                by_fill[n.to_string()] = v;
            }
        }
        json!({
            "variant": stringify!($v), "threads": std::env::var("RAYON_NUM_THREADS").unwrap_or("all".into()), "depth": depth, "reps": reps,
            "nativeCpuBuild": cfg!(target_feature = "adx"),
            "issue": { "total": stats(&sign), "userHash": stats(&hash) },
            "authKeyBytes": { "proving": size(&keys.auth.zk_scheme_keys.proving_key), "verifying": size(&keys.auth.zk_scheme_keys.verifying_key) },
            "blockKeyBytes": { "proving": size(&keys.block.zk_scheme_keys.proving_key), "verifying": size(&keys.block.zk_scheme_keys.verifying_key) },
            "byRealms": by_r, "byDepth": by_d, "byEntries": by_fill,
        })
    }};
}
macro_rules! sizes { ($v:ident) => {{
    let c = |(n, public, private): (usize, usize, usize)| json!({ "constraints": n, "public": public, "private": private });
    let mut block = json!({});
    for d in env("DS", "10,16,20,26,30") { block[d.to_string()] = c($v::ZKBlockManager::circuit_size(d)) }
    json!({ "auth": c($v::ZKAuthManager::circuit_size()), "block": block })
}}}

/// Values of one honest user and two realms, as decimal strings.
fn vectors() -> Value {
    use ark_crypto_primitives::sponge::poseidon::find_poseidon_ark_and_mds;
    use ark_ec::{CurveGroup, PrimeGroup};
    use corrected::*;
    let (ark, mds) = find_poseidon_ark_and_mds::<ark_bls12_381::Fr>(255, 2, 8, 31, 0);
    let table = |m: Vec<Vec<ark_bls12_381::Fr>>| m.iter().map(|r| r.iter().map(|x| x.to_string()).collect::<Vec<_>>()).collect::<Vec<_>>();
    let fr = |b: &[u8]| CryptoUtils::bytes_to_fr(b).to_string();
    let depth = env("DEPTH", "20")[0];
    let ip = IdentityProvider::new();
    let pk = ip.get_schnorr_public();
    let (p, g) = (pk.0.into_affine(), ark_ed_on_bls12_381::EdwardsProjective::generator().into_affine());
    let path = |m: &fab_corrected::crypto::merkle::merkle_proof::MerkleProof| json!({ "root": m.root.to_string(), "lower": m.lower.to_string(),
        "upper": m.upper.to_string(), "index": m.index, "path": m.path.iter().map(|x| x.to_string()).collect::<Vec<_>>() });
    let trusted: Vec<Realm> = (0..env("VEC_REALMS", "1")[0]).map(|_| {
        let mut r = realm(depth);
        for _ in 0..50 { r.block(&rand::random::<[u8; 32]>()).unwrap() }
        r
    }).collect();
    let logins: Vec<_> = (0..env("VEC_LOGINS", "8")[0]).map(|_| {
        let (u, target) = (register(&ip), realm(depth));
        let realms: Vec<_> = trusted.iter().map(|r| {
            let id2 = CryptoUtils::pseudonym(&u.x, &r.realm_info.seed);
            json!({ "seed": fr(&r.realm_info.seed), "free": path(&r.realm_info.acc.get_merkle_proof(id2).unwrap()) })
        }).collect();
        // the first realm after it has blocked this user, with a leaf that does not cover the user
        let mut later = trusted[0].clone();
        later.block(&CryptoUtils::pseudonym(&u.x, &later.realm_info.seed)).unwrap();
        json!({ "x": fr(&u.x), "e": u.sig.e.into_bigint().to_string(), "s": u.sig.s.into_bigint().to_string(),
            "seed": fr(&target.realm_info.seed), "id": fr(&CryptoUtils::pseudonym(&u.x, &target.realm_info.seed)),
            "realms": realms, "blocked": path(&later.realm_info.acc.get_merkle_proof(vec![1]).unwrap()) })
    }).collect();
    json!({ "poseidon": { "ark": table(ark), "mds": table(mds), "full": 8, "partial": 31, "alpha": 5 }, "depth": depth,
        "issuer": [p.x.to_string(), p.y.to_string()], "generator": [g.x.to_string(), g.y.to_string()], "logins": logins })
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let out = match a.get(1).map(String::as_str) {
        Some("published") => bench!(published),
        Some("tuned") => { let mut v = bench!(tuned); v["circuits"] = sizes!(tuned); v }
        Some("corrected") => { let mut v = bench!(corrected); v["circuits"] = sizes!(corrected); v }
        Some("vectors") => vectors(),
        _ => panic!("usage: fab-bench <published|tuned|corrected|vectors> <out.json>"),
    };
    std::fs::write(&a[2], serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
