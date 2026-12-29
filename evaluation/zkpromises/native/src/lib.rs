//! The zk-promises client and server steps, on two copies of the authors' code:
//!   published   unchanged
//!   tuned       Poseidon constants computed once instead of for every hash; the batch size is a parameter.
//!               The constraint systems are the same (test `tuned_has_the_same_circuits`).
//! The circuit inputs are built as in the authors' benches/circuit_benchmarks.rs, with a new user record every time.
//!
//! Names here (paper name, name in the code):
//!   show        ShowAuthMakeCB, MakePostCircuit            prove "I may post", hand over a ban and a reputation callback
//!   show-only   (not in the paper), RepMeetsMinBeforeCircuit   the same proof without callbacks and rate limit
//!   scan        ScanInc, SweepCircuit                      process one open callback
//!   scan-N      BatchedScan, NSweepCircuit                 process N open callbacks in one proof
//! `Board::Sig` is the paper's centralised setting (the server signs entries), `Board::Tree(h)` the decentralised one.
use std::time::Instant;

pub fn ms(t: Instant) -> f64 { t.elapsed().as_secs_f64() * 1e3 }

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Board { Sig, Tree(usize) }
impl Board {
    pub fn name(&self) -> String { match self { Board::Sig => "sig".into(), Board::Tree(h) => format!("tree{h}") } }
}

macro_rules! variant {
    ($name:ident, $core:ident) => {
        pub mod $name {
            use super::Board;
            pub use $core::{circuits::*, data_structures::*, poseidon_symmetric_enc::payload_seal_tag, schnorr::*, tree_util::create_auth_path, util::F};
            use rand::Rng;
            use std::ops::{Add, Sub};

            /// Puts `leaf` on a bulletin board: a random path of the given length, or a signature of the server.
            pub fn credential(b: Board, leaf: F) -> (CredentialWitness, CredentialWitnessPubInput) {
                let mut rng = rand::thread_rng();
                match b {
                    Board::Tree(h) => { let (root, path) = create_auth_path(&mut rng, leaf, h); (CredentialWitness::Tree(path), CredentialWitnessPubInput::Tree(root)) }
                    Board::Sig => { let sk = SchnorrPrivkey::gen(&mut rng); (CredentialWitness::Sig(sk.sign(&mut rng, &leaf)), CredentialWitnessPubInput::Sig((&sk).into())) }
                }
            }
            /// The same for a posted callback: (witness, posted board, unposted board).
            pub fn posted(b: Board, leaf: F) -> (TokenWitness, TokenWitnessPubInput, TokenWitnessPubInput) {
                let mut rng = rand::thread_rng();
                match b {
                    Board::Tree(h) => { let (root, path) = create_auth_path(&mut rng, leaf, h); (TokenWitness::Tree(path), TokenWitnessPubInput::Tree(root), TokenWitnessPubInput::Tree(root)) }
                    Board::Sig => {
                        let (sk, sk2) = (SchnorrPrivkey::gen(&mut rng), SchnorrPrivkey::gen(&mut rng));
                        (TokenWitness::Sig(sk.sign(&mut rng, &leaf)), TokenWitnessPubInput::Sig((&sk).into()), TokenWitnessPubInput::Sig((&sk2).into()))
                    }
                }
            }
            pub fn ticket(kind: u8) -> ToklistEntry {
                let mut rng = rand::thread_rng();
                ToklistEntry { tok: rng.gen(), token_type: F::from(kind), expiry: rng.gen::<u64>().into(), enc_key: rng.gen() }
            }
            /// The service provider calls the callback with one argument.
            pub fn call(e: &ToklistEntry, arg: F) -> ToktreeEntry {
                let ct = payload_seal_tag(&mut rand::thread_rng(), &e.enc_key, &[arg]);
                ToktreeEntry { tok: e.tok, token_type: e.token_type, upload_time: e.expiry.sub(F::from(1)), callback_encrypted_input: ct.try_into().unwrap(), sig: [0u8; 64] }
            }

            pub fn show(b: Board) -> MakePostCircuit { show_from(b, UserRecord::new(rand::thread_rng()), F::from(0), F::from(3)) }
            pub fn show_from(b: Board, old_record: UserRecord, cutoff_time: F, cur_time: F) -> MakePostCircuit {
                let mut rng = rand::thread_rng();
                let (rep, ban) = (ticket(REP_TOKEN_U8), ticket(BAN_TOKEN_U8));
                let (old_cred_wit, old_cred_wit_pubinput) = credential(b, old_record.commit());
                let mut new = old_record;
                new.add_to_toklist(rep);
                new.add_to_toklist(ban);
                new.nullifier = rng.gen();
                let rep_tok_pkg = TokenPackage { entry: rep, com_rand: rng.gen() };
                let ban_tok_pkg = TokenPackage { entry: ban, com_rand: rng.gen() };
                MakePostCircuit {
                    old_record, old_cred_wit, new_nul: new.nullifier, rep_com_tok_pkg: rep_tok_pkg.commit(), ban_com_tok_pkg: ban_tok_pkg.commit(),
                    rep_tok_pkg, ban_tok_pkg, old_nul: old_record.nullifier, new_cred: new.commit(), old_cred_wit_pubinput,
                    cutoff_time, threshold: rep_score_to_field_sub(10), rep_tok_expiry: rep.expiry, ban_tok_expiry: ban.expiry,
                    buc_size: F::from(60), leak: F::from(10), post_amount: F::from(20), cur_time,
                }
            }

            pub fn show_only(b: Board) -> RepMeetsMinBeforeCircuit {
                let record = UserRecord::new(rand::thread_rng());
                let (old_cred_wit, old_cred_wit_pubinput) = credential(b, record.commit());
                let mut new = record;
                new.nullifier = rand::thread_rng().gen();
                RepMeetsMinBeforeCircuit { record, old_cred_wit, new_nul: new.nullifier, old_nul: record.nullifier, new_cred: new.commit(),
                    old_cred_wit_pubinput, cutoff_time: F::from(0), threshold: rep_score_to_field_sub(10) }
            }

            /// A record with these open callbacks, and the record after a finished scan at time 10 that raised the
            /// reputation by `gain` and processed them all.
            pub fn scanned(entries: &[ToklistEntry], gain: u64) -> (UserRecord, UserRecord) {
                let mut old = UserRecord::new(rand::thread_rng());
                for e in entries { old.add_to_toklist(*e) }
                let mut new = old;
                new.nullifier = rand::thread_rng().gen();
                new.is_sweep_done = true;
                new.current_swept = F::from(10);
                new.in_progress_rep = new.in_progress_rep.add(F::from(gain));
                new.rep = new.in_progress_rep;
                for e in entries { new.in_progress_old_tokens_hash = new.add_to_in_progress_old_tokens_hash(*e) }
                new.issued_tokens_hash = new.in_progress_tokens_hash;
                new.last_swept = new.current_swept;
                (old, new)
            }

            /// One open reputation callback, called with +1.
            pub fn scan(b: Board) -> SweepCircuit {
                let e = ticket(REP_TOKEN_U8);
                let (old, new) = scanned(&[e], 1);
                scan_from(b, e, call(&e, get_default_rep_score().add(F::from(1u8))), old, new)
            }
            pub fn scan_from(b: Board, e: ToklistEntry, c: ToktreeEntry, old: UserRecord, new: UserRecord) -> SweepCircuit {
                let (old_cred_wit, old_cred_wit_pubinput) = credential(b, old.commit());
                let (token_wit, posted_token_wit_pubinput, unposted_token_wit_pubinput) = posted(b, c.hash());
                SweepCircuit {
                    old_record: old, old_cred_wit, token_tree_leaf: c, token_wit, range_tree_leaf_low: Default::default(), range_tree_leaf_high: Default::default(),
                    is_token_posted: true, time_on_sig: F::from(10), new_nul: new.nullifier, token_entry: e, is_sweep_done: new.is_sweep_done, old_cred_wit_pubinput,
                    old_nul: old.nullifier, posted_token_wit_pubinput, unposted_token_wit_pubinput, token_tree_creation_time: F::from(10), new_cred: new.commit(),
                }
            }
        }
    };
}
variant!(published, zkp_published);
variant!(tuned, zkp_tuned);

/// N called callbacks in one proof (tuned copy only: in the published code N is a constant). The same callback N
/// times, as in the authors' benchmark; the cost does not depend on the values.
pub fn scan_batch<const N: usize>(b: Board) -> tuned::NSweepCircuit<N> {
    use std::ops::Add;
    use tuned::*;
    let e = ticket(REP_TOKEN_U8);
    let (old, new) = scanned(&[e; N], N as u64);
    let c = call(&e, get_default_rep_score().add(F::from(1u8)));
    let one = scan_from(b, e, c, old, new);
    NSweepCircuit {
        old_record: old, old_cred_wit: one.old_cred_wit, token_tree_leaf: [c; N], token_wit: std::array::from_fn(|_| one.token_wit.clone()),
        range_tree_leaf_low: [Default::default(); N], range_tree_leaf_high: [Default::default(); N], is_token_posted: [true; N], time_on_sigs: [F::from(10); N],
        new_nul: one.new_nul, token_entry: [e; N], is_sweep_done: true, old_cred_wit_pubinput: one.old_cred_wit_pubinput, old_nul: one.old_nul,
        posted_token_wit_pubinput: one.posted_token_wit_pubinput, unposted_token_wit_pubinput: one.unposted_token_wit_pubinput,
        token_tree_creation_time: one.token_tree_creation_time, new_cred: one.new_cred,
    }
}

/// circom's .r1cs and .wtns files, to run one constraint system on both provers: zk-promises' in snarkjs, HALP's in Rust.
pub mod circom {
    use ark_bls12_381::Fr;
    use ark_ff::{BigInteger, PrimeField, Zero};
    use ark_relations::{lc, r1cs::{ConstraintMatrices, ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable}};

    fn le(x: &Fr) -> Vec<u8> { x.into_bigint().to_bytes_le() }
    fn section(out: &mut Vec<u8>, kind: u32, body: Vec<u8>) {
        out.extend(kind.to_le_bytes()); out.extend((body.len() as u64).to_le_bytes()); out.extend(body);
    }
    /// Wires: 1, the public inputs, the witness; the order arkworks uses too.
    pub fn r1cs(m: &ConstraintMatrices<Fr>) -> Vec<u8> {
        let wires = m.num_instance_variables + m.num_witness_variables;
        let mut head = vec![];
        head.extend(32u32.to_le_bytes()); head.extend(Fr::MODULUS.to_bytes_le());
        for x in [wires, 0, m.num_instance_variables - 1, m.num_witness_variables] { head.extend((x as u32).to_le_bytes()) }
        head.extend((wires as u64).to_le_bytes()); head.extend((m.num_constraints as u32).to_le_bytes());
        let mut body = vec![];
        for i in 0..m.num_constraints {
            for row in [&m.a[i], &m.b[i], &m.c[i]] {
                let mut row: Vec<_> = row.iter().filter(|(v, _)| !v.is_zero()).collect();
                row.sort_by_key(|(_, w)| *w);
                body.extend((row.len() as u32).to_le_bytes());
                for (v, w) in row { body.extend((*w as u32).to_le_bytes()); body.extend(le(v)) }
            }
        }
        let mut out = b"r1cs".to_vec();
        out.extend(1u32.to_le_bytes()); out.extend(3u32.to_le_bytes());
        section(&mut out, 1, head); section(&mut out, 2, body);
        section(&mut out, 3, (0..wires as u64).flat_map(|w| w.to_le_bytes()).collect());
        out
    }
    pub fn wtns(values: &[Fr]) -> Vec<u8> {
        let mut head = vec![];
        head.extend(32u32.to_le_bytes()); head.extend(Fr::MODULUS.to_bytes_le()); head.extend((values.len() as u32).to_le_bytes());
        let mut out = b"wtns".to_vec();
        out.extend(2u32.to_le_bytes()); out.extend(2u32.to_le_bytes());
        section(&mut out, 1, head); section(&mut out, 2, values.iter().flat_map(le).collect());
        out
    }

    struct Reader<'a>(&'a [u8]);
    impl<'a> Reader<'a> {
        fn take(&mut self, n: usize) -> &'a [u8] { let (a, b) = self.0.split_at(n); self.0 = b; a }
        fn u32(&mut self) -> usize { u32::from_le_bytes(self.take(4).try_into().unwrap()) as usize }
        fn u64(&mut self) -> usize { u64::from_le_bytes(self.take(8).try_into().unwrap()) as usize }
        fn fr(&mut self) -> Fr { Fr::from_le_bytes_mod_order(self.take(32)) }
    }
    fn sections<'a>(b: &'a [u8], magic: &[u8]) -> std::collections::HashMap<usize, &'a [u8]> {
        let mut r = Reader(b);
        assert_eq!(r.take(4), magic); r.u32();
        let n = r.u32();
        (0..n).map(|_| { let (k, l) = (r.u32(), r.u64()); (k, r.take(l)) }).collect()
    }
    type Row = Vec<(usize, Fr)>;
    /// A circom circuit with its witness, as an arkworks circuit.
    #[derive(Clone)]
    pub struct Circuit { public: usize, rows: std::sync::Arc<Vec<[Row; 3]>>, witness: std::sync::Arc<Vec<Fr>> }
    impl Circuit {
        pub fn read(r1cs: &[u8], wtns: &[u8]) -> Self {
            let s = sections(r1cs, b"r1cs");
            let mut h = Reader(s[&1]);
            assert_eq!(h.u32(), 32); assert_eq!(h.take(32), Fr::MODULUS.to_bytes_le().as_slice(), "not BLS12-381");
            let (_wires, outs, ins, _prv, _labels, n) = (h.u32(), h.u32(), h.u32(), h.u32(), h.u64(), h.u32());
            let mut c = Reader(s[&2]);
            let rows = (0..n).map(|_| [(); 3].map(|_| (0..c.u32()).map(|_| (c.u32(), c.fr())).collect())).collect();
            let w = sections(wtns, b"wtns");
            let mut v = Reader(w[&2]);
            Circuit { public: outs + ins, rows: std::sync::Arc::new(rows), witness: std::sync::Arc::new((0..w[&2].len() / 32).map(|_| v.fr()).collect()) }
        }
    }
    impl ConstraintSynthesizer<Fr> for Circuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
            let vars: Vec<Variable> = self.witness.iter().enumerate().map(|(i, v)| match i {
                0 => Ok(Variable::One),
                i if i <= self.public => cs.new_input_variable(|| Ok(*v)),
                _ => cs.new_witness_variable(|| Ok(*v)),
            }).collect::<Result<_, _>>()?;
            let make = |r: &Row| -> LinearCombination<Fr> { r.iter().fold(lc!(), |l, (w, k)| l + (*k, vars[*w])) };
            for [a, b, c] in self.rows.iter() { cs.enforce_constraint(make(a), make(b), make(c))? }
            Ok(())
        }
    }
}
