//! The inputs of ../../native/src/lib.rs for the archived version, which has three reputation scores instead of one.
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
                ToktreeEntry { tok: e.tok, token_type: e.token_type, upload_time: e.expiry.sub(F::from(1)), callback_encrypted_input: ct, sig: [0u8; 64] }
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
                new.in_progress_rep = new.in_progress_rep.map(|r| r.add(F::from(gain)));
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
