//! Checks before measuring, and what the published code does and does not enforce (docs/zk-promises-comparison.md §5).
//! The tests of ../../native/tests/published.rs on the authors' unmodified archive (Zenodo 14728077), and its sizes and times.
use ark_bls12_381::Fr;
use ark_ff::Field;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zkp_archive::{published::*, *};

/// Is there a satisfying assignment? The authors' circuits also stop with an assertion when a check fails.
fn accepts<C: ConstraintSynthesizer<Fr>>(c: C) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let cs = ConstraintSystem::<Fr>::new_ref();
        c.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    })).unwrap_or(false)
}
fn count<C: ConstraintSynthesizer<Fr>>(c: C) -> usize {
    let cs = ConstraintSystem::<Fr>::new_ref(); // counted as the authors' benchmark does
    c.generate_constraints(cs.clone()).unwrap();
    cs.num_constraints()
}
fn f(x: u64) -> F { F::from(x) }

#[test]
fn honest_steps_pass_and_changed_inputs_fail() {
    for b in [Board::Sig, Board::Tree(16)] {
        assert!(accepts(show(b)) && accepts(show_only(b)) && accepts(scan(b)));
        let mut c = show(b); c.new_cred += F::ONE; assert!(!accepts(c));
        let mut c = show(b); c.old_nul += F::ONE; assert!(!accepts(c));
        let mut c = show(b); c.threshold = f(6_000_000); assert!(accepts(c), "a new record scores (1+2+3) * 1,000,000");
        let mut c = show(b); c.threshold = f(6_000_001); assert!(!accepts(c), "reputation below the threshold");
        let mut c = scan(b); c.new_cred += F::ONE; assert!(!accepts(c));
        let mut c = scan(b); c.old_nul += F::ONE; assert!(!accepts(c));
    }
}

/// Table 2 of the paper.
#[test]
fn sizes_are_those_of_table_2() {
    for (b, s, c) in [(Board::Sig, 27_503, 55_435), (Board::Tree(16), 24_252, 50_712), (Board::Tree(32), 28_620, 59_448), (Board::Tree(64), 37_356, 76_920)] {
        let got = (count(show(b)), count(scan(b)));
        eprintln!("constraints {b:?}: show {} scan {}, paper {s} {c}", got.0, got.1);
        assert_eq!(got, (s, c));
    }
}

/// Not a check: median proving times. `cargo test --release times -- --ignored --nocapture`
#[test]
#[ignore]
fn times() {
    use ark_bls12_381::Bls12_381;
    use ark_groth16::Groth16;
    use ark_snark::SNARK;
    fn t<C: ConstraintSynthesizer<Fr>>(what: &str, mk: impl Fn() -> C) {
        let mut rng = rand::thread_rng();
        let (pk, _) = Groth16::<Bls12_381>::circuit_specific_setup(mk(), &mut rng).unwrap();
        let mut v: Vec<f64> = (0..9).map(|_| { let c = mk(); let s = std::time::Instant::now(); Groth16::<Bls12_381>::prove(&pk, c, &mut rng).unwrap(); ms(s) }).collect();
        v.sort_by(f64::total_cmp);
        eprintln!("prove {what}: median {:.0} ms, {:.0} to {:.0}, {} threads", v[4], v[0], v[8], rayon::current_num_threads());
    }
    for b in [Board::Sig, Board::Tree(16), Board::Tree(32), Board::Tree(64)] { t(&format!("show {b:?}"), || show(b)); t(&format!("scan {b:?}"), || scan(b)); }
}

/// A finished scan of a called BAN callback leaves the record unbanned.
#[test]
fn published_ban_is_lost_when_the_scan_finishes() {
    for b in [Board::Sig, Board::Tree(16)] {
        let e = ticket(BAN_TOKEN_U8);
        let (old, unbanned) = scanned(&[e], 0);
        assert!(unbanned.banned_until == old.banned_until && unbanned.num_bans == old.num_bans);
        let ban = call(&e, f(5_000_000)); // ban for 5,000,000 time units
        let mut banned = unbanned;
        banned.num_bans = f(1);
        banned.banned_until = f(10 + 5_000_000);
        banned.in_progress_num_bans = banned.num_bans;
        banned.in_progress_banned_until = banned.banned_until;
        assert!(accepts(scan_from(b, e, ban.clone(), old, unbanned)), "{b:?}: the record without the ban is accepted");
        assert!(!accepts(scan_from(b, e, ban.clone(), old, banned)), "{b:?}: the record with the ban is refused");
    }
}

/// The ban check compares the wrong way round: a record banned until the end of time may post, an unbanned one may
/// not once the clock has passed the default value of `banned_until` (1,000,000).
#[test]
fn published_show_accepts_a_banned_record() {
    let mut banned = UserRecord::new(rand::thread_rng());
    banned.banned_until = F::from(BAN_INF);
    banned.num_bans = f(3);
    banned.last_swept = f(2_000_000);
    assert!(accepts(show_from(Board::Sig, banned, f(2_000_000), f(3))));
    let mut honest = UserRecord::new(rand::thread_rng());
    honest.last_swept = f(2_000_000);
    assert!(!accepts(show_from(Board::Sig, honest, f(2_000_000), f(3))));
}

/// The rate-limit counter is not part of the commitment, so the user can set it back.
#[test]
fn published_rate_limit_counter_is_not_committed() {
    let mut full = UserRecord::new(rand::thread_rng());
    full.time_bucket = f(60);
    full.last_uploaded = f(3);
    assert!(!accepts(show_from(Board::Sig, full, f(0), f(3))), "a full bucket stops the post");
    let mut reset = full;
    reset.time_bucket = f(0);
    assert_eq!(full.commit(), reset.commit(), "same commitment");
    assert!(accepts(show_from(Board::Sig, reset, f(0), f(3))));
}

/// The callback's key is not part of the list entry, so with another key the user's scan skips the penalty.
#[test]
fn published_callback_is_skipped_with_another_key() {
    for b in [Board::Sig, Board::Tree(16)] {
        let e = ticket(REP_TOKEN_U8);
        let penalty = call(&e, rep_score_to_field_sub(5));
        let mut other = e;
        other.enc_key += F::ONE;
        let (old, unchanged) = scanned(&[e], 0);
        assert!(!accepts(scan_from(b, e, penalty.clone(), old, unchanged)), "{b:?}: with the right key the penalty must be applied");
        assert!(accepts(scan_from(b, other, penalty, old, unchanged)), "{b:?}: with another key it is not");
    }
}

/// Signature variant: the scan does not check that the called callback is the one in the list.
#[test]
fn published_signature_scan_accepts_another_callback() {
    let (mine, someone) = (ticket(REP_TOKEN_U8), ticket(REP_TOKEN_U8));
    let mut c = mine; c.enc_key = someone.enc_key;
    let bonus = call(&someone, rep_score_to_field_add(5));
    let (mut old, mut new) = scanned(&[mine], 5);
    let mut e = c; e.expiry = someone.expiry;
    // the list holds `mine` with an expiry after the bonus was posted, so that only the ticket differs
    old.issued_tokens_hash = UserRecord::new(rand::thread_rng()).issued_tokens_hash;
    old.add_to_toklist(e);
    new.in_progress_old_tokens_hash = { let mut r = old; r.in_progress_old_tokens_hash = UserRecord::new(rand::thread_rng()).issued_tokens_hash; r.add_to_in_progress_old_tokens_hash(e) };
    assert_ne!(e.tok, bonus.tok);
    assert!(accepts(scan_from(Board::Sig, e, bonus.clone(), old, new)));
    assert!(!accepts(scan_from(Board::Tree(16), e, bonus, old, new)), "the tree variant checks it");
}

/// Signature variant: a called callback can be passed off as never called, with any signed range of unused tickets.
#[test]
fn published_signature_scan_denies_a_called_callback() {
    use zkp_published::tree_util::leaf_hash;
    let mut rng = rand::thread_rng();
    let e = ticket(REP_TOKEN_U8); // called or not: the circuit is not told
    let (old, mut new) = scanned(&[e], 0);
    new.issued_tokens_hash = new.add_to_in_progress_tokens_hash(e); // the callback stays open
    new.in_progress_tokens_hash = new.issued_tokens_hash;
    let mut c = scan_from(Board::Sig, e, call(&e, rep_score_to_field_sub(5)), old, new);
    let sk = SchnorrPrivkey::gen(&mut rng);
    let (low, high) = (f(1), f(2)); // does not contain the ticket's hash
    c.is_token_posted = false;
    c.range_tree_leaf_low = low;
    c.range_tree_leaf_high = high;
    c.unposted_token_wit_pubinput = TokenWitnessPubInput::Sig((&sk).into());
    c.token_wit = TokenWitness::Sig(sk.sign(&mut rng, &leaf_hash(&[leaf_hash(&[low, high]), c.time_on_sig])));
    assert!(accepts(c));
}
