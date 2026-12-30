//! The witness of circuits/halp-auth.circom in Rust, from the compiled constraints themselves: every constraint is solved
//! for the one wire it defines. The order is worked out once (`Plan::new`); a login only evaluates it. P and Nf are
//! computed too, not taken as input. Checked against the product's JavaScript: `halp-native check`, js-vectors.mjs.
use ark_bls12_381::Fr;
use ark_ff::{Field, One, Zero};
use ark_relations::{lc, r1cs::{ConstraintMatrices, ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable}};
use std::sync::Arc;

pub const P: usize = 1; pub const NF: usize = 2; pub const CH: usize = 3; pub const DH: usize = 4; pub const NONCE: usize = 5; pub const MS: usize = 6;
type Row = Vec<(Fr, usize)>;
/// a*b = c is solved for `wire`. It stands in c with coefficient 1/inv, or (in_a) in a, and then b is constant 1/b_inv.
struct Step { row: usize, wire: usize, inv: Fr, in_a: bool, b_inv: Fr }
pub struct Plan { rows: Arc<Vec<[Row; 3]>>, wires: usize, before_ch: Vec<Step>, after_ch: Vec<Step> }

fn eval(r: &Row, z: &[Fr]) -> Fr { r.iter().map(|(k, w)| if k.is_one() { z[*w] } else { *k * z[*w] }).sum() }
impl Plan {
    pub fn new(m: &ConstraintMatrices<Fr>) -> Plan {
        let clean = |r: &Row| r.iter().filter(|(k, _)| !k.is_zero()).cloned().collect::<Row>();
        // a constraint 'a*b = c' may be written with the linear part on either side: constant factor always second
        let rows: Vec<[Row; 3]> = (0..m.num_constraints).map(|i| {
            let (a, b, c) = (clean(&m.a[i]), clean(&m.b[i]), clean(&m.c[i])); if a.iter().all(|(_, w)| *w == 0) { [b, a, c] } else { [a, b, c] }
        }).collect();
        let wires = m.num_instance_variables + m.num_witness_variables; assert_eq!(m.num_instance_variables, 7);
        let mut p = Plan { rows: Arc::new(rows), wires, before_ch: vec![], after_ch: vec![] };
        let mut known = vec![false; wires]; for w in [0, DH, NONCE, MS] { known[w] = true }
        let mut used = vec![false; p.rows.len()];
        p.before_ch = p.order(&mut known, &mut used);
        assert!(known[P] && known[NF], "P and Nf must not depend on the challenge");
        known[CH] = true; p.after_ch = p.order(&mut known, &mut used);
        assert!(known.iter().all(|k| *k), "a wire is left without a value"); p
    }
    fn order(&self, known: &mut [bool], used: &mut [bool]) -> Vec<Step> {
        let mut out = vec![];
        loop {
            let before = out.len();
            for (row, [a, b, c]) in self.rows.iter().enumerate() {
                if used[row] { continue }
                let open = |r: &Row| r.iter().filter(|(_, w)| !known[*w]).cloned().collect::<Row>();
                let (oa, ob, oc) = (open(a), open(b), open(c));
                let step = match (&oa[..], &ob[..], &oc[..]) {
                    ([], [], [(k, w)]) => Step { row, wire: *w, inv: k.inverse().unwrap(), in_a: false, b_inv: Fr::zero() },
                    ([(k, w)], [], []) if b.iter().all(|(_, w)| *w == 0) && !b.is_empty() => {
                        let b: Fr = b.iter().map(|(k, _)| *k).sum(); Step { row, wire: *w, inv: k.inverse().unwrap(), in_a: true, b_inv: b.inverse().unwrap() } }
                    _ => continue,
                };
                known[step.wire] = true; used[row] = true; out.push(step);
            }
            if out.len() == before { return out }
        }
    }
    fn run(&self, steps: &[Step], z: &mut [Fr]) {
        for s in steps { // z[s.wire] is still 0, so the open term adds nothing
            let [a, b, c] = &self.rows[s.row];
            z[s.wire] = if s.in_a { (eval(c, z) * s.b_inv - eval(a, z)) * s.inv } else { (eval(a, z) * eval(b, z) - eval(c, z)) * s.inv };
        }
    }
    /// All wires that do not depend on the challenge; P is z[1], Nf is z[2].
    pub fn start(&self, ms: Fr, nonce: Fr, dh: Fr) -> Vec<Fr> {
        let mut z = vec![Fr::zero(); self.wires]; z[0] = Fr::one(); z[MS] = ms; z[NONCE] = nonce; z[DH] = dh; self.run(&self.before_ch, &mut z); z
    }
    pub fn finish(&self, z: &mut [Fr], ch: Fr) { z[CH] = ch; self.run(&self.after_ch, z) }
    pub fn satisfied(&self, z: &[Fr]) -> bool { self.rows.iter().all(|[a, b, c]| eval(a, z) * eval(b, z) == eval(c, z)) }
    pub fn terms(&self) -> usize { self.rows.iter().flatten().map(|r| r.len()).sum() }
    pub fn circuit(&self, z: Vec<Fr>) -> Login { Login { rows: self.rows.clone(), z } }
}

/// The circuit with one login's witness, for arkworks.
#[derive(Clone)]
pub struct Login { rows: Arc<Vec<[Row; 3]>>, z: Vec<Fr> }
impl ConstraintSynthesizer<Fr> for Login {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let vars = self.z.iter().enumerate().map(|(i, v)| match i { 0 => Ok(Variable::One), 1..=MS => cs.new_input_variable(|| Ok(*v)), _ => cs.new_witness_variable(|| Ok(*v)) }).collect::<Result<Vec<_>, _>>()?;
        let make = |r: &Row| -> LinearCombination<Fr> { r.iter().fold(lc!(), |l, (k, w)| l + (*k, vars[*w])) };
        for [a, b, c] in self.rows.iter() { cs.enforce_constraint(make(a), make(b), make(c))? }
        Ok(())
    }
}
