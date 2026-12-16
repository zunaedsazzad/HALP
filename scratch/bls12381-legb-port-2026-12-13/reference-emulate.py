#!/usr/bin/env python3
# reference-emulate.py: run the Poseidon reference code (hadeshash, commit 208b5a16) without SageMath.
#
# Usage, from the repo root. Use -I, because this script reads downloaded files:
#   python3 -I scratch/bls12381-legb-port-2026-12-13/reference-emulate.py \
#       scratch/bls12381-legb-port-2026-12-13/downloads/hadeshash-208b5a16 \
#       circuits/node_modules/circomlib/circuits/poseidon.circom \
#       scratch/bls12381-legb-port-2026-12-13/reference-emulate.json
#
# SageMath is not installed: it needs several GB, and the disk had 2.2 GB free on 2026-12-13. So the
# reference functions run in plain Python, as follows.
#  - calc_round_numbers.py: its function definitions, verbatim (the text before "# Single tests").
#    The module-level demo, which draws random primes with PyCryptodome, is not run;
#    Crypto.Util.number is stubbed so that the import line succeeds.
#  - generate_params_poseidon.sage (the 2023 script with the eprint 2023/537 bound): its round-number
#    functions, verbatim. Sage's binomial() is replaced by the exact integer binomial; its arguments
#    are integral floats here (asserted).
#  - generate_parameters_grain.sage: the Grain, round-constant, MDS and algorithm 1-3 functions,
#    verbatim after the two rewrites Sage's preparser makes (a^^b -> a^b, a^b -> a**b). They run on
#    the small GF(p) linear-algebra shim below (F, vector, matrix, VectorSpace, eigenspaces_right...).
#    The shim is tested in self_test() before use: known eigenvalues, an intersection, and one
#    negative control for each failure path of algorithms 1-3.
import hashlib, json, math, re, sys, time, types

Q_BLS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
P_BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617
CURVES = [('bls12381', Q_BLS, 255), ('bn254', P_BN, 254)]  # n as in the reference's own examples
R_F = 8

# ---------------------------------------------------------------- GF(p) shim (Sage subset)
class Field:
    def __init__(self, p): self.p = p
    def __call__(self, x):
        if isinstance(x, Fe):
            assert x.F.p == self.p
            return x
        return Fe(self, int(x) % self.p)
    def __contains__(self, x): return isinstance(x, Fe) and x.F.p == self.p
    def __repr__(self): return 'GF(%#x)' % self.p

class Fe:
    __slots__ = ('F', 'v')
    def __init__(self, F, v): self.F, self.v = F, v
    def _o(self, o): return o.v if isinstance(o, Fe) else int(o) % self.F.p
    def __add__(self, o): return Fe(self.F, (self.v + self._o(o)) % self.F.p)
    __radd__ = __add__
    def __sub__(self, o): return Fe(self.F, (self.v - self._o(o)) % self.F.p)
    def __rsub__(self, o): return Fe(self.F, (self._o(o) - self.v) % self.F.p)
    def __mul__(self, o): return Fe(self.F, (self.v * self._o(o)) % self.F.p)
    __rmul__ = __mul__
    def __neg__(self): return Fe(self.F, (-self.v) % self.F.p)
    def __pow__(self, e): return Fe(self.F, pow(self.v, int(e), self.F.p))  # e = -1: inverse
    def __eq__(self, o):
        if isinstance(o, Fe): return self.F.p == o.F.p and self.v == o.v
        if isinstance(o, int): return self.v == o % self.F.p
        return NotImplemented
    def __ne__(self, o):
        r = self.__eq__(o)
        return r if r is NotImplemented else not r
    def __hash__(self): return hash(self.v)
    def __int__(self): return self.v
    def __repr__(self): return hex(self.v)

def _rref(rows, n, p):
    """Reduced row echelon form of the given rows (lists of ints); returns (nonzero rows, pivots)."""
    R = [[x % p for x in r] for r in rows]
    piv, lead = [], 0
    for c in range(n):
        k = next((i for i in range(lead, len(R)) if R[i][c]), None)
        if k is None: continue
        R[lead], R[k] = R[k], R[lead]
        inv = pow(R[lead][c], -1, p)
        R[lead] = [(x * inv) % p for x in R[lead]]
        for i in range(len(R)):
            if i != lead and R[i][c]:
                f = R[i][c]
                R[i] = [(a - f * b) % p for a, b in zip(R[i], R[lead])]
        piv.append(c)
        lead += 1
        if lead == len(R): break
    return R[:lead], piv

def _kernel(rows, n, p):
    """Basis of {x in F^n : r.x = 0 for every row r}."""
    if not rows: return [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    R, piv = _rref(rows, n, p)
    out = []
    for f in (c for c in range(n) if c not in piv):
        x = [0] * n
        x[f] = 1
        for i, c in enumerate(piv): x[c] = (-R[i][f]) % p
        out.append(x)
    return out

def _matmul(A, B, p):
    cols = list(zip(*B))
    return [[sum(a * b for a, b in zip(row, col)) % p for col in cols] for row in A]

def _charpoly(A, p):
    """det(xI - A), coefficients low -> high (Faddeev-LeVerrier; p > n so 1/k exists)."""
    n = len(A)
    c = [0] * (n + 1)
    c[n] = 1
    Mk = [[0] * n for _ in range(n)]
    for k in range(1, n + 1):
        Mk = _matmul(A, Mk, p)
        for i in range(n): Mk[i][i] = (Mk[i][i] + c[n - k + 1]) % p
        AM = _matmul(A, Mk, p)
        c[n - k] = (-sum(AM[i][i] for i in range(n)) * pow(k, -1, p)) % p
    return c

def _trim(a):
    a = list(a)
    while len(a) > 1 and a[-1] == 0: a.pop()
    return a
def _deg(a): a = _trim(a); return -1 if a == [0] else len(a) - 1
def _psub(a, b, p):
    m = max(len(a), len(b))
    return _trim([((a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0)) % p for i in range(m)])
def _pmul(a, b, p):
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b): r[i + j] = (r[i + j] + x * y) % p
    return _trim(r)
def _pdivmod(a, b, p):
    a, b = _trim(a), _trim(b)
    inv = pow(b[-1], -1, p)
    q = [0] * max(1, len(a) - len(b) + 1)
    while _deg(a) >= _deg(b) and a != [0]:
        d = len(a) - len(b)
        f = (a[-1] * inv) % p
        q[d] = f
        a = _trim([(a[i] - f * b[i - d]) % p if i >= d else a[i] for i in range(len(a))])
    return _trim(q), a
def _monic(a, p):
    a = _trim(a)
    inv = pow(a[-1], -1, p)
    return [(x * inv) % p for x in a]
def _pgcd(a, b, p):
    a, b = _trim(a), _trim(b)
    while b != [0]: a, b = b, _pdivmod(a, b, p)[1]
    return _monic(a, p)
def _ppowmod(base, e, f, p):
    r, b = [1], _pdivmod(base, f, p)[1]
    while e:
        if e & 1: r = _pdivmod(_pmul(r, b, p), f, p)[1]
        b = _pdivmod(_pmul(b, b, p), f, p)[1]
        e >>= 1
    return r

def _split_linear(g, p):
    d = _deg(g)
    if d <= 0: return []
    if d == 1: return [(-g[0] * pow(g[1], -1, p)) % p]
    for a in range(1, 10000):  # equal-degree splitting with deterministic shifts
        k = _pgcd(g, _psub(_ppowmod([a, 1], (p - 1) // 2, g, p), [1], p), p)
        if 0 < _deg(k) < d:
            return _split_linear(k, p) + _split_linear(_pdivmod(g, k, p)[0], p)
    raise RuntimeError('root splitting failed')

def roots_in_field(f, p):
    """Distinct roots in F_p of f: split gcd(f, x^p - x)."""
    f = _monic(f, p)
    if _deg(f) <= 0: return []
    g = _pgcd(f, _psub(_ppowmod([0, 1], p, f, p), [0, 1], p), p)
    return sorted(_split_linear(g, p))

class Vec:
    __slots__ = ('F', 'e')
    def __init__(self, F, entries):
        self.F = F
        self.e = [x.v if isinstance(x, Fe) else int(x) % F.p for x in entries]
    def __len__(self): return len(self.e)
    def __getitem__(self, k):
        return Vec(self.F, self.e[k]) if isinstance(k, slice) else Fe(self.F, self.e[k])
    def __iter__(self): return (Fe(self.F, x) for x in self.e)
    def __eq__(self, o): return isinstance(o, Vec) and o.e == self.e
    def __repr__(self): return '(' + ', '.join(hex(x) for x in self.e) + ')'

class Subspace:
    """Subspace of F^n, kept as its reduced echelon basis, so == compares subspaces."""
    def __init__(self, F, n, vectors):
        self.F, self.n = F, n
        rows = [v.e if isinstance(v, Vec) else [int(x) % F.p for x in v] for v in vectors]
        for r in rows: assert len(r) == n
        self.B = _rref(rows, n, F.p)[0] if rows else []
    def basis(self): return [Vec(self.F, b) for b in self.B]
    def dimension(self): return len(self.B)
    def subspace(self, vectors):
        assert self.dimension() == self.n, 'the reference only calls subspace() on the ambient V'
        return Subspace(self.F, self.n, vectors)
    def intersection(self, o):
        p = self.F.p
        if o.dimension() == o.n: return self  # U ∩ F^n = U
        if self.dimension() == self.n: return o
        ann = _kernel(self.B, self.n, p) if self.B else [[1 if i == j else 0 for j in range(self.n)] for i in range(self.n)]
        ann_o = _kernel(o.B, o.n, p) if o.B else [[1 if i == j else 0 for j in range(o.n)] for i in range(o.n)]
        return Subspace(self.F, self.n, _kernel(ann + ann_o, self.n, p))  # U∩W = ann(ann U + ann W)
    def __eq__(self, o): return isinstance(o, Subspace) and o.n == self.n and o.B == self.B
    def __ne__(self, o): return not self.__eq__(o)

class Mat:
    __slots__ = ('F', 'r', 'nc')
    def __init__(self, F, rows, nc=None):
        self.F, self.r = F, [list(row) for row in rows]
        self.nc = len(self.r[0]) if self.r else (nc or 0)
    def __getitem__(self, ij): return Fe(self.F, self.r[ij[0]][ij[1]])
    def __setitem__(self, ij, val): self.r[ij[0]][ij[1]] = val.v if isinstance(val, Fe) else int(val) % self.F.p
    def rows(self): return [Vec(self.F, row) for row in self.r]
    def transpose(self): return Mat(self.F, [list(c) for c in zip(*self.r)])
    def __mul__(self, o):
        p = self.F.p
        if isinstance(o, Vec): return Vec(self.F, [sum(a * b for a, b in zip(row, o.e)) % p for row in self.r])
        if isinstance(o, Mat): return Mat(self.F, _matmul(self.r, o.r, p))
        return NotImplemented
    def __sub__(self, o): return Mat(self.F, [[(a - b) % self.F.p for a, b in zip(x, y)] for x, y in zip(self.r, o.r)])
    def __pow__(self, e):
        e = int(e)
        assert e >= 0
        n = len(self.r)
        res = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
        b = self.r
        while e:
            if e & 1: res = _matmul(res, b, self.F.p)
            b = _matmul(b, b, self.F.p)
            e >>= 1
        return Mat(self.F, res)
    def __eq__(self, o): return isinstance(o, Mat) and self.r == o.r
    def __ne__(self, o): return not self.__eq__(o)
    def right_kernel(self): return Subspace(self.F, self.nc, _kernel(self.r, self.nc, self.F.p))
    def eigenspaces_right(self, format='galois'):
        # Sage lists one entry per irreducible factor of the charpoly; the reference skips the entries
        # whose eigenvalue is not in F, so only the F-rational ones are returned here.
        p, n = self.F.p, len(self.r)
        out = []
        for lam in roots_in_field(_charpoly(self.r, p), p):
            A = [[(self.r[i][j] - (lam if i == j else 0)) % p for j in range(n)] for i in range(n)]
            out.append((Fe(self.F, lam), Subspace(self.F, n, _kernel(A, n, p))))
        return out

def make_shim(p):
    F = Field(p)
    def matrix(*a):
        if len(a) == 1 and isinstance(a[0], Field): return Mat(F, [])
        if len(a) == 3 and isinstance(a[0], Field): return Mat(F, [[0] * a[2] for _ in range(a[1])])
        if len(a) == 1 and isinstance(a[0], list):
            return Mat(F, [v.e if isinstance(v, Vec) else [int(x) % p for x in v] for v in a[0]])
        raise TypeError('matrix%r not in the shim' % (a,))
    matrix.circulant = lambda v: Mat(F, [[v.e[(j - i) % len(v)] for j in range(len(v))] for i in range(len(v))])
    def vector(entries): return Vec(F, list(entries))
    def VectorSpace(field, n):
        assert field is F
        return Subspace(F, n, [[1 if i == j else 0 for j in range(n)] for i in range(n)])
    def powerset(X):  # Sage's order: binary counting over the elements
        X = list(X)
        for m in range(1 << len(X)): yield [x for i, x in enumerate(X) if m >> i & 1]
    sage = types.SimpleNamespace(misc=types.SimpleNamespace(misc=types.SimpleNamespace(powerset=powerset)))
    return dict(F=F, GF=lambda q: F, matrix=matrix, vector=vector, VectorSpace=VectorSpace, sage=sage,
                floor=math.floor, ceil=math.ceil)

# ---------------------------------------------------------------- loading the reference functions
def sage_preparse(src):
    """The two Sage preparser rewrites these functions need: ^^ is XOR, ^ is power."""
    return src.replace('^^', '\0').replace('^', '**').replace('\0', '^')

def extract_defs(src, names):
    """Source of the named top-level defs (each runs until the next top-level, non-blank line)."""
    lines, out = src.split('\n'), []
    for name in names:
        i = next(k for k, l in enumerate(lines) if l.startswith('def %s(' % name))
        j = i + 1
        while j < len(lines) and (lines[j].strip() == '' or lines[j][0] in ' \t#'): j += 1
        out.append('\n'.join(lines[i:j]))
    return '\n\n'.join(out) + '\n'

GRAIN_FUNCS = ['grain_sr_generator', 'grain_random_bits', 'init_generator', 'generate_constants',
               'create_mds_p', 'generate_vectorspace', 'subspace_times_matrix', 'algorithm_1',
               'algorithm_2', 'algorithm_3', 'generate_matrix']
ROUND_FUNCS = ['sat_inequiv_alpha', 'get_sbox_cost', 'get_size_cost', 'get_depth_cost',
               'find_FD_round_numbers', 'calc_final_numbers_fixed']

def load_grain(code, p, n, t, rp):
    ns = make_shim(p)
    ns.update(FIELD=1, SBOX=0, FIELD_SIZE=n, NUM_CELLS=t, R_F_FIXED=R_F, R_P_FIXED=rp,
              PRIME_NUMBER=p, INIT_SEQUENCE=[], __name__='hadeshash_grain')
    exec(code, ns)
    ns['grain_gen'] = ns['grain_sr_generator']()  # the reference creates it at module level
    return ns

# ---------------------------------------------------------------- self test of the shim
def self_test(code):
    p = Q_BLS
    g = load_grain(code, p, 255, 3, 57)
    F, matrix, vector = g['F'], g['matrix'], g['vector']
    V3 = g['VectorSpace'](F, 3)
    res = {}
    # 1. Eigenvalues: A = P D P^-1, D = diag(l1, l1, l2) (+) [[0,1],[nr,0]], nr a non-residue, so the
    #    F-rational eigenspaces are l1 (dimension 2) and l2 (dimension 1) and nothing else.
    nr = next(c for c in range(2, 100) if pow(c, (p - 1) // 2, p) == p - 1)
    l1, l2 = 0x1234567, p - 5
    D = [[l1, 0, 0, 0, 0], [0, l1, 0, 0, 0], [0, 0, l2, 0, 0], [0, 0, 0, 0, 1], [0, 0, 0, nr, 0]]
    P = [[(i * 7 + j * j * 3 + 1 + (i == j) * 11) % p for j in range(5)] for i in range(5)]
    R, piv = _rref([P[i] + [1 if i == j else 0 for j in range(5)] for i in range(5)], 10, p)
    assert piv == [0, 1, 2, 3, 4]
    A = Mat(F, _matmul(_matmul(P, D, p), [row[5:] for row in R], p))
    res['eigen_known'] = sorted((int(l), S.dimension()) for l, S in A.eigenspaces_right(format='galois')) == sorted([(l1, 2), (l2, 1)])
    # 2. Intersection: span(e0,e1) ∩ span(e1,e2) = span(e1).
    e = V3.basis()
    res['intersection'] = V3.subspace([e[0], e[1]]).intersection(V3.subspace([e[1], e[2]])) == V3.subspace([e[1]])
    # 3. Negative controls through the verbatim reference algorithms (one per failure path).
    a1, a2 = g['algorithm_1'], g['algorithm_2']
    M_scalar = matrix([vector([5, 0, 0]), vector([0, 5, 0]), vector([0, 0, 5])])
    res['N1_scalar_alg1_code1'] = a1(M_scalar, 3) == [False, 1]
    M_block = matrix([vector([2, 3, 0]), vector([5, 7, 0]), vector([0, 0, 11])])  # e2: eigenvector in {x0=0}
    res['N2_eigvec_in_S_alg1_code2'] = a1(M_block, 3) == [False, 2]
    res['N2_eigvec_in_S_alg2_fails'] = a2(M_block, 3)[0] is False
    M_inv = matrix([vector([3, 0, 0]), vector([5, 0, 1]), vector([7, nr, 0])])  # {x0=0} invariant, no F-eigvec in it
    res['N3_invariant_S_alg1_code3'] = a1(M_inv, 3) == [False, 3]
    g2 = load_grain(code, p, 255, 2, 56)
    M_swap = g2['matrix']([g2['vector']([0, 1]), g2['vector']([1, 0])])  # M^2 = I
    res['N4_swap_alg1_passes'] = g2['algorithm_1'](M_swap, 2) == [True, 0]
    res['N4_swap_alg2_passes'] = g2['algorithm_2'](M_swap, 2)[0] is True
    res['N4_swap_alg3_fails'] = g2['algorithm_3'](M_swap, 2)[0] is False
    res['all'] = all(res.values())
    return res

# ---------------------------------------------------------------- helpers for comparisons
hx = lambda v: '0x%064x' % int(v)
def digest(C, M):
    s = json.dumps({'C': [hx(c) for c in C], 'M': [[hx(x) for x in row] for row in M]}, separators=(',', ':'))
    return hashlib.sha256(s.encode()).hexdigest()

def parse_instance(path):
    src = open(path).read()
    get = lambda k: re.search(r'^%s = (.+)$' % k, src, re.M).group(1)
    C = [int(x, 16) for x in re.findall(r"'(0x[0-9a-fA-F]+)'", get('round_constants'))]
    M = [[int(x, 16) for x in re.findall(r"'(0x[0-9a-fA-F]+)'", row)] for row in re.findall(r'\[([^\[\]]+)\]', get('MDS_matrix'))]
    return dict(t=int(get('t')), R_F=int(get('R_F')), R_P=int(get('R_P')), prime=int(get('prime'), 16), C=C, M=M)

def perm(inst, x):
    p, t, C, M = inst['prime'], inst['t'], inst['C'], inst['M']
    s, k = [v % p for v in x], 0
    for r in range(inst['R_F'] + inst['R_P']):
        full = r < inst['R_F'] // 2 or r >= inst['R_F'] // 2 + inst['R_P']
        s = [(s[i] + C[k + i]) % p for i in range(t)]
        k += t
        s = [pow(v, 5, p) for v in s] if full else [pow(s[0], 5, p)] + s[1:]
        s = [sum(M[i][j] * s[j] for j in range(t)) % p for i in range(t)]  # MDS_matrix_field * vector
    return s

def parse_test_vectors(path):
    out, name, mode = {}, None, None
    for line in open(path).read().split('\n'):
        m = re.match(r'^# (\S+)', line)
        if m: name, mode = m.group(1), None; out[name] = {}; continue
        if line in ('Input:', 'Output:'): mode = line[:-1].lower(); continue
        if mode and line.startswith('['):
            out[name][mode] = [int(x, 16) for x in re.findall(r"'(0x[0-9a-fA-F]+)'", line)]
            mode = None
    return out

# ---------------------------------------------------------------- main
def main(ref_dir, circom_path, out_path):
    t0 = time.time()
    out = {'generated': time.strftime('%Y-%m-%dT%H:%M:%S'), 'reference_dir': ref_dir, 'files': {}}
    for f in ['calc_round_numbers.py', 'generate_parameters_grain.sage', 'generate_params_poseidon.sage',
              'poseidonperm_x5_254_3.sage', 'poseidonperm_x5_254_5.sage', 'poseidonperm_x5_255_3.sage',
              'poseidonperm_x5_255_5.sage', 'test_vectors.txt']:
        out['files'][f] = hashlib.sha256(open('%s/%s' % (ref_dir, f), 'rb').read()).hexdigest()
    m = re.search(r'N_ROUNDS_P\[16\] = \[([0-9, ]+)\]', open(circom_path).read())
    RP = [int(x) for x in m.group(1).split(',')]
    out['circomlib_R_P'] = {'source': circom_path, 'values_t2_to_t17': RP}

    grain_src = sage_preparse(extract_defs(open(ref_dir + '/generate_parameters_grain.sage').read(), GRAIN_FUNCS))
    out['grain_rewrites'] = {'power_rewrites': grain_src.count('**'), 'xor_rewrites': grain_src.count(' ^ ')}
    code = compile(grain_src, 'generate_parameters_grain.sage (extracted, preparsed)', 'exec')

    out['self_test'] = self_test(code)
    if not out['self_test']['all']: raise SystemExit('shim self-test failed: %r' % out['self_test'])

    # 1. Round numbers: both reference calculators, for the real primes.
    sys.modules['Crypto'] = types.ModuleType('Crypto')
    sys.modules['Crypto.Util'] = types.ModuleType('Crypto.Util')
    stub = types.ModuleType('Crypto.Util.number')
    def _no(*a): raise RuntimeError('getPrime is only used by the demo, which is not run')
    stub.getPrime = _no
    sys.modules['Crypto.Util.number'] = stub
    sys.modules['Crypto'].Util = sys.modules['Crypto.Util']
    sys.modules['Crypto.Util'].number = stub
    calc_src = open(ref_dir + '/calc_round_numbers.py').read().split('# Single tests')[0]
    calc_ns = {'__name__': 'calc_round_numbers'}
    exec(compile(calc_src, 'calc_round_numbers.py (definitions)', 'exec'), calc_ns)

    gp_src = extract_defs(open(ref_dir + '/generate_params_poseidon.sage').read(), ROUND_FUNCS)
    assert '^' not in gp_src
    gp_ns = {'__name__': 'generate_params_poseidon'}
    exec('from math import *', gp_ns)
    def binomial(a, b):
        # Sage: exact integer binomial as a RealNumber; math.log(., 2) of it is inf when it exceeds the
        # double range, and the script then uses M + 1. Same here: exact below 2^1100, inf above. The
        # boolean (cost >= M) cannot differ between the two, because both are far above M = 128.
        assert float(a).is_integer() and float(b).is_integer()
        a, b = int(a), int(b)
        if (math.lgamma(a + 1) - math.lgamma(b + 1) - math.lgamma(a - b + 1)) / math.log(2) > 1100:
            return float('inf')
        return math.comb(a, b)
    gp_ns['binomial'] = binomial
    exec(compile(gp_src, 'generate_params_poseidon.sage (round-number functions)', 'exec'), gp_ns)

    rounds = {}
    for cname, p, n in CURVES:
        rows = {}
        for t in range(2, 18):
            calc = calc_ns['calc_final_numbers_fixed'](p, t, 5, 128, True)
            gp_ns.update(FIELD_SIZE=n, NUM_CELLS=t)
            gp = gp_ns['calc_final_numbers_fixed'](p, t, 5, 128, True)
            ref_rp = max(calc[1], gp[1])
            up = -(-ref_rp // t) * t  # "R_P is increased to the closest multiple of t" (generate_parameters_grain.sage:4)
            rows[t] = {'calc_round_numbers': calc[:2], 'generate_params_poseidon_2023': gp[:2],
                       'circomlib': [R_F, RP[t - 2]], 'ref_R_P_rounded_up_to_multiple_of_t': up,
                       'circomlib_equals_rounded_ref': (calc[0] == R_F and gp[0] == R_F and up == RP[t - 2]),
                       'circomlib_meets_ref': (calc[0] <= R_F and gp[0] <= R_F and RP[t - 2] >= ref_rp)}
        rounds[cname] = rows
    out['round_numbers'] = rounds
    out['round_numbers_all_meet'] = all(r['circomlib_meets_ref'] for c in rounds.values() for r in c.values())
    out['round_numbers_all_equal_rounded'] = all(r['circomlib_equals_rounded_ref'] for c in rounds.values() for r in c.values())

    # 2. Published instances: their constants vs the emulated reference generator; perm vs test vectors.
    tv = parse_test_vectors(ref_dir + '/test_vectors.txt')
    inst = {}
    for name, (cname, p, n) in [('x5_254_3', CURVES[1]), ('x5_254_5', CURVES[1]),
                                ('x5_255_3', CURVES[0]), ('x5_255_5', CURVES[0])]:
        I = parse_instance('%s/poseidonperm_%s.sage' % (ref_dir, name))
        assert I['prime'] == p and I['R_F'] == R_F
        g = load_grain(code, p, n, I['t'], I['R_P'])
        g['init_generator'](1, 0, n, I['t'], R_F, I['R_P'])
        C = g['generate_constants'](1, n, I['t'], R_F, I['R_P'], p)
        Mfirst = g['create_mds_p'](n, I['t'])
        vec = tv['poseidonperm_' + name]
        inst[name] = {'t': I['t'], 'R_P': I['R_P'], 'n_constants': len(I['C']),
                      'constants_equal': C == I['C'], 'mds_equal': Mfirst.r == I['M'],
                      'perm_equals_test_vector': perm(I, vec['input']) == vec['output'],
                      'digest': digest(I['C'], I['M'])}
    out['published_instances'] = inst

    # 3. Every width t = 2..17 on both fields: reference generator plus algorithms 1-3, run as
    #    generate_matrix() does (resample until all three pass); count the matrices sampled.
    gen = {}
    for cname, p, n in CURVES:
        rows = {}
        for t in range(2, 18):
            t1 = time.time()
            rp = RP[t - 2]
            g = load_grain(code, p, n, t, rp)
            g['init_generator'](1, 0, n, t, R_F, rp)
            C = g['generate_constants'](1, n, t, R_F, rp, p)
            orig, count = g['create_mds_p'], [0]
            def counting(nn, tt, orig=orig, count=count):
                count[0] += 1
                return orig(nn, tt)
            g['create_mds_p'] = counting
            M = g['generate_matrix'](1, n, t)
            MT = M.transpose()
            rows[t] = {'R_P': rp, 'matrices_sampled': count[0],
                       'accepted_by_alg1_3': True,  # generate_matrix() returns only a matrix that passed all three
                       'transpose_alg1': g['algorithm_1'](MT, t)[0], 'transpose_alg2': g['algorithm_2'](MT, t)[0],
                       'transpose_alg3': g['algorithm_3'](MT, t)[0],
                       'digest': digest(C, M.r), 'C0': hx(C[0]), 'M00': hx(M.r[0][0]), 'seconds': round(time.time() - t1, 2)}
            print(cname, t, json.dumps({k: v for k, v in rows[t].items() if k not in ('digest', 'C0', 'M00')}), flush=True)
        gen[cname] = rows
    out['generator'] = gen
    out['all_first_matrix_accepted'] = all(r['matrices_sampled'] == 1 for c in gen.values() for r in c.values())
    out['seconds'] = round(time.time() - t0, 1)
    open(out_path, 'w').write(json.dumps(out, indent=2) + '\n')
    print('self_test', out['self_test']['all'], 'rounds_meet', out['round_numbers_all_meet'],
          'rounds_equal_rounded', out['round_numbers_all_equal_rounded'],
          'instances', {k: (v['constants_equal'], v['mds_equal'], v['perm_equals_test_vector']) for k, v in inst.items()},
          'first_matrix_accepted_everywhere', out['all_first_matrix_accepted'], 'seconds', out['seconds'])

if __name__ == '__main__':
    if len(sys.argv) != 4: raise SystemExit(__doc__ or 'usage: reference-emulate.py <hadeshash-dir> <poseidon.circom> <out.json>')
    main(*sys.argv[1:])
