#!/usr/bin/env python3
"""key-parts.py <key file> [out.json]: what the proving key written by `vega-bench key` contains, by part.
Walks the bincode bytes in the field order of the authors' structs (VegaMcProverKey, SplitR1CSShape,
SplitMultiRoundR1CSShape, R1CSShape, SparseMatrix, HyraxCommitmentKey) and stops with an error unless every byte is
accounted for. Numbers: usize 8 B, field element 32 B; a matrix is values, column indices and row pointers."""
import gzip, json, struct, sys
b = open(sys.argv[1], 'rb').read(); o = 0
def u64():
    global o
    x = struct.unpack_from('<Q', b, o)[0]; o += 8; return x
def skip(n):
    global o
    o += n; assert o <= len(b)
def vec(size): n = u64(); skip(n * size); return n
def matrix(): # values, column indices, row pointers, number of columns
    s = o; nnz = vec(32); v = o; assert vec(8) == nnz; i = o; rows = vec(8) - 1; u64()
    return dict(nonzeros=nnz, rows=rows, bytes=o - s, values=v - s, columnIndices=i - v, rowPointers=o - i)
def shape(head):
    s = o; head(); m = {k: matrix() for k in 'ABC'}
    return dict(bytes=o - s, **{k: sum(x[k] for x in m.values()) for k in ('nonzeros', 'values', 'columnIndices', 'rowPointers')}, matrices=m)
def ck(affine, group):
    s = o; cols = u64(); assert vec(affine) == cols; skip(group); return dict(bytes=o - s, points=cols + 1)
def rounds(): # num_cons, unpadded, num_rounds, three vectors, num_public, width
    for _ in range(3): u64()
    for _ in range(3): vec(8)
    u64(); u64()
def walk(affine, group):
    global o
    o = 0; p = {}
    p['commitment key'] = ck(affine, group)
    p['step circuit matrices'] = shape(lambda: skip(80)); p['core circuit matrices'] = shape(lambda: skip(80))
    p['digest'] = dict(bytes=32); skip(32)
    p['small verifier circuit, by rounds'] = shape(rounds); p['small verifier circuit, as one R1CS'] = shape(lambda: skip(24))
    p['commitment key for the small circuit'] = ck(affine, group)
    assert o == len(b), 'bytes left over'; return p
for sizes in [(a, g) for a in (64, 65, 32, 33) for g in (96, 64, 32, 33)]: # how the points are written; only one fits
    try: parts = walk(*sizes); break
    except (AssertionError, struct.error): parts = None
assert parts, 'the layout does not fit'
assert sum(p['bytes'] for p in parts.values()) == len(b)
out = dict(bytes=len(b), gzipBytes=len(gzip.compress(b, 6)), pointBytes=dict(affine=sizes[0], h=sizes[1]), parts=parts)
for k, p in parts.items(): print(f"{p['bytes']:>11,} B {100 * p['bytes'] / len(b):5.1f} %  {k}" + (f"  ({p['nonzeros']:,} nonzeros: values {p['values']:,}, indices {p['columnIndices']:,}, row pointers {p['rowPointers']:,})" if 'values' in p else ''))
print(f"{len(b):>11,} B total, {out['gzipBytes']:,} B with gzip")
if len(sys.argv) > 2: json.dump(out, open(sys.argv[2], 'w'), indent=2)
