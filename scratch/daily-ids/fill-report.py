#!/usr/bin/env python3
"""Fill report-template.md with the numbers of the result files → docs/daily-ids.md. Every {key} must resolve."""
import json, re, pathlib, subprocess, hashlib
H = pathlib.Path(__file__).resolve().parent; R = H.parents[1]; v = {}
ms = lambda x: f"{x:,.0f} ms" if x >= 100 else (f"{x:.1f} ms")
def put(k, s):
    v[k] = ms(s['median']); v[k + '+'] = f"{ms(s['median'])} [{ms(s['p05'])[:-3]}–{ms(s['p95'])[:-3]}]"
halp = {}
for d, key in (('halp-1core', 'h1'), ('halp-12threads', 'h12')):
    j = json.load(open(H / 'measure' / d / 'bench-results.json')); halp[key] = j
    assert j['config']['runs'] == 15 and j['sizes_bytes']['binaryTotal'] == 1136 and j['sizes_bytes']['wireJson'] in (2652, 2653)
    assert len(j['negativeTests']) == 22 and len(j['dailyCases']) == 9 and all(j['negativeTests'].values()) and all(j['dailyCases'].values())
    for t, src in (('p', 'timings_ms'), ('d', 'timings_daily_ms')):
        for k, s in j[src].items(): assert s['n'] == 15; put(f'{key}.{t}.{k}', s)
P, D = halp['h1']['timings_ms'], halp['h1']['timings_daily_ms']
v['add.prep'] = f"{D['prepare']['median'] - P['prepare']['median']:.1f}"; v['add.exp'] = f"{D['expected']['median'] - P['expected']['median']:.1f}"
hp, hv = D['prove']['median'], D['verify']['median']
for d, key in (('cfrg-year', 'y'), ('cfrg-month', 'm')):
    for n, r in json.load(open(H / 'measure' / d / 'cfrg.json'))['msm'].items():
        for k in ('prove', 'verify', 'issue'): put(f'{key}.{n}.{k}', r[k])
        v[f'{key}.{n}.bytes'] = f"{r['loginBytes']:,} B"; v[f'b.{n}'] = f"{r['loginBytes'] / 1136:.0f}"
        x = r['prove']['median'] / hp; v[f'x.{n}'] = f"{max(x, 1 / x):.1f}"; v[f'v.{n}'] = f"{r['verify']['median'] / hv:.1f}"
        assert (key == 'y') == (x > 1), 'the text says year = HALP faster, month = CFRG faster'
v['T.end'] = [l for l in open(H / 'measure/machine.txt') if l.startswith('end')][0].split('T')[1][:5]
def line(f, pat):
    for i, l in enumerate(open(R / f, encoding='utf-8'), 1):
        if pat in l: return str(i)
    raise KeyError(pat)
v['L.ctx'] = line('wallet-sdk/src/poseidon-hash.ts', 'static contextHash('); v['L.chunks'] = line('wallet-sdk/src/poseidon-hash.ts', 'static domainChunks(')
v['L.v4'] = line('wallet-sdk/src/auth-orchestrator.ts', "lp(utf8('HALP_AUTH_V4'))"); v['L.target'] = line('wallet-sdk/src/id-scope.ts', 'export function loginTarget(')
v['L.day'] = line('wallet-sdk/src/domain.ts', 'export function loginDay('); v['L.scope'] = line('verifier-service/src/services/verifier-domain.ts', 'export function loadVerifierIdScope(')
v['L.chday'] = line('verifier-service/src/services/challenge-manager.ts', 'day: utcDay(createdAt)'); v['L.scopeHash'] = line('verifier-service/src/services/auth-checks.ts', 'PoseidonHash.scopeHash(')
# tests
def counts(d):
    c, cur = {}, None
    for f in ('ts-tests.log', 'mjs-tests.log'):
        for l in open(H / d / f, encoding='utf-8'):
            m = re.match(r'=== (?:.*/)?([\w.-]+\.test\.(?:js|mjs))\s*$', l)
            if m: cur = m.group(1); c[cur] = 0
            elif l.startswith('  ✓') and cur: c[cur] += 1
    return c
b, a = counts('baseline/suite'), counts('final/suite')
assert sum(b.values()) == 377 and sum(counts('after-code/suite').values()) == 429
diff = {k: (b.get(k), a.get(k)) for k in set(a) | set(b) if a.get(k) != b.get(k)}
assert diff == {'daily-ids.test.js': (None, 22), 'daily-login.test.mjs': (None, 30), 'ms-leak.test.mjs': (20, 23)}, diff
s = open(H / 'final/suite/summary.txt').read(); m = re.search(r'files passed: (\d+)\s+failed: (\d+)', s)
assert m.group(2) == '0' and 'FAILED' not in s
v['S.files'] = f"**{m.group(1)} passed, 0 failed**"; v['S.checks'] = f"**{sum(a.values())}**"; v['S.same'] = f"{len(b) - 1} files with the same count, `ms-leak` with 3 more"
bad = tot = 0
for l in open(H / 'keys-before.sha256'):
    if not l.strip(): continue
    h, f = l.split(None, 1); f = f.strip().lstrip('*'); p = next(q for q in (R / f, R / 'circuits/build' / f) if q.is_file()); tot += 1
    bad += hashlib.sha256(p.read_bytes()).hexdigest() != h
assert bad == 0; v['S.keys'] = f"all {tot} hashes identical"
# files
stat = subprocess.run(['git', 'diff', '--numstat', '--diff-filter=M', 'bb3063f', '--', '.', ':!scratch'], cwd=R, capture_output=True, text=True).stdout.split('\n')
new = [f for f in subprocess.run(['git', 'diff', '--name-only', '--diff-filter=A', 'bb3063f'], cwd=R, capture_output=True, text=True).stdout.split('\n') if f and not f.startswith('scratch/')]
what = json.load(open(H / 'files.json'))
rows = ['| File | Lines | What |', '|---|---|---|']
for f in sorted(new):
    if f in ('docs/daily-ids.md', 'docs/daily-ids-prompt.md'): continue
    rows.append(f"| **new** `{f}` | {sum(1 for _ in open(R / f, encoding='utf-8'))} | {what[f]} |")
for l in stat:
    if l: x, y, f = l.split('\t'); rows.append(f"| `{f}` | +{x} −{y} | {what[f]} |")
v['FILES'] = '\n'.join(rows)
t = open(H / 'report-template.md', encoding='utf-8').read()
out = re.sub(r'\{([A-Za-z][\w.+]*)\}', lambda m: v[m.group(1)], t)
open(R / 'docs/daily-ids.md', 'w', encoding='utf-8').write(out); json.dump({k: x for k, x in v.items() if k != 'FILES'}, open(H / 'numbers.json', 'w'), indent=1, ensure_ascii=False)
print('docs/daily-ids.md written;', len(v), 'values')
