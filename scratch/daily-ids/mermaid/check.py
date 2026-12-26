#!/usr/bin/env python3
"""Render every Mermaid block of HALP_SYSTEM_OVERVIEW.md in headless Chrome and report each one.
Run: python3 scratch/daily-ids/mermaid/check.py   → results.json, page.png next to this file.
Uses ../../a1-migration/mermaid/mermaid.min.js (the copy A1 checked with)."""
import json, re, subprocess, pathlib, html
here = pathlib.Path(__file__).resolve().parent
root = here.parents[2]
md = (root / 'HALP_SYSTEM_OVERVIEW.md').read_text(encoding='utf-8').split('\n')
blocks, cap, i = [], '', 0
while i < len(md):
    if md[i].startswith('**Figure'): cap = md[i]
    if md[i].strip() == '```mermaid':
        j = i + 1
        while md[j].strip() != '```': j += 1
        blocks.append({'line': i + 1, 'caption': cap, 'code': '\n'.join(md[i + 1:j]) + '\n'}); i = j
    i += 1
old = (here / '../../a1-migration/mermaid/index.html').resolve().read_text(encoding='utf-8')
page = re.sub(r'const blocks = \[.*?\];\nwindow', lambda m: 'const blocks = ' + json.dumps(blocks).replace('</', '<\\/') + ';\nwindow', old, count=1, flags=re.S)
page = page.replace('src="mermaid.min.js"', 'src="../../a1-migration/mermaid/mermaid.min.js"')
page = page.replace('window.done = true;', "const r=document.createElement('pre');r.id='results';r.textContent=JSON.stringify(window.results);document.body.appendChild(r);window.done = true;")
(here / 'index.html').write_text(page, encoding='utf-8')
chrome = ['google-chrome', '--headless=new', '--disable-gpu', '--allow-file-access-from-files', '--virtual-time-budget=20000']
dom = subprocess.run(chrome + ['--dump-dom', f'file://{here}/index.html'], capture_output=True, text=True, timeout=90).stdout
res = json.loads(html.unescape(re.search(r'<pre id="results">(.*?)</pre>', dom, re.S).group(1)))
(here / 'results.json').write_text(json.dumps(res, indent=1))
for r in res: print(r)
subprocess.run(chrome + [f'--screenshot={here}/page.png', '--window-size=1100,9000', f'file://{here}/index.html'], capture_output=True, timeout=90)
print(f"{sum(r['ok'] for r in res)} of {len(blocks)} diagrams rendered")
raise SystemExit(0 if len(res) == len(blocks) and all(r['ok'] and r['w'] > 0 for r in res) else 1)
