"""HALP evaluation figures, from one results directory written by evaluation/run-all.sh.

Run:  python3 evaluation/plot_figures.py [results dir]      (default evaluation/results)
Out:  <results>/figures/fig_{breakdown,cdf,scale,cfrg,fab,zkpromises}.{pdf,png}

Plotting only: every value is read from the JSON files of the run. Nothing is synthesised.
"""
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

RES = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "results")
FIG = RES / "figures"
FIG.mkdir(parents=True, exist_ok=True)


def load(rel):
    p = RES / rel
    if not p.exists():
        sys.exit(f"missing {p}: run evaluation/run-all.sh first")
    return json.loads(p.read_text())


NYM = load("bench-nym/bench-nym.json")
E1 = load("bench-nym/halp-one-core/bench-results.json")
EN = load("bench-nym/halp-all-cores/bench-results.json")
SC = load("scale-1core/bench-scale.json")
LARGE = load("cfrg-large/cfrg.json")["msm"]
FAB_JS = load("bench-fab/circom.json")
FAB_RS = load("bench-fab/native-1core/corrected.json")
ZK_RS, ZK_JS, ZK_H = (load(f"bench-zkpromises/{n}.json") for n in ("tuned", "snarkjs-1core", "halp-circuit"))

HALP, CFRG, CFRG2, INK, INK2, GRID = "#f47230", "#257de0", "#8fb8ec", "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.size": 9, "text.color": INK, "axes.labelcolor": INK, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.edgecolor": "#bbbbbb", "savefig.bbox": "tight", "savefig.dpi": 300})
THREADS = EN["platform"]["snarkThreads"]


def style(ax):
    ax.grid(True, color=GRID, lw=0.6)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)


def save(fig, name):
    fig.savefig(FIG / f"{name}.pdf")
    fig.savefig(FIG / f"{name}.png")
    plt.close(fig)
    print(f"  {FIG / name}.pdf/.png")


med = lambda s: s["median"]

# ── fig_breakdown: where a login's time goes ─────────────────────────────────
fig, ax = plt.subplots(figsize=(6.4, 2.4))
parts = [("Leg A + D-link", "proveLegs", "#4c78a8"), ("witness", "wtns", "#9ecae9"),
         ("Groth16", "snarkProve", HALP), ("self-check", "snarkSelfVerify", "#fdae6b")]
vparts = [("Leg A + D-link", "verifyLegs", "#4c78a8"), ("Groth16", "verifySnark", HALP), ("parse", "parse", "#bbbbbb")]
rows = [("Wallet, one core", E1, parts), (f"Wallet, {THREADS} threads", EN, parts),
        ("Website, one core", E1, vparts), (f"Website, {THREADS} threads", EN, vparts)]
seen = set()
for y, (label, run, ps) in enumerate(rows):
    left = 0
    for name, key, color in ps:
        v = med(run["timings_ms"][key])
        ax.barh(y, v, left=left, color=color, edgecolor="white", label=None if name in seen else name)
        seen.add(name)
        left += v
    ax.text(left + 8, y, f"{left:.0f} ms", va="center", fontsize=8, color=INK2)
ax.set_yticks(range(len(rows)), [r[0] for r in rows])
ax.invert_yaxis()
ax.set_xlabel("median time (ms)")
style(ax)
ax.legend(frameon=False, fontsize=7, ncol=3, loc="lower right")
save(fig, "fig_breakdown")

# ── fig_cdf: distribution of prove and verify times ──────────────────────────
fig, axes = plt.subplots(1, 2, figsize=(7, 2.6))
for ax, key, title in ((axes[0], "prove", "Wallet (proveAuth)"), (axes[1], "verify", "Website (verifyLogin)")):
    for run, label, color in ((E1, "one core", HALP), (EN, f"{THREADS} threads", CFRG)):
        x = np.sort(run["timings_ms"][key]["raw"])
        ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", color=color, lw=1.6, label=label)
    ax.set_title(title, fontsize=9)
    ax.set_xlabel("time (ms)")
    style(ax)
axes[0].set_ylabel("fraction of logins")
axes[0].legend(frameon=False, fontsize=8)
save(fig, "fig_cdf")

# ── fig_scale: cost against the credential ───────────────────────────────────
fig, axes = plt.subplots(1, 3, figsize=(11, 3.0))
fig.subplots_adjust(wspace=0.35)
for ax, sweep, xkey, xlabel in ((axes[0], "messages", "L", "signed messages L (1 shown)"),
                                (axes[1], "shown", "shown", f"shown messages (L = {SC['config']['shownL']})")):
    pts = SC["sweeps"][sweep]
    x = [p[xkey] for p in pts]
    for key, label, color in (("prove", "wallet prove", HALP), ("verify", "website verify", CFRG), ("issue", "issuance", INK2)):
        y = [med(p["timings_ms"][key]) for p in pts]
        lo = [p["timings_ms"][key]["p05"] for p in pts]
        hi = [p["timings_ms"][key]["p95"] for p in pts]
        ax.plot(x, y, marker="o", ms=4, color=color, label=label)
        ax.fill_between(x, lo, hi, color=color, alpha=0.15, lw=0)
    ax.set_xlabel(xlabel)
    ax.set_ylabel("median (ms); band p05–p95")
    style(ax)
axes[0].legend(frameon=False, fontsize=8)
pts = SC["sweeps"]["messages"]
axes[2].plot([p["L"] for p in pts], [p["sizes_bytes"]["binaryTotal"] for p in pts], marker="o", ms=4, color=HALP)
axes[2].set_xlabel("signed messages L (1 shown)")
axes[2].set_ylabel("login size, binary (bytes)")
style(axes[2])
save(fig, "fig_scale")

# ── fig_cfrg: CFRG per-verifier pseudonyms against HALP, by N ────────────────
msm = {**{int(k): v for k, v in NYM["cfrg"]["msm"].items()}, **{int(k): v for k, v in LARGE.items()}}
repo = {int(k): v for k, v in NYM["cfrg"]["repo"].items()}
ns, nr = sorted(msm), sorted(repo)
h1, hn = NYM["halp"]["one-core"], NYM["halp"]["all-cores"]
fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
for ax, key, title in ((axes[0], "prove", "Prove (wallet)"), (axes[1], "verify", "Verify (website)")):
    ax.plot(nr, [med(repo[n][key]) for n in nr], color=CFRG2, marker="o", ms=4, label="CFRG, repo code")
    ax.plot(ns, [med(msm[n][key]) for n in ns], color=CFRG, marker="o", ms=4, label="CFRG, Pippenger MSM")
    ax.axhline(med(h1[key]), color=HALP, lw=2, label="HALP, one core")
    ax.axhline(med(hn[key]), color=HALP, lw=1.2, ls="--", label=f"HALP, {THREADS} threads")
    ax.set_title(title, fontsize=9)
    ax.set_ylabel("median time (ms)")
for ax in axes[:2]:
    ax.set_xscale("log")
    ax.set_yscale("log")
axes[2].plot(ns, [msm[n]["loginBytes"] for n in ns], color=CFRG, marker="o", ms=4, label="CFRG")
axes[2].axhline(h1["loginBytesBinary"], color=HALP, lw=2, label="HALP, binary")
axes[2].axhline(h1["loginBytes"], color=HALP, lw=1.2, ls="--", label="HALP, JSON as sent")
axes[2].set_xscale("log")
axes[2].set_yscale("log")
axes[2].set_title("Login size", fontsize=9)
axes[2].set_ylabel("bytes")
for ax in axes:
    ax.set_xlabel("N (contexts a CFRG credential covers)")
    style(ax)
axes[0].legend(frameon=False, fontsize=7, loc="lower right")
axes[2].legend(frameon=False, fontsize=7)
save(fig, "fig_cfrg")

# ── fig_fab: FAB against HALP, by number of trusted realms (HALP has none) ───
FAB_C, FAB_C2 = "#1a8f6a", "#8accb4"
js = {int(k): v for k, v in FAB_JS["byRealms"].items()}
rs = {int(k): v for k, v in FAB_RS["byRealms"].items()}
fig, axes = plt.subplots(1, 3, figsize=(11, 3.2))
fig.subplots_adjust(wspace=0.3)
for ax, key, title in ((axes[0], "prove", "Prove (wallet)"), (axes[1], "verifyWithParse", "Verify incl. parse (website)")):
    ax.plot(sorted(js), [med(js[r][key]) for r in sorted(js)], color=FAB_C, marker="o", ms=4, label="FAB, same stack as HALP")
    ax.plot(sorted(rs), [med(rs[r][key]) for r in sorted(rs)], color=FAB_C2, marker="s", ms=4, label="FAB, Rust (corrected)")
    ax.axhline(med(h1[key]), color=HALP, lw=2, label="HALP (no trusted realms)")
    ax.set_title(title, fontsize=9)
    ax.set_ylabel("median time (ms), one core")
axes[2].plot(sorted(rs), [rs[r]["loginBytes"] for r in sorted(rs)], color=FAB_C, marker="o", ms=4, label="FAB")
axes[2].axhline(h1["loginBytesBinary"], color=HALP, lw=2, label="HALP (no trusted realms)")
axes[2].set_title("Login size, binary", fontsize=9)
axes[2].set_ylabel("bytes")
for ax in axes:
    ax.set_xscale("symlog", linthresh=1)
    ax.set_yscale("log")
    ax.set_xlim(-0.25, 140)
    ax.set_xticks(sorted(rs), [str(r) for r in sorted(rs)], fontsize=8)
    ax.minorticks_off()
    ax.set_xlabel("R (trusted realms FAB also checks)")
    style(ax)
axes[0].legend(frameon=False, fontsize=7, loc="upper left")
axes[2].legend(frameon=False, fontsize=7, loc="upper left")
save(fig, "fig_fab")

# ── fig_zkpromises: zk-promises against HALP (they do different jobs; see docs/zk-promises-comparison.md) ───────
ZK_C, ZK_C2 = "#7a5195", "#c4aed3"
rust = lambda k: med(ZK_RS["steps"][k]["oneCore"]["prove"])
js1 = lambda k: med(ZK_JS["steps"][k]["groth16"])
fig, axes = plt.subplots(1, 2, figsize=(10, 3.2))
fig.subplots_adjust(wspace=0.3)
ax = axes[0]
groups = [("HALP\ncircuit", "halp-auth", HALP, "#fdc3a0"), ("zk-promises\nshow", "show-sig", ZK_C, ZK_C2), ("zk-promises\nscan (one callback)", "scan-sig", ZK_C, ZK_C2)]
for x, (name, key, dark, light) in enumerate(groups):
    r = med(ZK_H["steps"][key]["oneCore"]["prove"]) if key == "halp-auth" else rust(key)
    for dx, v, color, stack in ((-0.2, js1(key), dark, "snarkjs"), (0.2, r, light, "Rust")):
        ax.bar(x + dx, v, width=0.38, color=color)
        ax.text(x + dx, v * 1.08, f"{v:,.0f}\n{stack}", ha="center", fontsize=7, color=INK2)
ax.set_yscale("log")
ax.set_ylim(50, max(js1("scan-sig"), rust("scan-sig")) * 3)
ax.set_xticks(range(len(groups)), [g[0] for g in groups], fontsize=8)
ax.set_ylabel("Groth16 proving (ms), one core")
ax.set_title("SNARK alone, both provers", fontsize=9)
style(ax)
ax = axes[1]
nb = max(int(k[4:-4]) for k in ZK_RS["steps"] if k.startswith("scan") and k.endswith("-sig") and k != "scan-sig")
p = np.arange(1, 51)
h = med(h1["prove"]) / 1000
show_s, cb1, cbn = rust("show-sig") / 1000, rust("scan-sig") / 1000, rust(f"scan{nb}-sig") / nb / 1000
ax.plot(p, p * (show_s + 2 * cb1), color=ZK_C, lw=1.8, label="zk-promises (Rust), scans one by one")
ax.plot(p, p * (show_s + 2 * cbn), color=ZK_C2, lw=1.8, label=f"zk-promises (Rust), scans in batches of {nb}")
ax.plot(p, p * h, color=HALP, lw=1.2, ls="--", label="HALP (JS), one login per action")
ax.plot(p, np.full(len(p), h), color=HALP, lw=2, label="HALP (JS), one login a day")
ax.set_yscale("log")
ax.set_xlabel("actions a day at one website")
ax.set_ylabel("wallet proving a day (s), one core")
ax.set_title("A day at one website (computed)", fontsize=9)
ax.legend(frameon=False, fontsize=7, loc="upper left", bbox_to_anchor=(1.0, 1.0))
style(ax)
save(fig, "fig_zkpromises")
