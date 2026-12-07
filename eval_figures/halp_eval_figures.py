#!/usr/bin/env python3
"""
HALP evaluation figures — PLOTTING ONLY.

This script previously synthesised its own data: it drew gamma samples from a seeded RNG
calibrated to the latency means the paper already reported, wrote those samples to CSV, and
plotted them under the series label "Measured". Figure 2(a) fitted a least-squares line to
points generated from `460 + 3*n` and reported the resulting R^2, which was circular by
construction; Figure 2(b) baked a constant-time claim into its generator and then plotted it
as evidence for constant-time verification.

All synthesis has been removed. This script now reads measurements produced by
`wallet-sdk/bench-emit-csv.mjs` and refuses to run if they are absent, so no figure can be
produced without measurements behind it.

Regenerate the inputs with:
    cd wallet-sdk && node bench-emit-csv.mjs

Figures:
    fig_cdf.pdf          latency CDF: Groth16 (Leg B), BBS+ (Leg A), complete hybrid
                         including pi_C. Linear x-axis: with the bounded-response pi_C the
                         three series are within one order of magnitude, so a log axis
                         would now hide the differences it used to be needed to reveal.
    fig_pic.pdf          pi_C prove/verify/size, bit decomposition vs bounded response
    fig_scalability.pdf  (a) BBS+ disclosure cost vs number of disclosed attributes
                         (b) verifier cost by component
"""

from pathlib import Path
import os
import sys

import numpy as np
import matplotlib as mpl
import matplotlib.pyplot as plt

# --------------------------------------------------------------------------- #
# 0.  Paths and global plotting style                                          #
# --------------------------------------------------------------------------- #
ROOT = Path(__file__).resolve().parent
# BENCH_OUT_DIR=<dir>: read <dir>/data and <dir>/bench-pic.json, write <dir>/figures (scratch reruns).
_BO = os.environ.get("BENCH_OUT_DIR")
DATA_DIR = Path(_BO) / "data" if _BO else ROOT / "data"
FIG_DIR = Path(_BO) / "figures" if _BO else ROOT / "figures"
FIG_DIR.mkdir(exist_ok=True)

mpl.rcParams.update({
    "font.family":      "serif",
    "font.size":         9,
    "axes.titlesize":    9,
    "axes.labelsize":    9,
    "xtick.labelsize":   8,
    "ytick.labelsize":   8,
    "legend.fontsize":   8,
    "axes.linewidth":    0.8,
    "lines.linewidth":   1.4,
    "lines.markersize":  4.5,
    "pdf.fonttype":      42,   # editable text in PDF
    "ps.fonttype":       42,
    "savefig.bbox":      "tight",
    "savefig.dpi":       300,
})

C_SNARK  = "#1f77b4"   # blue
C_BBS    = "#ff7f0e"   # orange
C_HYBRID = "#2ca02c"   # green
C_PIC    = "#d62728"   # red
C_GREY   = "#666666"


# --------------------------------------------------------------------------- #
# 1.  Load measurements — never synthesise                                     #
# --------------------------------------------------------------------------- #
def require(name: str) -> Path:
    """Return the path to a measurement file, or abort with instructions."""
    p = DATA_DIR / name
    if not p.exists():
        sys.exit(
            f"\nMissing measurement file: {p}\n\n"
            "This script plots measurements only; it does not generate data.\n"
            "Produce the inputs first:\n\n"
            "    cd wallet-sdk && node bench-emit-csv.mjs\n"
        )
    return p


def load_col(name: str) -> np.ndarray:
    """Load a single-column CSV with a one-line header."""
    return np.loadtxt(require(name), skiprows=1)


def load_named(name: str) -> np.ndarray:
    """Load a comma-separated CSV with a named header row."""
    return np.genfromtxt(require(name), delimiter=",", names=True, dtype=None, encoding="utf-8")


snark_lat  = load_col("snark_latency.csv")
bbs_lat    = load_col("bbs_latency.csv")
hybrid_lat = load_col("hybrid_latency.csv")

pic = np.genfromtxt(require("pic_latency.csv"), delimiter=",", names=True)
pic_prove  = np.atleast_1d(pic["prove_ms"])
pic_verify = np.atleast_1d(pic["verify_ms"])

# The bit-decomposition baseline is optional: it takes ~28 s per sample, so a run may
# legitimately skip it (N_PIC_BITS=0) and keep the committed CSV.
_pic_bits_path = DATA_DIR / "pic_latency_bits.csv"
if _pic_bits_path.exists():
    _pb = np.genfromtxt(_pic_bits_path, delimiter=",", names=True)
    pic_bits_prove  = np.atleast_1d(_pb["prove_ms"])
    pic_bits_verify = np.atleast_1d(_pb["verify_ms"])
else:
    pic_bits_prove = pic_bits_verify = None

attrs_arr = load_named("scale_attrs.csv")
verif_arr = load_named("verifier_breakdown.csv")


# --------------------------------------------------------------------------- #
# 2.  Figure 1 — latency CDF                                                    #
# --------------------------------------------------------------------------- #
def ecdf(x: np.ndarray):
    xs = np.sort(x)
    ys = np.arange(1, len(xs) + 1) / len(xs)
    return xs, ys


fig, ax = plt.subplots(figsize=(3.4, 2.5))

for data, label, ls, color in [
    (bbs_lat,    f"BBS+ only (Leg A), $n$={len(bbs_lat)}",     "--", C_BBS),
    (snark_lat,  f"Groth16 only (Leg B), $n$={len(snark_lat)}", "-",  C_SNARK),
    (hybrid_lat, f"Complete hybrid (A+B+C), $n$={len(hybrid_lat)}", "-.", C_HYBRID),
]:
    xs, ys = ecdf(data)
    ax.step(xs, ys, ls, color=color, label=label, where="post")

# Annotate the hybrid median — the number that actually matters for the paper.
med = float(np.median(hybrid_lat))
ax.axvline(med, color=C_GREY, linestyle=":", linewidth=0.7)
ax.text(med * 1.03, 0.30, f"hybrid p50 = {med:.0f} ms",
        rotation=90, fontsize=7, color=C_GREY, va="bottom")

# Linear, deliberately. The log axis existed because pi_C put the hybrid three orders
# above the other legs; at 844 B and ~10 ms it no longer does, and a log axis would
# now compress the differences that matter.
ax.set_xlim(left=0)
ax.set_xlabel("Proof generation latency (ms)")
ax.set_ylabel("Empirical CDF")
ax.set_ylim(0, 1.02)
ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
ax.grid(axis="y", linestyle=":", alpha=0.5)
ax.legend(loc="upper left", framealpha=0.9)

plt.savefig(FIG_DIR / "fig_cdf.pdf")
plt.savefig(FIG_DIR / "fig_cdf.png")
plt.close(fig)


# --------------------------------------------------------------------------- #
# 2b. Figure — pi_C: bit decomposition vs bounded response                      #
# --------------------------------------------------------------------------- #
# The headline result. Two panels rather than one: time and size have different
# units and different improvement factors, and plotting them on a shared axis
# would misrepresent both.
if pic_bits_prove is not None:
    _pic_json = (Path(_BO) if _BO else ROOT.parent / "wallet-sdk") / "bench-pic.json"
    sizes = None
    if _pic_json.exists():
        import json
        _rows = {r["label"]: r for r in json.loads(_pic_json.read_text())["rows"]}
        # The baseline row carries its arithmetic backend. Use the ported one: it is the
        # controlled comparison. (Size is identical across backends, so this only matters
        # for the label being honest about which run produced it.)
        _base = "bits/250/noble" if "bits/250/noble" in _rows else "bits/250"
        if _base in _rows and "bounded/default" in _rows:
            sizes = (_rows[_base]["sizeBytes"], _rows["bounded/default"]["sizeBytes"])

    fig, (axL, axR) = plt.subplots(1, 2, figsize=(7.0, 2.5))

    labels = ["Bit decomposition\n($\\ell_m$=250)", "Bounded response\n($t$=128)"]
    # Both series are measured on identical arithmetic, so the bars show protocol effect only.
    xpos = np.arange(2)
    w = 0.32
    pv = [np.mean(pic_bits_prove), np.mean(pic_prove)]
    vv = [np.mean(pic_bits_verify), np.mean(pic_verify)]
    pe = [np.std(pic_bits_prove, ddof=1) if len(pic_bits_prove) > 1 else 0,
          np.std(pic_prove, ddof=1) if len(pic_prove) > 1 else 0]
    ve = [np.std(pic_bits_verify, ddof=1) if len(pic_bits_verify) > 1 else 0,
          np.std(pic_verify, ddof=1) if len(pic_verify) > 1 else 0]

    axL.bar(xpos - w / 2, pv, w, yerr=pe, color=C_PIC, capsize=3, label="Prove")
    axL.bar(xpos + w / 2, vv, w, yerr=ve, color=C_SNARK, capsize=3, label="Verify")
    axL.set_yscale("log")
    axL.set_xticks(xpos)
    axL.set_xticklabels(labels)
    axL.set_ylabel("Latency (ms, log scale)")
    axL.legend(loc="upper right", framealpha=0.9)
    axL.grid(axis="y", linestyle=":", alpha=0.4)
    for x, v in zip(xpos - w / 2, pv):
        axL.text(x, v * 1.35, f"{v:,.0f}" if v >= 100 else f"{v:.1f}", ha="center", fontsize=7, color=C_GREY)
    for x, v in zip(xpos + w / 2, vv):
        axL.text(x, v * 1.35, f"{v:,.0f}" if v >= 100 else f"{v:.1f}", ha="center", fontsize=7, color=C_GREY)
    axL.set_ylim(bottom=min(pv + vv) / 3, top=max(pv + vv) * 12)
    axL.text(0.03, 0.94, "(a)", transform=axL.transAxes, fontweight="bold", fontsize=10,
             bbox=dict(facecolor="white", edgecolor="none", pad=1.5))
    axL.set_title(f"{np.mean(pic_bits_prove)/np.mean(pic_prove):,.0f}$\\times$ prove, "
                  f"{np.mean(pic_bits_verify)/np.mean(pic_verify):,.0f}$\\times$ verify", fontsize=8)
    # Say it on the figure: both series run the same arithmetic library with the same
    # fixed-base precomputation, so these bars are a protocol effect and nothing else.
    fig.text(0.5, -0.06, "Both constructions measured on identical arithmetic "
                         "(@noble/curves, fixed-base precomputation): protocol effect only.",
             ha="center", fontsize=7.5, color=C_GREY)

    if sizes:
        axR.bar(xpos, [s / 1024 for s in sizes], 0.5, color=[C_PIC, C_HYBRID])
        axR.set_yscale("log")
        axR.set_xticks(xpos)
        axR.set_xticklabels(labels)
        axR.set_ylabel("Proof size (KiB, log scale)")
        axR.grid(axis="y", linestyle=":", alpha=0.4)
        for x, b in zip(xpos, sizes):
            axR.text(x, (b / 1024) * 1.35,
                     f"{b/1024:.1f} KiB" if b >= 10240 else f"{b:,} B", ha="center", fontsize=7, color=C_GREY)
        # A log axis whose floor sits just under the smaller bar renders it as a sliver;
        # drop the floor so the 844 B bar is actually readable next to the 97.8 KiB one.
        axR.set_ylim(bottom=(min(sizes) / 1024) / 8, top=(max(sizes) / 1024) * 12)
        axR.set_title(f"{sizes[0]/sizes[1]:,.0f}$\\times$ smaller", fontsize=8)
    else:
        axR.text(0.5, 0.5, "run wallet-sdk/bench-pic.js\nfor size data",
                 ha="center", va="center", transform=axR.transAxes, color=C_GREY, fontsize=8)
        axR.set_xticks([])
        axR.set_yticks([])
    axR.text(0.03, 0.94, "(b)", transform=axR.transAxes, fontweight="bold", fontsize=10,
             bbox=dict(facecolor="white", edgecolor="none", pad=1.5))

    plt.tight_layout()
    plt.savefig(FIG_DIR / "fig_pic.pdf")
    plt.savefig(FIG_DIR / "fig_pic.png")
    plt.close(fig)


# --------------------------------------------------------------------------- #
# 3.  Figure 2 — (a) disclosure scaling, (b) verifier breakdown                 #
# --------------------------------------------------------------------------- #
fig, (axA, axB) = plt.subplots(1, 2, figsize=(7.0, 2.6))

# ---- Panel (a): BBS+ disclosure cost vs disclosed attributes --------------- #
n_vals = np.atleast_1d(attrs_arr["n"]).astype(float)
mean_a = np.atleast_1d(attrs_arr["mean_ms"]).astype(float)
std_a  = np.atleast_1d(attrs_arr["std_ms"]).astype(float)

axA.errorbar(n_vals, mean_a, yerr=std_a, fmt="o", color=C_BBS, capsize=3, label="Measured")

slope, intercept = np.polyfit(n_vals, mean_a, 1)
n_fit = np.linspace(0, n_vals.max() * 1.08, 128)
axA.plot(n_fit, intercept + slope * n_fit, "--", color=C_BBS,
         label=fr"Fit: $T = {intercept:.1f} {'-' if slope < 0 else '+'} {abs(slope):.2f}\,n$ ms")

ss_res = np.sum((mean_a - (intercept + slope * n_vals)) ** 2)
ss_tot = np.sum((mean_a - np.mean(mean_a)) ** 2)
r2 = 1 - ss_res / ss_tot if ss_tot > 0 else float("nan")

axA.text(0.03, 0.06, f"$R^2 = {r2:.3f}$", transform=axA.transAxes, fontsize=8, color=C_BBS)
axA.text(0.03, 0.94, "(a)", transform=axA.transAxes, fontweight="bold", fontsize=10)
axA.set_xlabel(r"Disclosed BBS+ attributes $n$ (of 32)")
axA.set_ylabel("BBS+ disclosure latency (ms)")
axA.set_xlim(0, n_vals.max() * 1.08)
axA.grid(linestyle=":", alpha=0.4)
axA.legend(loc="upper right", framealpha=0.9)

# ---- Panel (b): verifier cost by component -------------------------------- #
LABELS = {
    "groth16_verify":  r"Groth16 (Leg B)",
    "legs_A_C_verify": r"Legs A + C ($\pi_C$)",
}
comps = [str(c) for c in np.atleast_1d(verif_arr["component"])]
means = np.atleast_1d(verif_arr["mean_ms"]).astype(float)
errs  = np.atleast_1d(verif_arr["std_ms"]).astype(float)

order = np.argsort(means)
comps = [comps[i] for i in order]
means = means[order]
errs = errs[order]

ypos = np.arange(len(comps))
colors = [C_PIC if "legs" in c else C_SNARK for c in comps]
axB.barh(ypos, means, xerr=errs, color=colors, height=0.55, capsize=3)
axB.set_yticks(ypos)
axB.set_yticklabels([LABELS.get(c, c) for c in comps])
axB.set_xscale("log")
axB.set_xlabel("Verifier latency (ms, log scale)")  # still log: Groth16 vs A+C differ ~10x

total = means.sum()
for y, m in zip(ypos, means):
    axB.text(m * 1.25, y, f"{m:,.1f} ms ({100*m/total:.1f}%)", va="center", fontsize=7, color=C_GREY)

# Log scale needs an explicit left bound (bars nominally start at 0), and enough room on
# the right for the value labels without shrinking the bars into slivers.
axB.set_xlim(left=max(1.0, means.min() / 3), right=means.max() * 60)
axB.set_ylim(-0.6, len(comps) - 0.4)
axB.text(0.03, 0.94, "(b)", transform=axB.transAxes, fontweight="bold", fontsize=10,
         bbox=dict(facecolor="white", edgecolor="none", pad=1.5))
axB.grid(axis="x", linestyle=":", alpha=0.4, which="major")

plt.tight_layout()
plt.savefig(FIG_DIR / "fig_scalability.pdf")
plt.savefig(FIG_DIR / "fig_scalability.png")
plt.close(fig)


# --------------------------------------------------------------------------- #
# 4.  Console summary                                                          #
# --------------------------------------------------------------------------- #
def stats(x, name):
    print(f"  {name:>22s}: n={len(x):<4d} mean={np.mean(x):10.2f}  std={np.std(x, ddof=1) if len(x) > 1 else 0:8.2f}  "
          f"p50={np.median(x):10.2f}  p95={np.quantile(x, 0.95):10.2f}")


print("=" * 78)
print("HALP evaluation figures — MEASURED data")
print("=" * 78)
print("\n[Figure 1] Prover latency (ms):")
stats(bbs_lat,    "BBS+ (Leg A)")
stats(snark_lat,  "Groth16 (Leg B)")
stats(hybrid_lat, "Hybrid (A+B+C)")

print("\n[pi_C measured alone] (ms):")
stats(pic_prove,  "pi_C prove")
stats(pic_verify, "pi_C verify")
if pic_bits_prove is not None:
    stats(pic_bits_prove,  "bits baseline prove")
    stats(pic_bits_verify, "bits baseline verify")
    print(f"\n  improvement: {np.mean(pic_bits_prove)/np.mean(pic_prove):,.0f}x prove  "
          f"{np.mean(pic_bits_verify)/np.mean(pic_verify):,.0f}x verify")

print("\n[Figure 2(a)] BBS+ disclosure vs disclosed attributes:")
print(f"  fit: T = {intercept:.2f} + {slope:.3f}*n   R^2 = {r2:.4f}")
for n, m, s in zip(n_vals, mean_a, std_a):
    print(f"   n={int(n):>2d}  mean={m:8.2f}  std={s:6.2f}")

print("\n[Figure 2(b)] Verifier cost by component:")
for c, m, e in zip(comps, means, errs):
    print(f"   {c:>18s}  mean={m:10.2f} ms  std={e:8.2f}  ({100*m/total:5.1f}%)")

print("\nOutputs:")
for p in sorted(FIG_DIR.iterdir()):
    print(f"  {p.relative_to(ROOT) if p.is_relative_to(ROOT) else p}")
print("=" * 78)
