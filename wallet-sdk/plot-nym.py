"""Plot draft for bench-nym.mjs: per-login cost against N, CFRG pseudonyms vs HALP.

Run:  python3 plot-nym.py <dir with bench-nym.json>      # writes bench-nym.png and .pdf there
"""
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator

BLUE, ORANGE = "#257de0", "#f47230"          # CFRG, HALP
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"

out = Path(sys.argv[1])
res = json.loads((out / "bench-nym.json").read_text())
ns = res["config"]["NS"]
cfrg, halp = res["cfrg"], res["halp"]
threads = halp["all-cores"]["snarkThreads"]

plt.rcParams.update({"font.size": 9, "text.color": INK, "axes.labelcolor": INK,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.edgecolor": "#bbbbbb"})
fig, axes = plt.subplots(1, 3, figsize=(11, 4.1))


def time_label(v, _):
    return f"{v / 1000:g} s" if v >= 1000 else f"{v:g} ms"


def size_label(v, _):
    return f"{v / 1000:g} KB" if v >= 1000 else f"{v:g} B"


def cfrg_line(ax, values, style):
    ax.plot(ns, values, color=BLUE, lw=2, ls=style, marker="o", ms=6, mec="white", mew=1.2, zorder=3)


def halp_line(ax, value, style, text):
    ax.axhline(value, color=ORANGE, lw=2, ls=style, zorder=2)
    ax.annotate(text, (ns[0], value), xytext=(0, 3), textcoords="offset points", color=INK2, fontsize=8)


for ax, key, title in [(axes[0], "prove", "Time to prove one login"), (axes[1], "verify", "Time to verify one login")]:
    cfrg_line(ax, [cfrg["repo"][str(n)][key]["median"] for n in ns], "--")
    cfrg_line(ax, [cfrg["msm"][str(n)][key]["median"] for n in ns], "-")
    one, allc = halp["one-core"][key]["median"], halp["all-cores"][key]["median"]
    halp_line(ax, one, "-", f"HALP, 1 core: {time_label(round(one), None)}")
    if key == "prove":
        halp_line(ax, allc, "--", f"HALP, {threads} threads: {time_label(round(allc), None)}")
    ax.set_title(title, loc="left", fontsize=10)

ax = axes[2]
cfrg_line(ax, [cfrg["repo"][str(n)]["loginBytes"] for n in ns], "-")
halp_line(ax, halp["one-core"]["loginBytes"], "-", f"HALP as measured: {halp['one-core']['loginBytes']:,} B")
halp_line(ax, halp["one-core"]["loginBytesBinary"], ":", f"HALP in binary: {halp['one-core']['loginBytesBinary']:,} B")
ax.set_title("Bytes sent per login", loc="left", fontsize=10)

for ax in axes:
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.xaxis.set_major_locator(FixedLocator([1, 10, 100, 1000]))
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_minor_locator(NullLocator())
    ax.set_xlabel("N: sites the CFRG credential covers")
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.spines[["top", "right"]].set_visible(False)
for ax, label in zip(axes, (time_label, time_label, size_label)):  # after set_yscale, which resets it
    ax.yaxis.set_major_formatter(FuncFormatter(label))
axes[0].yaxis.set_major_locator(FixedLocator([50, 100, 300, 1000, 3000, 10000]))
axes[1].yaxis.set_major_locator(FixedLocator([50, 100, 300, 1000, 3000]))
axes[2].yaxis.set_major_locator(FixedLocator([500, 1000, 3000, 10000, 30000]))

handles = [
    Line2D([], [], color=BLUE, lw=2, marker="o", mec="white", label="CFRG, faster MSM variant (size: any variant)"),
    Line2D([], [], color=BLUE, lw=2, ls="--", marker="o", mec="white", label="CFRG, this repo's code"),
    Line2D([], [], color=ORANGE, lw=2, label="HALP (no N)"),
]
fig.legend(handles=handles, loc="upper center", ncol=3, frameon=False, handlelength=4, bbox_to_anchor=(0.5, 1.0))
fig.text(0.01, 0.005, f"{res['platform']['cpu']}; medians of {res['config']['REPS']} logins; log scales. "
         "CFRG runs on one core.", fontsize=7.5, color=INK2)
fig.tight_layout(rect=(0, 0.03, 1, 0.92))
for name in ("bench-nym.png", "bench-nym.pdf"):
    fig.savefig(out / name, dpi=200)
print(out / "bench-nym.png")
