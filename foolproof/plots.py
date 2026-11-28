"""Robustness-curve plot (static PNG for README/slides). Palette: dataviz reference
categorical slots 1 (blue) and 2 (orange), thin 2px lines, recessive grid, direct labels."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]
INK, MUTED, GRID, SURFACE = "#1f1f1e", "#6b6a64", "#e4e3de", "#fcfcfb"


def robustness_curve(curves: dict[str, tuple[list[int], list[float]]], path: Path,
                     title: str, subtitle: str) -> None:
    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)
    for i, (name, (xs, ys)) in enumerate(curves.items()):
        c = SERIES[i]
        pct = [100 * y for y in ys]
        ax.plot(xs, pct, color=c, lw=2, marker="o", ms=5, mec=SURFACE, mew=1.5, label=name)
        ax.annotate(f"{name}  {pct[-1]:.1f}%", (xs[-1], pct[-1]), xytext=(8, 0),
                    textcoords="offset points", va="center", fontsize=9, color=INK)
        if i == 0:  # one start label: clean detection of every series, no overlap
            start = " / ".join(f"{100 * v[1][0]:.1f}%" for v in curves.values())
            top = max(100 * v[1][0] for v in curves.values())
            ax.annotate(f"no attack: {start}", (xs[0], top), xytext=(0, 8),
                        textcoords="offset points", ha="left", fontsize=8, color=MUTED)
    ax.set_xscale("symlog", linthresh=10)
    xs0 = next(iter(curves.values()))[0]
    ax.set_xticks(xs0)
    ax.set_xticklabels([str(x) for x in xs0])
    ax.set_ylim(0, 100)
    ax.set_xlabel("attack budget (queries to the detector, per file)", color=MUTED, fontsize=9)
    ax.set_ylabel("malware still detected (%)", color=MUTED, fontsize=9)
    ax.grid(True, axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=8)
    fig.suptitle(title, x=0.06, ha="left", fontsize=12, color=INK, weight="bold")
    ax.set_title(subtitle, loc="left", fontsize=9, color=MUTED)
    if len(curves) > 1:
        ax.legend(frameon=False, fontsize=9, loc="lower left")
    fig.tight_layout(rect=(0, 0, 0.88, 1))
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
