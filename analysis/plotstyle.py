"""Shared figure style for all plots in the paper.

Systems-paper look: sans-serif labels, light horizontal grid behind the data,
boxed legend at the top, values printed on bars, and one fixed colour per role
(AutoFIM is always crimson; native baselines are navy / orange / grey-green).
"""
import matplotlib.pyplot as plt

OURS = "#C0303B"      # AutoFIM / hybrid / bridge-on
NAVY = "#1F3F55"      # main native baseline
ORANGE = "#E07B28"    # second baseline
SAGE = "#B9CBB8"      # third baseline
SKY = "#8DB4D6"       # reference / ideal (e.g. "2 GPUs"-style upper bound)
TAN = "#D8C39A"       # stacked second component
GREY = "#9A9A9A"
REF_LINE = "#2E8B57"  # dashed "maximum achievable" line

STYLE = {
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
    "font.size": 7.5, "axes.labelsize": 7.5, "xtick.labelsize": 6.8, "ytick.labelsize": 6.8,
    "legend.fontsize": 6.5, "legend.frameon": True, "legend.edgecolor": "#BBBBBB",
    "legend.fancybox": False, "legend.framealpha": 1.0,
    "axes.grid": True, "axes.grid.axis": "y", "grid.color": "#E3E3E3", "grid.linewidth": 0.6,
    "axes.axisbelow": True, "axes.edgecolor": "#555555", "axes.linewidth": 0.6,
    "axes.spines.top": True, "axes.spines.right": True,
    "xtick.major.size": 2.5, "ytick.major.size": 2.5,
    "lines.linewidth": 1.4, "lines.markersize": 3.5,
    "errorbar.capsize": 2,
    "figure.dpi": 150, "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
    "pdf.fonttype": 42, "ps.fonttype": 42,
}


def apply():
    plt.rcParams.update(STYLE)


def label_bars(ax, bars, fmt="{:.0f}", inside=False, fontsize=6, color="black", rotation=0):
    """Print each bar's value on (or just inside) its top, as in systems-paper bar charts."""
    for b in bars:
        h = b.get_height()
        if h != h:  # NaN
            continue
        y = b.get_y() + h
        ax.annotate(fmt.format(h), (b.get_x() + b.get_width() / 2, y),
                    xytext=(0, -8 if inside else 1.5), textcoords="offset points",
                    ha="center", va="bottom", fontsize=fontsize, color=color, rotation=rotation)


def ref_line(ax, y, text, x=None):
    """Dashed horizontal reference (e.g. the number of attempted operations)."""
    ax.axhline(y, ls="--", lw=0.9, color=REF_LINE, zorder=1)
    xmin, xmax = ax.get_xlim()
    ax.text(x if x is not None else (xmin + xmax) / 2, y, text, color=REF_LINE, fontsize=6,
            ha="center", va="bottom")
