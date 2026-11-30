#!/usr/bin/env python3
"""Draw F1, recall and precision comparisons for the six evaluated systems.

Inputs:
  * results/metrics_summary.csv  LLM means and SDs (from compare_results.py)
  * results/sast_metrics.csv     SAST confusion counts

Outputs (in --outdir, default results/figures):
  * f1_comparison.png
  * recall_comparison.png
  * precision_comparison.png

Needs matplotlib. LLM bars are the mean of three runs with ±1 SD error bars;
SAST bars are a single run, so they carry no error bars.
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path
from typing import Any

LLM_LABELS = {
    "deepseek-v4.1-flash": "DeepSeek\nV4.1 Flash",
    "glm-5.3-flash": "GLM\n5.3 Flash",
    "muse-spark-1.3-contributor": "Muse Spark\n1.3 Contributor",
}
LLM_ORDER = [
    "muse-spark-1.3-contributor",
    "deepseek-v4.1-flash",
    "glm-5.3-flash",
]
LLM_COLORS = ["#0B4F6C", "#1B7FA8", "#5FB0D6"]
SAST_COLORS = ["#D97706", "#B45309", "#9CA3AF"]

INK = "#1F2937"
MUTED = "#64748B"
GRID = "#CBD5E1"


class SetupError(Exception):
    """Missing input or matplotlib."""


def read_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise SetupError(f"input not found: {path}")
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def load_llms(path: Path) -> list[dict[str, Any]]:
    rows = {row["model"]: row for row in read_rows(path)}
    missing = [name for name in LLM_ORDER if name not in rows]
    if missing:
        raise SetupError(f"{path}: missing model(s): {', '.join(missing)}")
    result = []
    for name in LLM_ORDER:
        row = rows[name]
        result.append(
            {
                "label": LLM_LABELS[name],
                "family": "LLM",
                "precision": float(row["precision_mean"]),
                "precision_sd": float(row["precision_sd"]),
                "recall": float(row["recall_mean"]),
                "recall_sd": float(row["recall_sd"]),
                "f1": float(row["f1_mean"]),
                "f1_sd": float(row["f1_sd"]),
            }
        )
    return result


def load_sast(path: Path) -> list[dict[str, Any]]:
    result = []
    for row in read_rows(path):
        tp, fp, fn, tn = (int(row[key]) for key in ("tp", "fp", "fn", "tn"))
        if tp + fp + fn + tn != 80:
            raise SetupError(f"{path}: {row['tool']} counts sum to {tp + fp + fn + tn}, not 80")
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        result.append(
            {
                "label": f"{row['tool']}\n({row['config']})",
                "family": "SAST",
                "precision": round(precision, 4),
                "precision_sd": 0.0,
                "recall": round(recall, 4),
                "recall_sd": 0.0,
                "f1": round(f1, 4),
                "f1_sd": 0.0,
            }
        )
    return result


def draw(
    llms: list[dict[str, Any]],
    sasts: list[dict[str, Any]],
    metric: str,
    title: str,
    ylabel: str,
    outfile: Path,
) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    entries = [(entry, "LLM") for entry in llms] + [(entry, "SAST") for entry in sasts]
    positions: list[float] = []
    offset = 0.0
    for index, (_, family) in enumerate(entries):
        if index == len(llms):
            offset = 1.4
        positions.append(index + offset)

    values = [entry[metric] for entry, _ in entries]
    errors = [entry[f"{metric}_sd"] for entry, _ in entries]
    colors = LLM_COLORS + SAST_COLORS

    fig, ax = plt.subplots(figsize=(11.5, 6.0))
    fig.patch.set_facecolor("white")
    ax.set_facecolor("white")

    bars = ax.bar(
        positions,
        values,
        width=0.78,
        color=colors,
        edgecolor="white",
        linewidth=0.8,
        zorder=3,
    )

    # Error bars only where a spread exists (LLMs). Drawing them for SAST would
    # put meaningless caps on single-run bars and on PMD's zero.
    spread = [
        (x, value, error)
        for x, value, error in zip(positions, values, errors)
        if error > 0
    ]
    if spread:
        ax.errorbar(
            [x for x, _, _ in spread],
            [value for _, value, _ in spread],
            yerr=[error for _, _, error in spread],
            fmt="none",
            ecolor="#334155",
            elinewidth=1.2,
            capsize=4,
            capthick=1.2,
            zorder=4,
        )

    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 0.022,
            f"{value:.2f}",
            ha="center",
            va="bottom",
            fontsize=10.5,
            fontweight="bold",
            color=INK,
        )

    ax.set_xticks(positions)
    ax.set_xticklabels([entry["label"] for entry, _ in entries], fontsize=10, color=INK)
    ax.set_ylim(0, 1.08)
    ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_ylabel(ylabel, fontsize=11.5, color=INK, labelpad=10)
    ax.grid(axis="y", color=GRID, linewidth=0.8, alpha=0.6, zorder=0)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(axis="both", colors=INK, labelsize=10)

    ax.set_title(title, fontsize=15, fontweight="bold", color=INK, loc="left", pad=18)

    llm_center = sum(positions[: len(llms)]) / len(llms)
    sast_center = sum(positions[len(llms) :]) / len(sasts)
    for center, label in ((llm_center, "LLMs"), (sast_center, "SAST TOOLS")):
        ax.text(
            center,
            -0.20,
            label,
            transform=ax.get_xaxis_transform(),
            ha="center",
            va="top",
            fontsize=9.5,
            fontweight="bold",
            color=MUTED,
        )

    fig.text(
        0.012,
        0.015,
        "80 Java cases (40 vulnerable, 40 safe). LLM bars: mean of three runs, error bars = ±1 SD. "
        "SAST: one run per tool. PMD reported no findings.",
        fontsize=8,
        color=MUTED,
    )
    fig.subplots_adjust(left=0.075, right=0.985, top=0.88, bottom=0.24)

    outfile.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(outfile, dpi=200, facecolor="white")
    plt.close(fig)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Draw F1/recall/precision comparison charts.")
    parser.add_argument("--summary", type=Path, default=Path("results/metrics_summary.csv"))
    parser.add_argument("--sast", type=Path, default=Path("results/sast_metrics.csv"))
    parser.add_argument("--outdir", type=Path, default=Path("results/figures"))
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        llms = load_llms(args.summary)
        sasts = load_sast(args.sast)
        charts = [
            (
                "f1",
                "LLMs lead on F1; PMD produces no findings at all",
                "F1 score (0–1)",
                "f1_comparison.png",
            ),
            (
                "recall",
                "Recall: LLMs near the ceiling, SAST tools lag behind",
                "Recall (0–1)",
                "recall_comparison.png",
            ),
            (
                "precision",
                "Precision: LLMs well ahead; Bearer edges Semgrep",
                "Precision (0–1)",
                "precision_comparison.png",
            ),
        ]
        for metric, title, ylabel, filename in charts:
            path = args.outdir / filename
            draw(llms, sasts, metric, title, ylabel, path)
            print(f"wrote {path}")
    except SetupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except ImportError:
        print("error: matplotlib is required (pip install matplotlib)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
