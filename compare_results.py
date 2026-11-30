#!/usr/bin/env python3
"""Score each model's batch results against ground_truth.csv.

Reads `<results>/<model>/summary.json` from the detector_batch.py runs and
writes three reports:

  * metrics.csv          one row per run (model folder): TP/FP/TN/FN, P/R/F1
  * metrics_summary.csv  one row per base model: mean and SD across repeated
                         runs, plus the share of identical verdicts per test
  * metrics_flips.csv    one row per unstable test and run, listing the verdict

Repeated runs are recognised by a numeric folder suffix, so
`results/glm-5.3-flash`, `-2` and `-3` are grouped as one model with three runs.

Rules:
  * VULNERABLE is a positive prediction; SAFE and UNCERTAIN are negative.
  * A failed/missing run is an FN when the test is truly vulnerable, and is
    excluded from TN when the test is safe.
  * A model may answer each test at most once per run; duplicates are an error.
  * CWE labels are not used for scoring.
  * Standard deviations are population SDs of the observed runs.

Exit codes: 0 success, 1 invalid or inconsistent input or write failure, 2 setup error.

The optional --docx flag also writes the tables as a Word document; it needs
python-docx (pip install python-docx), which is imported lazily so CSV-only
runs keep working without it.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from statistics import mean, pstdev
from typing import Any

POSITIVE = "VULNERABLE"
NEGATIVE = {"SAFE", "UNCERTAIN"}
MISSING = "MISSING"
RUN_SUFFIX = re.compile(r"-(\d+)$")


class SetupError(Exception):
    """Bad arguments or unreadable inputs."""


@dataclass(frozen=True)
class Test:
    vulnerable: bool
    category: str


def normalize(name: str) -> str:
    """Canonical test name: basename without a .java extension."""
    return Path(name).name.removesuffix(".java")


def load_ground_truth(path: Path) -> dict[str, Test]:
    if not path.is_file():
        raise SetupError(f"ground truth not found: {path}")
    truth: dict[str, Test] = {}
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {"test_name", "real_vuln"}
        missing = required - set(reader.fieldnames or ())
        if missing:
            raise SetupError(f"{path}: missing column(s): {', '.join(sorted(missing))}")
        for line, row in enumerate(reader, start=2):
            name = normalize((row.get("test_name") or "").strip())
            if not name:
                raise SetupError(f"{path}: line {line} has an empty test_name")
            value = (row.get("real_vuln") or "").strip().lower()
            if value not in {"true", "false"}:
                raise SetupError(
                    f"{path}: line {line} has real_vuln={row.get('real_vuln')!r}"
                )
            if name in truth:
                raise SetupError(f"{path}: duplicate test_name {name!r}")
            truth[name] = Test(
                vulnerable=value == "true",
                category=(row.get("category") or "").strip(),
            )
    if not truth:
        raise SetupError(f"{path}: no ground-truth rows")
    return truth


def load_run(summary_path: Path) -> dict[str, str]:
    """Return test name -> classification for one run's summary.json."""
    try:
        data: Any = json.loads(summary_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SetupError(f"{summary_path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise SetupError(f"{summary_path}: missing 'results' array")

    answers: dict[str, str] = {}
    for entry in data["results"]:
        if not isinstance(entry, dict):
            raise SetupError(f"{summary_path}: result entry is not an object")
        case = entry.get("case")
        if not isinstance(case, str) or not case.strip():
            raise SetupError(f"{summary_path}: result entry without a case name")
        name = normalize(case)
        if name in answers:
            raise SetupError(f"{summary_path}: duplicate result for case {name!r}")
        answer = entry.get("answer")
        classification = answer.get("classification") if isinstance(answer, dict) else None
        answers[name] = classification if isinstance(classification, str) else MISSING
    return answers


def discover_runs(results: Path) -> dict[str, list[tuple[int, str, dict[str, str]]]]:
    """Group run folders by base model name, ordered by numeric run suffix."""
    if not results.is_dir():
        raise SetupError(f"results directory not found: {results}")
    groups: dict[str, list[tuple[int, str, dict[str, str]]]] = {}
    seen_runs: dict[str, set[int]] = {}

    summaries = sorted(results.glob("*/summary.json"))
    folders = {summary.parent.name for summary in summaries}
    for summary in summaries:
        folder = summary.parent.name
        match = RUN_SUFFIX.search(folder)
        # Only treat "-N" as a run suffix when the unsuffixed folder exists, so
        # a model whose name genuinely ends in "-4" is not misgrouped.
        if match and folder[: match.start()] in folders:
            run = int(match.group(1))
            base = folder[: match.start()]
        else:
            run = 1
            base = folder
        if run in seen_runs.setdefault(base, set()):
            raise SetupError(f"{base}: duplicate run number {run} ({folder})")
        seen_runs[base].add(run)
        groups.setdefault(base, []).append((run, folder, load_run(summary)))

    if not groups:
        raise SetupError(f"no <model>/summary.json found under {results}")
    for runs in groups.values():
        runs.sort(key=lambda item: item[0])
    return groups


def safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def score(truth: dict[str, Test], answers: dict[str, str]) -> dict[str, Any]:
    tp = fp = tn = fn = 0

    for name, test in sorted(truth.items()):
        classification = answers.get(name)
        if classification not in NEGATIVE and classification not in {POSITIVE, MISSING}:
            raise SetupError(f"case {name!r}: unknown classification {classification!r}")
        predicted = classification == POSITIVE
        if predicted and test.vulnerable:
            tp += 1
        elif predicted:
            fp += 1
        elif test.vulnerable:
            fn += 1
        else:
            tn += 1

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    f1 = safe_div(2 * precision * recall, precision + recall)
    fpr = safe_div(fp, fp + tn)
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def identical_verdicts(
    truth: dict[str, Test], runs: list[tuple[int, str, dict[str, str]]]
) -> int:
    count = 0
    for name in truth:
        verdicts = {answers.get(name) or MISSING for _, _, answers in runs}
        if len(verdicts) == 1:
            count += 1
    return count


def summarise(
    base: str, truth: dict[str, Test], runs: list[tuple[int, str, dict[str, str]]]
) -> dict[str, Any]:
    per_run = [score(truth, answers) for _, _, answers in runs]
    row: dict[str, Any] = {"model": base, "runs": len(per_run)}
    for key in ("tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr"):
        values = [metrics[key] for metrics in per_run]
        row[f"{key}_mean"] = round(mean(values), 4)
        row[f"{key}_sd"] = round(pstdev(values), 4)
    identical = identical_verdicts(truth, runs)
    row["identical_verdicts"] = identical
    row["agreement"] = round(safe_div(identical, len(truth)), 4)
    return row


def unstable_rows(
    base: str, truth: dict[str, Test], runs: list[tuple[int, str, dict[str, str]]]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if len(runs) < 2:
        return rows
    for name, test in sorted(truth.items()):
        verdicts = [answers.get(name) or MISSING for _, _, answers in runs]
        if len(set(verdicts)) == 1:
            continue
        for (run, _, _), verdict in zip(runs, verdicts):
            rows.append(
                {
                    "model": base,
                    "test_name": name,
                    "category": test.category,
                    "real_vuln": str(test.vulnerable),
                    "run": run,
                    "classification": verdict,
                }
            )
    return rows


def write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
    except OSError as exc:
        raise SetupError(f"cannot write {path}: {exc}") from exc


def add_table(
    document: Any,
    headers: list[str],
    rows: list[list[str]],
    numeric_from: int,
    font_size: int = 9,
) -> None:
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt

    table = document.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER

    header_cells = table.rows[0].cells
    for index, (cell, label) in enumerate(zip(header_cells, headers)):
        paragraph = cell.paragraphs[0]
        run = paragraph.add_run(label)
        run.bold = True
        run.font.size = Pt(font_size)
        paragraph.alignment = (
            WD_ALIGN_PARAGRAPH.LEFT if index < numeric_from else WD_ALIGN_PARAGRAPH.CENTER
        )
        shading = OxmlElement("w:shd")
        shading.set(qn("w:val"), "clear")
        shading.set(qn("w:fill"), "D9E2EC")
        cell._tc.get_or_add_tcPr().append(shading)

    for values in rows:
        cells = table.add_row().cells
        for index, (cell, value) in enumerate(zip(cells, values)):
            paragraph = cell.paragraphs[0]
            run = paragraph.add_run(value)
            run.font.size = Pt(font_size)
            paragraph.alignment = (
                WD_ALIGN_PARAGRAPH.LEFT if index < numeric_from else WD_ALIGN_PARAGRAPH.CENTER
            )


def write_docx(
    per_run: list[dict[str, Any]],
    summary: list[dict[str, Any]],
    flips: list[dict[str, Any]],
    tests: int,
    vulnerable: int,
    out: Path,
) -> None:
    try:
        from docx import Document
        from docx.shared import Pt, RGBColor
    except ImportError as exc:
        raise SetupError(
            "writing --docx needs python-docx; install it with 'pip install python-docx'"
        ) from exc

    document = Document()
    heading = document.add_heading("Vulnerability detection results vs. ground truth", level=1)
    heading.runs[0].font.color.rgb = RGBColor(0x1F, 0x29, 0x37)

    subtitle = document.add_paragraph()
    subtitle.add_run(
        f"{tests} tests ({vulnerable} vulnerable, {tests - vulnerable} safe). "
        "VULNERABLE counts as a positive prediction; SAFE and UNCERTAIN as negative. "
        "A failed run is a missed detection on a vulnerable test."
    ).italic = True

    document.add_heading("Across repeated runs", level=2)
    summary_rows = []
    for row in summary:
        summary_rows.append(
            [
                row["model"],
                str(row["runs"]),
                f"{row['precision_mean']:.4f} ± {row['precision_sd']:.4f}",
                f"{row['recall_mean']:.4f} ± {row['recall_sd']:.4f}",
                f"{row['f1_mean']:.4f} ± {row['f1_sd']:.4f}",
                f"{row['fpr_mean']:.4f} ± {row['fpr_sd']:.4f}",
                f"{row['identical_verdicts']}/{tests}",
            ]
        )
    add_table(
        document,
        ["Model", "Runs", "Precision", "Recall", "F1", "FPR", "Identical verdicts"],
        summary_rows,
        numeric_from=1,
    )

    document.add_heading("Per run", level=2)
    detail_rows = [
        [
            row["base_model"],
            str(row["run"]),
            str(row["tp"]),
            str(row["fp"]),
            str(row["tn"]),
            str(row["fn"]),
            f"{row['precision']:.4f}",
            f"{row['recall']:.4f}",
            f"{row['f1']:.4f}",
        ]
        for row in per_run
    ]
    add_table(
        document,
        ["Model", "Run", "TP", "FP", "TN", "FN", "Precision", "Recall", "F1"],
        detail_rows,
        numeric_from=1,
    )

    document.add_heading("Unstable tests across runs", level=2)
    if flips:
        max_run = max(row["run"] for row in flips)
        grouped: dict[tuple[str, str], dict[str, Any]] = {}
        for row in flips:
            entry = grouped.setdefault(
                (row["model"], row["test_name"]),
                {"category": row["category"], "real_vuln": row["real_vuln"], "verdicts": {}},
            )
            entry["verdicts"][row["run"]] = row["classification"]
        flip_rows = []
        for (model, test_name), entry in sorted(grouped.items()):
            flip_rows.append(
                [
                    model,
                    test_name,
                    entry["category"],
                    "vulnerable" if entry["real_vuln"] == "True" else "safe",
                    *[entry["verdicts"].get(run, "") for run in range(1, max_run + 1)],
                ]
            )
        add_table(
            document,
            ["Model", "Test", "Category", "Ground truth"]
            + [f"Run {run}" for run in range(1, max_run + 1)],
            flip_rows,
            numeric_from=1,
            font_size=8,
        )
    else:
        document.add_paragraph("No unstable verdicts across runs.")

    document.add_paragraph()
    note = document.add_paragraph()
    note_run = note.add_run(
        "Precision = TP / (TP + FP), Recall = TP / (TP + FN), F1 = 2PR / (P + R), "
        "FPR = FP / (FP + TN). SD is the population standard deviation across runs."
    )
    note_run.font.size = Pt(8)
    note_run.font.color.rgb = RGBColor(0x4B, 0x55, 0x63)

    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        document.save(str(out))
    except OSError as exc:
        raise SetupError(f"cannot write {out}: {exc}") from exc


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Score detector results against ground_truth.csv.",
    )
    parser.add_argument(
        "--ground-truth",
        type=Path,
        default=Path("ground_truth.csv"),
        help="ground-truth CSV (default: ground_truth.csv)",
    )
    parser.add_argument(
        "--results",
        type=Path,
        default=Path("results"),
        help="directory containing <model>/summary.json (default: results)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("results/metrics.csv"),
        help="per-run CSV (default: results/metrics.csv)",
    )
    parser.add_argument(
        "--summary-out",
        type=Path,
        default=Path("results/metrics_summary.csv"),
        help="per-model mean/SD CSV (default: results/metrics_summary.csv)",
    )
    parser.add_argument(
        "--flips-out",
        type=Path,
        default=Path("results/metrics_flips.csv"),
        help="unstable tests CSV (default: results/metrics_flips.csv)",
    )
    parser.add_argument(
        "--docx",
        type=Path,
        default=None,
        help="also write the tables as a .docx (needs python-docx)",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        truth = load_ground_truth(args.ground_truth)
        groups = discover_runs(args.results)
        tests = len(truth)
        vulnerable = sum(1 for test in truth.values() if test.vulnerable)

        per_run: list[dict[str, Any]] = []
        summary: list[dict[str, Any]] = []
        flips: list[dict[str, Any]] = []

        for base, runs in sorted(groups.items()):
            for run, folder, answers in runs:
                extra = sorted(set(answers) - set(truth))
                if extra:
                    print(
                        f"warning: {folder}: ignoring {len(extra)} case(s) absent from "
                        f"ground truth: {', '.join(extra[:5])}",
                        file=sys.stderr,
                    )
                metrics = score(truth, answers)
                observed = metrics["tp"] + metrics["fp"] + metrics["tn"] + metrics["fn"]
                if observed != tests:
                    raise SetupError(
                        f"{folder}: scored {observed} tests, ground truth has {tests}"
                    )
                per_run.append({"model": folder, "base_model": base, "run": run, **metrics})
            summary.append(summarise(base, truth, runs))
            flips.extend(unstable_rows(base, truth, runs))

        write_csv(
            args.out,
            ["model", "tp", "fp", "tn", "fn", "precision", "recall", "f1"],
            per_run,
        )
        write_csv(
            args.summary_out,
            [
                "model", "runs",
                "tp_mean", "tp_sd", "fp_mean", "fp_sd",
                "tn_mean", "tn_sd", "fn_mean", "fn_sd",
                "precision_mean", "precision_sd",
                "recall_mean", "recall_sd",
                "f1_mean", "f1_sd", "fpr_mean", "fpr_sd",
                "identical_verdicts", "agreement",
            ],
            summary,
        )
        write_csv(
            args.flips_out,
            ["model", "test_name", "category", "real_vuln", "run", "classification"],
            flips,
        )
        if args.docx is not None:
            write_docx(per_run, summary, flips, tests, vulnerable, args.docx)
    except SetupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"wrote {args.out} ({len(per_run)} run(s), {len(truth)} tests)")
    print(f"wrote {args.summary_out} ({len(summary)} model(s))")
    print(f"wrote {args.flips_out} ({len(flips)} row(s))")
    if args.docx is not None:
        print(f"wrote {args.docx}")

    print(
        f"\n{'model':32} {'runs':>4} {'precision':>17} {'recall':>17} "
        f"{'f1':>17} {'agreement':>10}"
    )
    for row in summary:
        print(
            f"{row['model']:32} {row['runs']:>4} "
            f"{row['precision_mean']:.4f}±{row['precision_sd']:.4f}    "
            f"{row['recall_mean']:.4f}±{row['recall_sd']:.4f}    "
            f"{row['f1_mean']:.4f}±{row['f1_sd']:.4f}    "
            f"{row['identical_verdicts']:>3}/{len(truth)}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
