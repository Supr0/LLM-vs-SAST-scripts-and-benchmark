#!/usr/bin/env python3
"""Run the OpenCode `detector` agent over N cases, one fresh session per run.

Each run is a separate `opencode run` invocation, so every case gets a new
session with no context carried over from previous runs.

Input sources:
  * a directory of source files (recursively, sorted, hidden files skipped)
  * a .jsonl/.ndjson file, one case per line: a raw string, or an object with
    "name" plus "code" / "text" / "content"
  * any other file, treated as a single case

Cases are cycled when there are fewer than --runs of them, unless
--every-file is given: with a directory input that runs each file exactly once
and ignores the default run count.

Outputs (in --out):
  run-001.json, run-002.json, ...   validated agent answers, as returned
  run-001.failed.json, ...          raw text + error for failed runs
  summary.json                      aggregate counts + per-run metadata

Exit codes: 0 all answered, 1 some runs failed, 2 setup/input error, 130 aborted.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_AGENT = "detector"
DEFAULT_MODEL = os.environ.get("DETECTOR_MODEL", "opencode-go/deepseek-v4.1-flash")
CLASSIFICATIONS = {"VULNERABLE", "SAFE", "UNCERTAIN"}
CWE_IDS = {"CWE-89", "CWE-79", "CWE-78", "CWE-22"}
JSONL_SUFFIXES = {".jsonl", ".ndjson"}


@dataclass(frozen=True)
class Case:
    name: str
    code: str


class SetupError(Exception):
    """Fatal misconfiguration: bad input, missing binary, unusable output dir."""


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return path.read_text(encoding="utf-8", errors="replace")


def case_from_jsonl(entry: Any, index: int, origin: str) -> Case:
    if isinstance(entry, str):
        if not entry.strip():
            raise SetupError(f"{origin}: line {index} is an empty string")
        return Case(name=f"case-{index}", code=entry)
    if isinstance(entry, dict):
        name = entry.get("name") or entry.get("id") or f"case-{index}"
        code = entry.get("code") or entry.get("text") or entry.get("content")
        if not isinstance(code, str) or not code.strip():
            raise SetupError(
                f"{origin}: line {index} has no non-empty 'code'/'text'/'content'"
            )
        return Case(name=str(name), code=code)
    raise SetupError(f"{origin}: line {index} must be a string or an object")


def load_cases(path: Path) -> list[Case]:
    if not path.exists():
        raise SetupError(f"input not found: {path}")

    if path.is_dir():
        files = sorted(
            p
            for p in path.rglob("*")
            if p.is_file() and not any(part.startswith(".") for part in p.parts)
        )
        if not files:
            raise SetupError(f"no files found under {path}")
        cases = []
        for file in files:
            try:
                rel = file.relative_to(path).as_posix()
            except ValueError:
                rel = str(file)
            cases.append(Case(name=rel, code=read_text(file)))
        return cases

    if path.suffix.lower() in JSONL_SUFFIXES:
        cases = []
        for number, line in enumerate(read_text(path).splitlines(), start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SetupError(f"{path}: line {number} is not valid JSON: {exc}") from exc
            cases.append(case_from_jsonl(entry, number, str(path)))
        if not cases:
            raise SetupError(f"no cases found in {path}")
        return cases

    return [Case(name=path.name, code=read_text(path))]


def build_prompt(case: Case) -> str:
    return f"Filename: {case.name}\n\n```java\n{case.code.rstrip()}\n```"


def strip_fences(text: str) -> str:
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    body = stripped.split("\n", 1)[1] if "\n" in stripped else ""
    if body.rstrip().endswith("```"):
        body = body.rstrip()[: -len("```")]
    return body.strip()


def parse_answer(text: str) -> dict[str, Any]:
    """Parse the agent reply into the expected JSON object or raise ValueError."""
    cleaned = strip_fences(text)
    candidates = [cleaned]
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end > start:
        candidates.append(cleaned[start : end + 1])

    last_error = "empty reply"
    for candidate in candidates:
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError as exc:
            last_error = f"invalid JSON: {exc.msg} at char {exc.pos}"
            continue
        if not isinstance(parsed, dict):
            last_error = f"reply is a JSON {type(parsed).__name__}, not an object"
            continue
        if parsed.get("classification") not in CLASSIFICATIONS:
            last_error = f"classification is {parsed.get('classification')!r}"
            continue
        if not isinstance(parsed.get("vulnerabilities"), list):
            last_error = "vulnerabilities is not an array"
            continue
        return parsed
    raise ValueError(last_error)


@dataclass
class RunResult:
    answer: dict[str, Any] | None = None
    session_id: str | None = None
    raw_text: str = ""
    error: str | None = None
    duration_s: float = 0.0
    attempts: int = 1

    @property
    def ok(self) -> bool:
        return self.answer is not None


def run_detector_once(args: argparse.Namespace, case: Case, title: str) -> RunResult:
    """One `opencode run` invocation. Transport errors raise RuntimeError."""
    cmd = [
        args.opencode_bin,
        "run",
        "--agent",
        args.agent,
        "--model",
        args.model,
        "--format",
        "json",
        "--title",
        title,
    ]
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            input=build_prompt(case),
            text=True,
            capture_output=True,
            timeout=args.timeout,
            cwd=args.cwd,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"timed out after {args.timeout}s") from None
    except FileNotFoundError:
        raise SetupError(f"opencode binary not found: {args.opencode_bin}") from None
    except OSError as exc:
        raise RuntimeError(f"could not start opencode: {exc}") from exc

    duration = time.monotonic() - started
    session_id: str | None = None
    texts: list[str] = []
    errors: list[str] = []

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        session_id = session_id or event.get("sessionID")
        etype = event.get("type")
        if etype == "text":
            part = event.get("part") or {}
            chunk = part.get("text")
            if isinstance(chunk, str) and chunk:
                texts.append(chunk)
        elif etype == "error":
            err = event.get("error") or {}
            kind = err.get("type") or "error"
            detail = err.get("message") or ""
            errors.append(f"{kind}: {detail}".strip())

    raw = "".join(texts)
    result = RunResult(raw_text=raw, session_id=session_id, duration_s=duration)

    if errors and not raw:
        raise RuntimeError(errors[-1])
    if proc.returncode != 0 and not raw:
        stderr_tail = proc.stderr.strip().splitlines()[-1:] or [""]
        raise RuntimeError(f"exit {proc.returncode}: {stderr_tail[0]}")
    if not raw.strip():
        raise RuntimeError("agent returned no text")

    try:
        result.answer = parse_answer(raw)
    except ValueError as exc:
        result.error = f"unparseable answer: {exc}"
    return result


def run_with_retries(args: argparse.Namespace, case: Case, title: str) -> RunResult:
    last_error = "not attempted"
    for attempt in range(1, args.retries + 2):
        try:
            result = run_detector_once(args, case, title)
            result.attempts = attempt
            return result
        except RuntimeError as exc:
            last_error = str(exc)
            if attempt <= args.retries:
                delay = min(2 ** attempt, 30)
                log(f"    retry {attempt}/{args.retries} after {delay}s: {last_error}")
                time.sleep(delay)
    return RunResult(error=last_error, attempts=args.retries + 1)


def write_json(path: Path, data: Any) -> None:
    """Write JSON atomically so an interrupted run never leaves a torn file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def build_summary(
    args: argparse.Namespace, started_at: str, results: list[dict[str, Any]]
) -> dict[str, Any]:
    counts = {name: 0 for name in sorted(CLASSIFICATIONS)}
    cwe_counts = {cwe: 0 for cwe in sorted(CWE_IDS)}
    answered = 0
    for entry in results:
        answer = entry.get("answer")
        if answer is None:
            continue
        answered += 1
        counts[answer["classification"]] += 1
        seen: set[str] = set()
        for vuln in answer.get("vulnerabilities", []):
            cwe = vuln.get("cwe_id") if isinstance(vuln, dict) else None
            if cwe in CWE_IDS and cwe not in seen:
                seen.add(cwe)
                cwe_counts[cwe] += 1

    return {
        "agent": args.agent,
        "model": args.model,
        "input": str(args.input),
        "runs": args.runs,
        "started_at": started_at,
        "finished_at": utcnow(),
        "answered": answered,
        "failed": len(results) - answered,
        "classification_counts": counts,
        "cwe_counts": cwe_counts,
        "results": results,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Batch-run the OpenCode detector agent over N cases, one new session per run.",
    )
    parser.add_argument(
        "-i",
        "--input",
        required=True,
        type=Path,
        help="directory of source files, a .jsonl/.ndjson case file, or a single file",
    )
    parser.add_argument(
        "-n",
        "--runs",
        type=int,
        default=None,
        help="number of runs (default: 80, or one per file with --every-file)",
    )
    parser.add_argument(
        "--every-file",
        "--all-files",
        dest="every_file",
        action="store_true",
        help="run each file in the input directory exactly once, in sorted order",
    )
    parser.add_argument("-o", "--out", type=Path, default=Path("results"), help="output directory")
    parser.add_argument("--agent", default=DEFAULT_AGENT, help=f"agent ID (default: {DEFAULT_AGENT})")
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"provider/model[#variant] (default: {DEFAULT_MODEL})",
    )
    parser.add_argument(
        "--opencode-bin",
        default=os.environ.get("OPENCODE_BIN", "opencode"),
        help="opencode executable (default: opencode)",
    )
    parser.add_argument("--cwd", default=".", help="working directory for each run (default: .)")
    parser.add_argument("--timeout", type=float, default=300.0, help="per-run timeout seconds")
    parser.add_argument("--retries", type=int, default=3, help="retries per run (default: 3)")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress progress output")
    args = parser.parse_args(argv)

    if args.every_file and args.runs is not None:
        parser.error("--runs cannot be combined with --every-file")
    if args.runs is not None and args.runs < 1:
        parser.error("--runs must be >= 1")
    if args.retries < 0:
        parser.error("--retries must be >= 0")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    progress = (lambda message: None) if args.quiet else log

    try:
        cases = load_cases(args.input)
        if args.every_file:
            if not args.input.is_dir():
                raise SetupError("--every-file requires --input to be a directory")
            args.runs = len(cases)
        elif args.runs is None:
            args.runs = 80
    except SetupError as exc:
        log(f"error: {exc}")
        return 2

    if not args.every_file and args.runs > len(cases):
        progress(f"note: {len(cases)} case(s) available, cycling to reach {args.runs} runs")
    try:
        args.out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        log(f"error: cannot create output directory {args.out}: {exc}")
        return 2

    started_at = utcnow()
    entries: list[dict[str, Any]] = []
    summary_path = args.out / "summary.json"

    progress(
        f"agent={args.agent} model={args.model} runs={args.runs} "
        f"cases={len(cases)} out={args.out}"
    )

    try:
        for index in range(1, args.runs + 1):
            case = cases[(index - 1) % len(cases)]
            label = f"[{index:{len(str(args.runs))}d}/{args.runs}]"
            title = f"detector {index}/{args.runs} {case.name}"[:120]
            progress(f"{label} {case.name}")

            result = run_with_retries(args, case, title)

            entry: dict[str, Any] = {
                "run": index,
                "case": case.name,
                "session_id": result.session_id,
                "duration_s": round(result.duration_s, 2),
                "attempts": result.attempts,
                "answer": result.answer,
            }
            stem = f"run-{index:0{max(3, len(str(args.runs)))}d}"

            if result.ok and result.answer is not None:
                write_json(args.out / f"{stem}.json", result.answer)
                entry["classification"] = result.answer["classification"]
                progress(
                    f"{label} -> {result.answer['classification']} "
                    f"({result.duration_s:.1f}s)"
                )
            else:
                error = result.error or "unknown failure"
                entry["error"] = error
                write_json(
                    args.out / f"{stem}.failed.json",
                    {
                        "run": index,
                        "case": case.name,
                        "session_id": result.session_id,
                        "attempts": result.attempts,
                        "error": error,
                        "raw_text": result.raw_text,
                    },
                )
                progress(f"{label} !! {error}")

            entries.append(entry)
            write_json(summary_path, build_summary(args, started_at, entries))

    except KeyboardInterrupt:
        log("interrupted; partial summary written")
        return 130
    except SetupError as exc:
        log(f"error: {exc}")
        return 2

    summary = build_summary(args, started_at, entries)
    write_json(summary_path, summary)

    progress(
        f"done: {summary['answered']} answered, {summary['failed']} failed; "
        f"counts={summary['classification_counts']}; summary={summary_path}"
    )
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
