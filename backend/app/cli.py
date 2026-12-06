"""Scan an APK from the command line, for CI pipelines. No server, database or login needed.

  python -m app.cli scan app.apk [--fail-on high] [--min-grade C]
                                 [--json out.json] [--html out.html] [--pdf out.pdf] [--no-ai]

Exit codes:
  0  the scan finished and the app passed the policy
  1  the scan finished and the app failed the policy (fail the build)
  2  the scan could not be done, or a requested report could not be written

With Docker:  docker run --rm -v "$PWD:/work" panopticon python -m app.cli scan /work/app.apk
The summary goes to stdout; progress and warnings go to stderr.
"""

import argparse
import hashlib
import logging
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from app.core.logging import setup_logging
from app.decompile.runner import DecompileError, UnsafeApkError
from app.models import ScanResult, Severity
from app.pipeline import ai_configured, analyze, run_ai_review
from app.report.render import PdfUnavailableError, render_html, render_pdf
from app.scoring.masvs import SEVERITY_ORDER, counts_against_score

log = logging.getLogger("app.cli")

EXIT_PASS, EXIT_POLICY_FAILED, EXIT_ERROR = 0, 1, 2
SEVERITIES: list[Severity] = ["critical", "high", "medium", "low"]
GRADES = ["A", "B", "C", "D", "F"]  # best first


def policy_failures(result: ScanResult, fail_on: str, min_grade: str | None) -> list[str]:
    """Why the result fails the policy; empty if it passes.

    Findings the AI marked as false positives with high confidence don't count, exactly as in
    the score.
    """
    reasons: list[str] = []
    if fail_on != "none":
        limit = SEVERITY_ORDER[fail_on]
        counted = Counter(
            f.severity
            for f in result.findings
            if counts_against_score(f) and SEVERITY_ORDER[f.severity] <= limit
        )
        for sev in SEVERITIES:
            if counted[sev]:
                noun = "finding" if counted[sev] == 1 else "findings"
                reasons.append(f"{counted[sev]} {sev}-severity {noun} (--fail-on {fail_on})")
    if min_grade and GRADES.index(result.grade) > GRADES.index(min_grade):
        reasons.append(f"grade {result.grade} is below the minimum {min_grade} (--min-grade)")
    return reasons


def summary(result: ScanResult, reasons: list[str]) -> str:
    counts = Counter(f.severity for f in result.findings if counts_against_score(f))
    app = result.app.package or result.app.file_name
    lines = [
        f"Panopticon: {app}",
        f"Grade {result.grade} ({result.overall_score}/100)"
        + (f". {result.cap_reason}" if result.cap_reason else ""),
        "Findings: " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES),
    ]
    ignored = sum(not counts_against_score(f) for f in result.findings)
    if ignored:
        lines.append(f"({ignored} more marked as false positives by the AI review; not counted)")
    worst = [f for f in result.findings if counts_against_score(f)][:10]
    for f in worst:
        where = (f"{f.file}:{f.line}" if f.line else f.file) if f.file else "whole app"
        lines.append(f"  [{f.severity.upper()}] {f.title} ({where})")
    if len(result.findings) > len(worst):
        lines.append("  ... see the full report for every finding")
    for w in result.warnings:
        lines.append(f"Warning: {w}")
    if reasons:
        lines.append("FAILED the policy:")
        lines.extend(f"  - {r}" for r in reasons)
    else:
        lines.append("PASSED the policy")
    return "\n".join(lines)


def write_reports(
    result: ScanResult, json_out: Path | None, html_out: Path | None, pdf_out: Path | None
) -> bool:
    """Write the requested reports. False if any could not be written."""
    ok = True
    try:
        if json_out:
            json_out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        html = render_html(result) if (html_out or pdf_out) else ""
        if html_out:
            html_out.write_text(html, encoding="utf-8")
        if pdf_out:
            pdf_out.write_bytes(render_pdf(html))
    except PdfUnavailableError as e:
        log.error("PDF report not written: %s", e)
        ok = False
    except OSError as e:
        log.error("Report not written: %s", e)
        ok = False
    return ok


def scan(args: argparse.Namespace) -> int:
    apk: Path = args.apk
    if not apk.is_file():
        log.error("No such file: %s", apk)
        return EXIT_ERROR
    sha256 = hashlib.sha256(apk.read_bytes()).hexdigest()
    work = Path(tempfile.mkdtemp(prefix="panopticon-"))
    try:
        log.info("Scanning %s", apk.name)
        result = analyze(apk, work, sha256, apk.name, on_step=lambda s: log.info("Step: %s", s))
    except UnsafeApkError as e:
        log.error("Refused to scan %s: %s", apk.name, e)
        return EXIT_ERROR
    except DecompileError as e:
        # Fail closed: a scan that couldn't read the app must never pass the build
        log.error("Could not scan %s: %s", apk.name, e)
        return EXIT_ERROR
    except Exception:
        log.exception("Scan of %s failed", apk.name)
        return EXIT_ERROR
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if args.no_ai:
        result.ai_status = "disabled"
    elif ai_configured():
        log.info("Step: AI review")
        run_ai_review(result)  # never raises; rescoring included

    reasons = policy_failures(result, args.fail_on, args.min_grade)
    print(summary(result, reasons))
    if not write_reports(result, args.json, args.html, args.pdf):
        return EXIT_ERROR
    return EXIT_POLICY_FAILED if reasons else EXIT_PASS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli", description="Scan an APK without the web app (for CI)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("scan", help="scan one APK and apply a pass/fail policy")
    p.add_argument("apk", type=Path, help="the APK file to scan")
    p.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "none"],
        default="high",
        help="fail if any finding has this severity or worse (default: high; 'none' never fails)",
    )
    p.add_argument(
        "--min-grade", choices=GRADES, help="also fail if the grade is worse than this one"
    )
    p.add_argument("--json", type=Path, help="write the full result as JSON to this file")
    p.add_argument("--html", type=Path, help="write the HTML report to this file")
    p.add_argument("--pdf", type=Path, help="write the PDF report to this file")
    p.add_argument(
        "--no-ai", action="store_true", help="skip the AI review even if an API key is set"
    )
    args = parser.parse_args(argv)

    setup_logging()  # logs go to stderr, so stdout carries only the summary
    return scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
