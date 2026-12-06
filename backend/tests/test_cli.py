"""The CI command: exit codes, pass/fail policy and report files.

The decompilers are replaced by a fixed result, so these tests need no apktool or jadx.
"""

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from app import cli
from app.models import AppInfo, Finding, ScanResult
from app.scoring.masvs import compute_scores


def finding(i: int, severity: str, **kw: Any) -> Finding:
    return Finding(
        id=f"f{i}",
        rule_id="R",
        title=f"Issue {i}",
        severity=severity,
        masvs="MASVS-STORAGE-1",
        description="d",
        recommendation="r",
        **kw,
    )


def result_with(*findings: Finding) -> ScanResult:
    scores, overall, grade, cap = compute_scores(list(findings))
    return ScanResult(
        app=AppInfo(sha256="ab" * 32, file_name="app.apk", package="com.example"),
        findings=list(findings),
        scores=scores,
        overall_score=overall,
        grade=grade,
        cap_reason=cap,
    )


@pytest.fixture()
def apk(tmp_path: Path) -> Path:
    p = tmp_path / "app.apk"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
    return p


@pytest.fixture(autouse=True)
def no_ai(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)


def run(monkeypatch: pytest.MonkeyPatch, result: ScanResult, *args: str) -> int:
    monkeypatch.setattr(cli, "analyze", lambda *a, **kw: result)
    return cli.main(list(args))


def test_clean_app_passes(monkeypatch: pytest.MonkeyPatch, apk: Path, capsys: Any) -> None:
    assert run(monkeypatch, result_with(finding(1, "low")), "scan", str(apk)) == cli.EXIT_PASS
    out = capsys.readouterr().out
    assert "PASSED the policy" in out and "com.example" in out


def test_high_finding_fails_by_default(
    monkeypatch: pytest.MonkeyPatch, apk: Path, capsys: Any
) -> None:
    code = run(monkeypatch, result_with(finding(1, "high")), "scan", str(apk))
    assert code == cli.EXIT_POLICY_FAILED
    out = capsys.readouterr().out
    assert "FAILED the policy" in out and "1 high-severity finding" in out


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [
        ("critical", cli.EXIT_PASS),
        ("high", cli.EXIT_PASS),
        ("medium", cli.EXIT_POLICY_FAILED),
        ("none", cli.EXIT_PASS),
    ],
)
def test_fail_on_threshold(
    monkeypatch: pytest.MonkeyPatch, apk: Path, fail_on: str, expected: int
) -> None:
    result = result_with(finding(1, "medium"))
    assert run(monkeypatch, result, "scan", str(apk), "--fail-on", fail_on) == expected


def test_min_grade(monkeypatch: pytest.MonkeyPatch, apk: Path, capsys: Any) -> None:
    # Five mediums in one category: 50/100 there, overall 92 (A); with a C minimum it passes
    result = result_with(*(finding(i, "medium") for i in range(5)))
    assert result.grade == "A"
    assert run(monkeypatch, result, "scan", str(apk), "--fail-on", "none", "--min-grade", "C") == 0
    # A high finding caps the grade at D, below C
    result = result_with(finding(1, "high"))
    code = run(monkeypatch, result, "scan", str(apk), "--fail-on", "none", "--min-grade", "C")
    assert code == cli.EXIT_POLICY_FAILED
    assert "grade D is below the minimum C" in capsys.readouterr().out


def test_ai_false_positive_does_not_fail_the_build(
    monkeypatch: pytest.MonkeyPatch, apk: Path
) -> None:
    """Same rule as the score: high-confidence AI false positives don't count."""
    dismissed = finding(1, "critical", ai_false_positive=True, confidence="high")
    doubtful = finding(2, "critical", ai_false_positive=True, confidence="medium")
    assert run(monkeypatch, result_with(dismissed), "scan", str(apk)) == cli.EXIT_PASS
    assert run(monkeypatch, result_with(doubtful), "scan", str(apk)) == cli.EXIT_POLICY_FAILED


def test_writes_json_and_html(monkeypatch: pytest.MonkeyPatch, apk: Path, tmp_path: Path) -> None:
    out_json, out_html = tmp_path / "r.json", tmp_path / "r.html"
    result = result_with(finding(1, "high"))
    code = run(
        monkeypatch, result, "scan", str(apk), "--json", str(out_json), "--html", str(out_html)
    )
    assert code == cli.EXIT_POLICY_FAILED  # reports are written even when the policy fails
    data = json.loads(out_json.read_text())
    assert data["grade"] == "D" and data["findings"][0]["severity"] == "high"
    assert "<html" in out_html.read_text().lower()


def test_unwritable_report_is_an_error(
    monkeypatch: pytest.MonkeyPatch, apk: Path, tmp_path: Path
) -> None:
    target = tmp_path / "missing-dir" / "r.json"
    assert run(monkeypatch, result_with(), "scan", str(apk), "--json", str(target)) == 2


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    assert cli.main(["scan", str(tmp_path / "nope.apk")]) == cli.EXIT_ERROR


def test_unsafe_apk_is_an_error_not_a_pass(tmp_path: Path) -> None:
    """The real safety check runs: a zip slip must not be reported as a clean app."""
    evil = tmp_path / "evil.apk"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("../../evil.sh", "x")
    assert cli.main(["scan", str(evil)]) == cli.EXIT_ERROR


def test_no_ai_flag_skips_review(monkeypatch: pytest.MonkeyPatch, apk: Path) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    called: list[bool] = []
    monkeypatch.setattr(cli, "run_ai_review", lambda r: called.append(True))
    assert run(monkeypatch, result_with(), "scan", str(apk), "--no-ai") == cli.EXIT_PASS
    assert called == []
    assert run(monkeypatch, result_with(), "scan", str(apk)) == cli.EXIT_PASS
    assert called == [True]


def test_decompiler_failure_is_an_error_not_a_pass(
    monkeypatch: pytest.MonkeyPatch, apk: Path, capsys: Any
) -> None:
    """If the tools can't read the app, the build must fail, never pass with a clean grade."""
    from app.decompile.runner import DecompileError

    def broken(*a: Any, **kw: Any) -> ScanResult:
        raise DecompileError("jadx could not decompile any code")

    monkeypatch.setattr(cli, "analyze", broken)
    assert cli.main(["scan", str(apk)]) == cli.EXIT_ERROR
    assert "PASSED" not in capsys.readouterr().out
