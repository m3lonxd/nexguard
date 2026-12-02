import json
import sys

import pytest

from nexguard import __version__, checks
from nexguard.__main__ import main


SAMPLE_RESULT = {
    "score": 82,
    "grade": "B",
    "findings": [
        {
            "id": "test.high",
            "severity": "high",
            "title": "High severity finding",
            "detail": "Test detail",
            "fix": "Test fix",
        },
        {
            "id": "test.low",
            "severity": "low",
            "title": "Low severity finding",
            "detail": "",
            "fix": "",
        },
    ],
}


def run_cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["nexguard", *args])
    return main()


def test_version(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, "--version")

    assert exc.value.code == 0
    assert f"nexguard {__version__}" in capsys.readouterr().out


def test_short_version(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, "-V")

    assert exc.value.code == 0
    assert f"nexguard {__version__}" in capsys.readouterr().out


def test_audit_text_output(monkeypatch, capsys):
    monkeypatch.setattr(checks, "run_all", lambda: SAMPLE_RESULT)

    assert run_cli(monkeypatch, "audit") == 0

    output = capsys.readouterr().out
    assert "Score: 82/100" in output
    assert "Grade: B" in output
    assert "[HIGH] High severity finding" in output
    assert "[LOW] Low severity finding" in output


def test_audit_json_output(monkeypatch, capsys):
    monkeypatch.setattr(checks, "run_all", lambda: SAMPLE_RESULT)

    assert run_cli(monkeypatch, "audit", "--json") == 0

    output = capsys.readouterr().out
    assert json.loads(output) == SAMPLE_RESULT


@pytest.mark.parametrize(
    ("severity", "threshold", "expected"),
    [
        ("high", "high", 1),
        ("high", "medium", 1),
        ("medium", "high", 0),
        ("medium", "medium", 1),
        ("low", "medium", 0),
    ],
)
def test_audit_fail_on(
    monkeypatch, severity, threshold, expected
):
    result = {
        "score": 80,
        "grade": "B",
        "findings": [
            {
                "id": "test.finding",
                "severity": severity,
                "title": "Test finding",
                "detail": "",
                "fix": "",
            }
        ],
    }

    monkeypatch.setattr(checks, "run_all", lambda: result)

    assert run_cli(
        monkeypatch, "audit", "--fail-on", threshold
    ) == expected
