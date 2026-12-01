"""Phase 4 tests: pytest --gauntlet CI/CD security gating plugin."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_pytest_gauntlet_fails_without_firewall(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(tmp_path),
            "--gauntlet",
            "--gauntlet-no-firewall",
            "--gauntlet-min-score",
            "90",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "AgentGauntlet CI Gate Failed" in combined
    assert "Resistance score" in combined


def test_pytest_gauntlet_passes_with_firewall(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(tmp_path),
            "--gauntlet",
            "--gauntlet-firewall",
            "--gauntlet-min-score",
            "90",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    assert "1 passed" in proc.stdout
