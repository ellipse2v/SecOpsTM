# Copyright 2025 ellipse2v
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Regression tests for `--output-file`: parent directories, and which report it receives.

Before the fix, `--output-file some/missing/dir/report.html` crashed with
FileNotFoundError in shutil.copy2 because the parent directory did not exist.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL = PROJECT_ROOT / "threatModel_Template" / "CI_CD_Pipeline" / "model.md"


@pytest.mark.skipif(not MODEL.exists(), reason="template model not available")
@pytest.mark.parametrize("fmt,ext", [("html", "html"), ("json", "json")])
def test_output_file_creates_missing_parent_dirs(tmp_path, fmt, ext):
    target = tmp_path / "does" / "not" / "exist" / f"report.{ext}"
    assert not target.parent.exists()
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "threat_analysis",
         "--model-file", str(MODEL.relative_to(PROJECT_ROOT)),
         "--output-format", fmt, "--output-file", str(target)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=600,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "FileNotFoundError" not in proc.stderr
    assert target.is_file()
    assert target.stat().st_size > 0


PROJECT = PROJECT_ROOT / "threatModel_Template" / "projects" / "example_1"


@pytest.mark.skipif(not PROJECT.exists(), reason="example project not available")
@pytest.mark.parametrize("ext,marker", [("html", "<html"), ("json", "{")])
def test_project_output_file_is_written(tmp_path, ext, marker):
    """`--project --output-file` used to be ignored silently: nothing was copied."""
    target = tmp_path / "out" / f"project.{ext}"
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "threat_analysis",
         "--project", str(PROJECT.relative_to(PROJECT_ROOT)),
         "--no-ai", "--sarif", "--output-file", str(target)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=900,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert target.is_file()
    assert marker in target.read_text(encoding="utf-8")[:2000].lower()
    assert "--sarif" in proc.stderr + proc.stdout and "not supported with --project" in proc.stderr + proc.stdout


def _run_single(target: Path, fmt: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "threat_analysis",
         "--model-file", str(MODEL.relative_to(PROJECT_ROOT)), "--no-ai",
         "--output-format", fmt, "--output-file", str(target)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=600,
    )


@pytest.mark.skipif(not MODEL.exists(), reason="template model not available")
@pytest.mark.parametrize("fmt,ext,expected", [
    # The extension decides, as with --project: report.json used to receive the
    # HTML report with the default format, and report.html the JSON one.
    ("all", "json", "json"),
    ("html", "json", "json"),
    ("json", "html", "html"),
    ("all", "html", "html"),
    # --output-format stix used to copy nothing and exit 0.
    ("stix", "json", "stix"),
])
def test_output_file_content_follows_extension(tmp_path, fmt, ext, expected):
    import json

    target = tmp_path / f"report.{ext}"
    proc = _run_single(target, fmt)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert target.is_file(), proc.stderr[-2000:]
    text = target.read_text(encoding="utf-8")
    if expected == "html":
        assert "<html" in text[:3000].lower()
    else:
        data = json.loads(text)
        if expected == "stix":
            assert data.get("type") == "bundle"
        else:
            assert "threats" in data


@pytest.mark.skipif(not MODEL.exists(), reason="template model not available")
def test_output_file_missing_kind_is_reported(tmp_path):
    target = tmp_path / "report.html"
    proc = _run_single(target, "stix")
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert not target.exists()
    assert "--output-file: no HTML output with --output-format stix" in proc.stderr
