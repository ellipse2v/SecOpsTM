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

"""`--model-file` finds implemented_mitigations.txt next to the model.

The single-model CLI looked for it next to the copy of the model in the output
directory, which never holds it: the file next to the model was ignored unless
--implemented-mitigations-file named it.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL = PROJECT_ROOT / "threatModel_Template" / "threat_model.md"


def _total_score(model: Path, *extra: str):
    proc = subprocess.run(
        [sys.executable, "-m", "threat_analysis", "--model-file", str(model),
         "--no-ai", "--stdout", *extra],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=dict(os.environ, PYTHONIOENCODING="utf-8"),
        timeout=600,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return sum(t["severity"]["score"] for t in json.loads(proc.stdout)["threats"]), proc.stderr


@pytest.mark.skipif(not MODEL.exists(), reason="template model not available")
def test_mitigations_next_to_model_are_discovered(tmp_path):
    model = tmp_path / "model.md"
    shutil.copy(MODEL, model)
    baseline, _ = _total_score(model)

    (tmp_path / "implemented_mitigations.txt").write_text(
        "\n".join(f"M{i}" for i in range(1013, 1060)) + "\n", encoding="utf-8"
    )
    discovered, _ = _total_score(model)
    explicit, _ = _total_score(
        model, "--implemented-mitigations-file", str(tmp_path / "implemented_mitigations.txt")
    )
    assert discovered < baseline
    assert discovered == explicit


@pytest.mark.skipif(not MODEL.exists(), reason="template model not available")
def test_missing_explicit_mitigations_file_is_reported(tmp_path):
    _, stderr = _total_score(MODEL, "--implemented-mitigations-file", str(tmp_path / "nope.txt"))
    assert "--implemented-mitigations-file: file not found" in stderr
