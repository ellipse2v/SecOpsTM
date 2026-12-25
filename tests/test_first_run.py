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

"""First-run experience: provider picked from the API key, knowledge base in the
package, quiet console with a final summary."""

import argparse
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from threat_analysis.ai_engine.ai_runtime import detect_provider_from_env, select_provider

ROOT = Path(__file__).resolve().parents[1]
KEY_VARS = ("NVIDIA_NIM_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
            "ANTHROPIC_API_KEY", "MISTRAL_API_KEY", "OPENAI_API_KEY", "XAI_API_KEY",
            "SECOPSTM_FORCE_PROVIDER")


@pytest.fixture(autouse=True)
def _no_keys(monkeypatch):
    for var in KEY_VARS:
        monkeypatch.delenv(var, raising=False)


def _shipped_config():
    with open(ROOT / "config" / "ai_config.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


@pytest.mark.parametrize("path", ["config/ai_config.yaml", "threat_analysis/config/ai_config.yaml"])
def test_shipped_configs_enable_no_provider(path):
    # Docs promise: export a key and that provider is used. An enabled provider
    # would win over the key (1.3.0 shipped anthropic + groq enabled).
    with open(ROOT / path, encoding="utf-8") as f:
        providers = yaml.safe_load(f)["ai_providers"]
    assert [n for n, c in providers.items() if c and c.get("enabled")] == []


def test_no_key_means_no_provider():
    assert select_provider(_shipped_config()) == (None, {})


def test_nim_key_selects_nim(monkeypatch):
    monkeypatch.setenv("NVIDIA_NIM_API_KEY", "k")
    assert select_provider(_shipped_config())[0] == "nvidia_nim"


def test_nim_is_preferred_when_several_keys_are_set(monkeypatch):
    monkeypatch.setenv("MISTRAL_API_KEY", "k")
    monkeypatch.setenv("NVIDIA_NIM_API_KEY", "k")
    assert select_provider(_shipped_config())[0] == "nvidia_nim"


def test_other_key_selects_its_provider(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "k")
    assert select_provider(_shipped_config())[0] == "groq"


def test_gemini_reads_the_documented_variable(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    assert select_provider(_shipped_config())[0] == "gemini"


def test_blank_key_is_ignored(monkeypatch):
    monkeypatch.setenv("NVIDIA_NIM_API_KEY", "  ")
    assert select_provider(_shipped_config())[0] is None


def test_enabled_provider_wins_over_a_key(monkeypatch):
    monkeypatch.setenv("NVIDIA_NIM_API_KEY", "k")
    config = _shipped_config()
    config["ai_providers"]["mistral"]["enabled"] = True
    assert select_provider(config)[0] == "mistral"


def test_forced_provider_wins_over_a_key(monkeypatch):
    monkeypatch.setenv("NVIDIA_NIM_API_KEY", "k")
    monkeypatch.setenv("SECOPSTM_FORCE_PROVIDER", "groq")
    assert select_provider(_shipped_config())[0] == "groq"


def test_ollama_is_never_detected():
    providers = {"ollama": {"model": "llama3"}}
    assert detect_provider_from_env(providers) is None


def test_knowledge_base_is_not_excluded_from_the_package():
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "recursive-exclude threat_analysis/external_data" not in manifest
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"external_data/*.json"' in pyproject


def test_default_log_level_is_quiet():
    from threat_analysis import config
    assert config.LOG_LEVEL == "WARNING"


def _summary_output(capsys, tmp_path, diagrams, no_ai=True):
    from threat_analysis import __main__ as cli
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"statistics": {"total": 3, "by_severity_level": {"HIGH": 3}}}))
    framework = SimpleNamespace(model_name="Shop", output_base_dir=str(tmp_path))
    args = argparse.Namespace(no_ai=no_ai, ai_config_file=str(tmp_path / "none.yaml"))
    cli._print_run_summary(framework, {"html": str(tmp_path / "r.html"), "json": str(report)},
                           diagrams, args)
    return capsys.readouterr().out


def test_run_summary_lists_outputs(capsys, tmp_path):
    out = _summary_output(capsys, tmp_path, {"html": str(tmp_path / "d.html")})
    assert "Analysis done: Shop, 3 threats (3 high)" in out
    assert "r.html" in out and "d.html" in out


def test_run_summary_says_when_graphviz_is_missing(capsys, tmp_path):
    out = _summary_output(capsys, tmp_path, {"dot": None, "svg": None, "html": None})
    assert "Graphviz is missing" in out


def test_run_summary_explains_how_to_turn_ai_on(capsys, tmp_path, monkeypatch):
    # Explicit config path that does not exist: no provider.
    out = _summary_output(capsys, tmp_path, {}, no_ai=False)
    assert "NVIDIA_NIM_API_KEY" in out


def test_metadata_skipped_quietly_without_graphviz(tmp_path, caplog):
    from threat_analysis.generation.diagram_generator import DiagramGenerator
    gen = DiagramGenerator()
    gen.dot_executable = "dot-that-does-not-exist"
    gen._generate_manual_dot = lambda tm: "digraph { a }"
    with caplog.at_level("INFO"):
        assert gen.generate_metadata(object(), "", str(tmp_path / "m.md")) is None
    assert not [r for r in caplog.records if r.levelname == "ERROR"]
