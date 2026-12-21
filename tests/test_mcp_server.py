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


"""Tests for the MCP server (`secopstm mcp`): the tools in mcp_tools.py and their
wiring to the MCP SDK in mcp_server.py, down to a real stdio session."""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from threat_analysis import mcp_tools
from threat_analysis.mcp_tools import ToolError

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "threat_analysis" / "demo_models" / "advanced-cloud-webapp"

VALID_MODEL = """# System Model: Tiny
## Boundaries
- **Internet**: isTrusted=False
- **LAN**: isTrusted=True
## Actors
- **User**: boundary="Internet"
## Servers
- **Web**: boundary="LAN", type=web-server
## Dataflows
- **UserToWeb**: from="User", to="Web", protocol=HTTPS
"""

FAKE_REPORT = {
    "schema_version": "1.0",
    "model": {"name": "Fake", "components": {"actors": [{"name": "U"}], "servers": [{"name": "W"}],
                                             "dataflows": [], "boundaries": []}},
    "threats": [
        {"id": "T-0001", "description": "low one", "stride_category": "Spoofing", "target": "W",
         "severity": {"score": 2.0, "level": "LOW"}, "mitre_techniques": [{"id": "T1078"}], "capecs": []},
        {"id": "T-0002", "description": "critical one", "stride_category": "Tampering", "target": "W",
         "severity": {"score": 9.5, "level": "CRITICAL"}, "mitre_techniques": [], "capecs": [{"capec_id": "CAPEC-66"}]},
    ],
    "statistics": {"total": 2},
    "gdaf_attack_paths": [{"objective": "O", "actor": "A", "path": ["U", "W"], "score": 1.0}],
    "gdaf_choke_points": {"fixes": [{"kind": "node", "name": "W"}]},
}


# ── Model inputs and validation ─────────────────────────────────────────────


class TestModelInput:
    def test_needs_exactly_one_input(self):
        with pytest.raises(ToolError, match="exactly one"):
            mcp_tools.validate_model()
        with pytest.raises(ToolError, match="exactly one"):
            mcp_tools.validate_model(model_path="x", model_markdown="y")

    def test_missing_file_and_empty_dir(self, tmp_path):
        with pytest.raises(ToolError, match="not found"):
            mcp_tools.validate_model(model_path=str(tmp_path / "nope.md"))
        with pytest.raises(ToolError, match="No model.md"):
            mcp_tools.validate_model(model_path=str(tmp_path))

    def test_directory_resolves_model_md(self):
        assert mcp_tools._model_file(str(DEMO)) == DEMO / "model.md"


class TestValidate:
    def test_valid_inline_model(self, capsys):
        result = mcp_tools.validate_model(model_markdown=VALID_MODEL)
        assert result["valid"] is True, result["failures"]
        assert result["model_file"] == "(inline markdown)"
        # No BOM next to an inline model: a warning, not a failure.
        assert any("BOM" in w for w in result["warnings"])
        # Nothing may reach stdout: it carries the MCP protocol.
        assert capsys.readouterr().out == ""

    def test_broken_reference_is_reported(self):
        broken = VALID_MODEL.replace('to="Web"', 'to="Nowhere"')
        result = mcp_tools.validate_model(model_markdown=broken)
        assert result["valid"] is False
        assert any("Nowhere" in f for f in result["failures"])

    def test_demo_model_by_path(self):
        assert mcp_tools.validate_model(model_path=str(DEMO / "model.md"))["valid"] is True


# ── Analysis ────────────────────────────────────────────────────────────────


class TestSummarize:
    def test_filters_sorts_and_caps(self):
        s = mcp_tools.summarize_report(FAKE_REPORT, min_severity="high", max_threats=5)
        assert s["threats_matching"] == 1
        assert s["threats"][0]["description"] == "critical one"
        assert s["threats"][0]["capecs"] == ["CAPEC-66"]
        assert s["components"] == {"actors": 1, "servers": 1, "dataflows": 0, "boundaries": 0}
        assert s["attack_paths_total"] == 1 and s["top_fixes"][0]["name"] == "W"
        assert mcp_tools.summarize_report(FAKE_REPORT, max_threats=1)["threats_shown"] == 1

    def test_rejects_unknown_severity(self):
        with pytest.raises(ToolError, match="min_severity"):
            mcp_tools.summarize_report(FAKE_REPORT, min_severity="URGENT")


class TestRunAnalysis:
    def _proc(self, rc, out="", err=""):
        return subprocess.CompletedProcess(args=[], returncode=rc, stdout=out, stderr=err)

    def test_parses_json_after_noise(self, tmp_path):
        with patch.object(mcp_tools.subprocess, "run", return_value=self._proc(0, "noise\n" + json.dumps(FAKE_REPORT))) as run:
            assert mcp_tools.run_analysis(tmp_path / "m.md")["statistics"]["total"] == 2
        cmd = run.call_args.args[0]
        assert cmd[:3] == [sys.executable, "-m", "threat_analysis"] and "--no-ai" in cmd and "--stdout" in cmd
        # Importable from the temporary working directory even when not pip-installed.
        assert str(ROOT) in run.call_args.kwargs["env"]["PYTHONPATH"].split(os.pathsep)

    def test_use_ai_drops_no_ai(self, tmp_path):
        with patch.object(mcp_tools.subprocess, "run", return_value=self._proc(0, json.dumps(FAKE_REPORT))) as run:
            mcp_tools.run_analysis(tmp_path / "m.md", use_ai=True)
        assert "--no-ai" not in run.call_args.args[0]

    def test_failure_returns_log_tail(self, tmp_path):
        with patch.object(mcp_tools.subprocess, "run", return_value=self._proc(1, "", "boom: bad model")):
            with pytest.raises(ToolError, match="boom: bad model"):
                mcp_tools.run_analysis(tmp_path / "m.md")

    def test_timeout(self, tmp_path):
        with patch.object(mcp_tools.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 1)):
            with pytest.raises(ToolError, match="timed out"):
                mcp_tools.run_analysis(tmp_path / "m.md")

    def test_unreadable_json(self, tmp_path):
        with patch.object(mcp_tools.subprocess, "run", return_value=self._proc(0, "{not json")):
            with pytest.raises(ToolError, match="no readable JSON"):
                mcp_tools.run_analysis(tmp_path / "m.md")

    def test_real_analysis_of_demo_model(self):
        result = mcp_tools.analyze_model(model_path=str(DEMO), max_threats=3)
        assert result["model"] == "Advanced Cloud Web Application"
        assert result["statistics"]["total"] > 0 and len(result["threats"]) == 3
        # The demo context defines objectives: the export carries diffable paths.
        assert result["attack_paths_total"] > 0
        assert all(p["path"] for p in result["attack_paths"])


# ── Diff ────────────────────────────────────────────────────────────────────


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


class TestDiffModels:
    def test_argument_errors(self):
        with pytest.raises(ToolError, match="model_path"):
            mcp_tools.diff_models(base_ref="main")
        with pytest.raises(ToolError, match="exactly one base"):
            mcp_tools.diff_models(model_path=str(DEMO))
        with pytest.raises(ToolError, match="exactly one base"):
            mcp_tools.diff_models(model_path=str(DEMO), base_ref="main", base_markdown="x")

    def test_inline_versions(self):
        head = VALID_MODEL.replace("protocol=HTTPS", "protocol=HTTP")
        with patch.object(mcp_tools, "run_analysis", side_effect=lambda f, use_ai=False: (
            {"threats": [{"target": "UserToWeb", "description": "cleartext", "severity": {"level": "HIGH"}}]}
            if "protocol=HTTP\n" in Path(f).read_text() else {"threats": []}
        )):
            result = mcp_tools.diff_models(head_markdown=head, base_markdown=VALID_MODEL)
        assert result["summary"]["threats_added"] == 1
        assert result["headline"].startswith("This change brings 1 new threat (1 HIGH)")
        assert "cleartext" in result["markdown"]

    def test_base_ref_reads_git_and_cleans_up(self, tmp_path):
        _git(tmp_path, "init", "-q")
        _git(tmp_path, "config", "user.email", "t@example.com")
        _git(tmp_path, "config", "user.name", "t")
        model = tmp_path / "model.md"
        model.write_text(VALID_MODEL, encoding="utf-8")
        _git(tmp_path, "add", ".")
        _git(tmp_path, "commit", "-qm", "base")
        model.write_text(VALID_MODEL + "- **Extra**: from=\"Web\", to=\"User\"\n", encoding="utf-8")
        seen = []

        def fake(f, use_ai=False):
            seen.append(Path(f).read_text(encoding="utf-8"))
            return {"threats": []}

        with patch.object(mcp_tools, "run_analysis", side_effect=fake):
            result = mcp_tools.diff_models(model_path=str(model), base_ref="HEAD")
        assert "Extra" in seen[0] and "Extra" not in seen[1]
        assert result["summary"]["threats_added"] == 0
        assert sorted(p.name for p in tmp_path.iterdir() if p.name != ".git") == ["model.md"]

    def test_model_absent_from_base_means_everything_is_new(self, tmp_path):
        _git(tmp_path, "init", "-q")
        _git(tmp_path, "config", "user.email", "t@example.com")
        _git(tmp_path, "config", "user.name", "t")
        (tmp_path / "README").write_text("x")
        _git(tmp_path, "add", ".")
        _git(tmp_path, "commit", "-qm", "base")
        model = tmp_path / "model.md"
        model.write_text(VALID_MODEL, encoding="utf-8")
        new = {"threats": [{"target": "Web", "description": "d", "severity": {"level": "LOW"}}]}
        with patch.object(mcp_tools, "run_analysis", return_value=new) as run:
            result = mcp_tools.diff_models(model_path=str(model), base_ref="HEAD")
        assert run.call_count == 1
        assert result["summary"]["threats_added"] == 1

    def test_base_ref_errors(self, tmp_path):
        model = tmp_path / "model.md"
        model.write_text(VALID_MODEL, encoding="utf-8")
        with patch.object(mcp_tools, "run_analysis", return_value={"threats": []}):
            with pytest.raises(ToolError, match="not an option"):
                mcp_tools.diff_models(model_path=str(model), base_ref="--output=/tmp/x")
            with pytest.raises(ToolError, match="not in a git repository"):
                mcp_tools.diff_models(model_path=str(model), base_ref="HEAD")

    def test_base_model_path(self):
        with patch.object(mcp_tools, "run_analysis", return_value={"threats": []}) as run:
            mcp_tools.diff_models(model_path=str(DEMO), base_model_path=str(DEMO))
        assert run.call_count == 2


# ── Knowledge ───────────────────────────────────────────────────────────────


class TestExplain:
    def test_attack_technique_with_d3fend_and_capec(self):
        e = mcp_tools.explain_technique("t1190")
        assert e["name"] == "Exploit Public-Facing Application"
        assert e["d3fend_countermeasures"]
        assert "CAPEC-1" in mcp_tools.explain_technique("T1078")["related_capec"]

    def test_ics_technique(self):
        assert "ICS" in mcp_tools.explain_technique("T0800")["framework"]

    def test_capec(self):
        e = mcp_tools.explain_technique("CAPEC-1")
        assert e["framework"] == "CAPEC" and e["attack_techniques"]
        assert mcp_tools.explain_technique("1")["id"] == "CAPEC-1"

    def test_sparta(self):
        e = mcp_tools.explain_technique("de-0001")
        assert e["name"] == "Disable Fault Management"
        assert e["url"].endswith("DE-0001/")

    def test_name_search_and_unknown(self):
        assert any(m["id"] == "T1190" for m in mcp_tools.explain_technique("public-facing")["matches"])
        with pytest.raises(ToolError):
            mcp_tools.explain_technique("zzzz-no-such-thing")
        with pytest.raises(ToolError):
            mcp_tools.explain_technique("  ")

    def test_dsl_reference(self):
        ref = mcp_tools.get_dsl_reference()
        assert "## Dataflows" in ref["guide"]
        assert "web-server" in ref["accepted_values"]["Server.type"]
        assert "## Servers" in ref["example_model"]


# ── MCP wiring ──────────────────────────────────────────────────────────────


mcp = pytest.importorskip("mcp")


def _call(coro_fn):
    return asyncio.run(coro_fn())


def _structured(result):
    """Tool payload from a CallToolResult: mcp < 2.4 wraps a dict return in
    {"result": ...}, mcp >= 2.4 uses the dict itself as structured content."""
    content = result.structured_content
    if set(content) == {"result"}:
        return content["result"]
    return content


class TestMcpServer:
    def test_tools_are_listed_with_described_parameters(self):
        from mcp import Client
        from threat_analysis.mcp_server import build_server

        async def go():
            async with Client(build_server()) as client:
                return (await client.list_tools()).tools

        tools = {t.name: t for t in _call(go)}
        assert set(tools) == {"analyze_model", "validate_model", "diff_models", "explain_technique", "get_dsl_reference"}
        assert tools["diff_models"].input_schema["properties"]["base_ref"]["description"]
        assert tools["validate_model"].annotations.read_only_hint is True

    def test_tool_error_becomes_error_result(self):
        from mcp import Client
        from threat_analysis.mcp_server import build_server

        async def go():
            async with Client(build_server()) as client:
                return await client.call_tool("validate_model", {})

        result = _call(go)
        assert result.is_error is True
        assert "exactly one" in result.content[0].text

    def test_validate_over_the_protocol(self):
        from mcp import Client
        from threat_analysis.mcp_server import build_server

        async def go():
            async with Client(build_server()) as client:
                return await client.call_tool("validate_model", {"model_markdown": VALID_MODEL})

        result = _call(go)
        assert result.is_error is False
        assert _structured(result)["valid"] is True

    def test_stdio_session_against_the_cli(self):
        """`secopstm mcp` as a client launches it: stdout must carry only the protocol."""
        from mcp import Client, StdioServerParameters

        params = StdioServerParameters(command=sys.executable, args=["-m", "threat_analysis", "mcp"], cwd=str(ROOT))

        async def go():
            async with Client(params, read_timeout_seconds=60) as client:
                tools = await client.list_tools()
                result = await client.call_tool("explain_technique", {"technique": "T1078"})
                return tools, result

        tools, result = _call(go)
        assert len(tools.tools) == 5
        assert _structured(result)["name"] == "Valid Accounts"

    def test_main_help(self, capsys):
        from threat_analysis.mcp_server import main

        with pytest.raises(SystemExit) as exc:
            main(["--help"])
        assert exc.value.code == 0
        assert "mcpServers" in capsys.readouterr().out
