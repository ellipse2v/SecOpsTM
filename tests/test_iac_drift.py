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


"""Tests for `secopstm drift` (threat_analysis/iac_drift.py)."""

import json
import sys
from pathlib import Path

import pytest

from threat_analysis import iac_drift
from threat_analysis.iac_drift import detect_drift, drift_to_sarif, format_report
from threat_analysis.iac_import import generate_model_from_terraform

PLAN = Path(__file__).parent / "fixtures" / "terraform" / "plan.json"

DECLARED = """# System Model: Shop

## Boundaries
- **Internet**: isTrusted=false
- **Data Zone**: isTrusted=true

## Actors
- **Customer**: boundary="Internet"

## Servers
- **Web Server**: type=web-server, boundary="Internet", credentials_stored=true
- **Orders DB**: type=database, boundary="Data Zone", iac="aws_db_instance.orders"
- **Billing**: type=faas, boundary="Data Zone"
- **Legacy Queue**: type=message-broker, boundary="Data Zone", iac="aws_sqs_queue.legacy"

## Dataflows
- **Order**: from="Customer", to="Web Server", protocol="HTTPS"
"""


@pytest.fixture(scope="module")
def iac_text():
    return generate_model_from_terraform(str(PLAN))


def _rules(findings):
    return sorted((f.rule_id, f.component) for f in findings)


class TestDetectDrift:
    def test_imported_model_has_no_drift(self, iac_text):
        assert detect_drift(iac_text, iac_text) == []

    def test_every_rule(self, iac_text):
        assert _rules(detect_drift(DECLARED, iac_text)) == [
            ("DRIFT001", "Reports"),
            ("DRIFT002", "Legacy Queue"),
            ("DRIFT003", "Orders DB"),
            ("DRIFT004", "Billing"),
            ("DRIFT005", "Billing"),
        ]

    def test_untrusted_boundary_counts_as_declared_exposure(self, iac_text):
        # Web Server is internet-facing in Terraform; the model puts it in an
        # untrusted boundary without internet_facing=true: that is declared.
        assert not any(f.rule_id == "DRIFT003" and f.component == "Web Server"
                       for f in detect_drift(DECLARED, iac_text))

    def test_internet_facing_flag_clears_exposure(self, iac_text):
        declared = DECLARED.replace('iac="aws_db_instance.orders"',
                                    'iac="aws_db_instance.orders", internet_facing=true')
        assert "DRIFT003" not in {f.rule_id for f in detect_drift(declared, iac_text)}

    def test_module_address_matches_short_iac(self, iac_text):
        declared = DECLARED.replace(
            "\n## Dataflows",
            '- **Report Store**: type=object-storage, iac="aws_s3_bucket.reports"\n\n## Dataflows',
        )
        rules = _rules(detect_drift(declared, iac_text))
        assert ("DRIFT001", "Reports") not in rules

    def test_declared_dataflow_in_either_direction(self, iac_text):
        declared = DECLARED + '- **Charge**: from="Orders DB", to="Billing", protocol="TLS"\n'
        assert "DRIFT005" not in {f.rule_id for f in detect_drift(declared, iac_text)}

    def test_level_of_each_rule(self, iac_text):
        levels = {f.rule_id: f.level for f in detect_drift(DECLARED, iac_text)}
        assert levels == {"DRIFT001": "warning", "DRIFT002": "warning", "DRIFT003": "error",
                          "DRIFT004": "warning", "DRIFT005": "note"}


class TestOutputs:
    def test_report_text(self, iac_text):
        assert format_report([]).startswith("No drift")
        text = format_report(detect_drift(DECLARED, iac_text))
        assert text.splitlines()[0] == "5 drift finding(s) between the model and Terraform:"
        assert text.splitlines()[1].startswith("  [ERROR] DRIFT003 Orders DB")

    def test_sarif(self, iac_text):
        sarif = drift_to_sarif(detect_drift(DECLARED, iac_text), "infra\\model.md", DECLARED)
        run = sarif["runs"][0]
        assert sarif["version"] == "2.1.0"
        assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {
            "DRIFT001", "DRIFT002", "DRIFT003", "DRIFT004", "DRIFT005"}
        exposure = next(r for r in run["results"] if r["ruleId"] == "DRIFT003")
        loc = exposure["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "infra/model.md"
        assert DECLARED.splitlines()[loc["region"]["startLine"] - 1].startswith("- **Orders DB**")
        undeclared = next(r for r in run["results"] if r["ruleId"] == "DRIFT001")
        # a component missing from the model has no line: anchor on line 1
        assert undeclared["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


class TestDriftCli:
    def _model(self, tmp_path, text=DECLARED):
        p = tmp_path / "model.md"
        p.write_text(text)
        return str(p)

    def test_drift_fails_and_writes_files(self, tmp_path, capsys):
        sarif, js = tmp_path / "d.sarif", tmp_path / "d.json"
        code = iac_drift.main(["--model", self._model(tmp_path), "--terraform", str(PLAN),
                               "--sarif", str(sarif), "--json", str(js)])
        assert code == 1
        assert "DRIFT003" in capsys.readouterr().out
        assert json.loads(sarif.read_text())["runs"][0]["results"]
        assert {f["rule"] for f in json.loads(js.read_text())} >= {"DRIFT001", "DRIFT003"}

    @pytest.mark.parametrize("fail_on,expected", [("error", 1), ("none", 0)])
    def test_fail_on(self, tmp_path, fail_on, expected):
        assert iac_drift.main(["--model", self._model(tmp_path), "--terraform", str(PLAN),
                               "--fail-on", fail_on]) == expected

    def test_notes_only_pass_by_default(self, tmp_path, iac_text):
        # Drop the imported dataflow between Billing and Orders: only a note remains.
        text = "\n".join(l for l in iac_text.splitlines() if not l.startswith("- **Billing To Orders**"))
        model = self._model(tmp_path, text)
        assert iac_drift.main(["--model", model, "--terraform", str(PLAN)]) == 0
        assert iac_drift.main(["--model", model, "--terraform", str(PLAN), "--fail-on", "note"]) == 1

    def test_missing_model(self, tmp_path, capsys):
        assert iac_drift.main(["--model", str(tmp_path / "x.md"), "--terraform", str(PLAN)]) == 2
        assert "cannot read model" in capsys.readouterr().err

    def test_bad_terraform(self, tmp_path, capsys):
        assert iac_drift.main(["--model", self._model(tmp_path),
                               "--terraform", str(tmp_path / "none.json")]) == 2
        assert "Error" in capsys.readouterr().err

    def test_secopstm_drift_subcommand(self, tmp_path, monkeypatch):
        from threat_analysis import __main__ as cli
        monkeypatch.setattr(sys, "argv", ["secopstm", "drift", "--model", self._model(tmp_path),
                                          "--terraform", str(PLAN), "--fail-on", "none"])
        with pytest.raises(SystemExit) as exc:
            cli._main()
        assert exc.value.code == 0
