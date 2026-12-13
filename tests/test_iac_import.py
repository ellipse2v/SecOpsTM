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


"""Tests for `secopstm import terraform` (threat_analysis/iac_import.py)."""

import json
import sys
from pathlib import Path

import pytest

from threat_analysis import iac_import
from threat_analysis.iac_import import (
    generate_model_from_terraform,
    load_terraform_resources,
    parse_terraform_json,
)
from threat_analysis.validate import _parse_model_md, validate_model_dir

PLAN = Path(__file__).parent / "fixtures" / "terraform" / "plan.json"


def _by_address(resources):
    return {r["address"]: r for r in resources}


class TestParsePlanJson:
    def test_managed_resources_of_all_modules(self):
        res = _by_address(parse_terraform_json(json.loads(PLAN.read_text())))
        assert "module.storage.aws_s3_bucket.reports" in res
        assert "aws_instance.web_server" in res
        # data sources are not part of the system
        assert not any(a.startswith("data.") for a in res)

    def test_booleans_use_hcl_spelling(self):
        res = _by_address(parse_terraform_json(json.loads(PLAN.read_text())))
        assert res["aws_db_instance.orders"]["attributes"]["publicly_accessible"] == "true"

    def test_unknown_values_come_from_configuration_references(self):
        res = _by_address(parse_terraform_json(json.loads(PLAN.read_text())))
        web = res["aws_instance.web_server"]["attributes"]
        assert web["subnet_id"] == "aws_subnet.public"
        assert web["vpc_security_group_ids"] == ["aws_security_group.web"]
        # data source and variable references are dropped
        assert web["ami"] == "ami-0abcdef1234567890"
        billing = res["aws_lambda_function.billing"]["attributes"]
        assert billing["security_group_ids"] == ["aws_db_instance.orders"]

    def test_known_value_wins_over_reference(self):
        res = _by_address(parse_terraform_json(json.loads(PLAN.read_text())))
        assert res["aws_db_instance.orders"]["attributes"]["db_subnet_group_name"] == "db-subnets"

    def test_state_json_ids_resolve_to_resources(self):
        state = {
            "format_version": "1.0",
            "values": {"root_module": {"resources": [
                {"address": "aws_subnet.app", "mode": "managed", "type": "aws_subnet",
                 "name": "app", "values": {"id": "subnet-0abc"}},
                {"address": "aws_instance.api[0]", "mode": "managed", "type": "aws_instance",
                 "name": "api", "index": 0,
                 "values": {"id": "i-1", "subnet_id": "subnet-0abc",
                            "vpc_security_group_ids": ["sg-unknown"]}},
            ]}},
        }
        res = _by_address(parse_terraform_json(state))
        api = res["aws_instance.api[0]"]
        assert api["name"] == "api_0"
        assert api["attributes"]["subnet_id"] == "aws_subnet.app"
        assert api["attributes"]["vpc_security_group_ids"] == ["sg-unknown"]

    def test_not_a_terraform_document(self):
        with pytest.raises(ValueError, match="terraform show -json"):
            parse_terraform_json({"resources": []})

    def test_configuration_ignores_non_dict_expressions(self):
        doc = {
            "planned_values": {"root_module": {"resources": [
                {"address": "aws_instance.a", "type": "aws_instance", "name": "a", "values": {}}]}},
            "configuration": {"root_module": {"resources": [
                {"address": "aws_instance.a", "type": "aws_instance", "name": "a",
                 "expressions": {"tags": [{"x": 1}], "subnet_id": {"references": ["var.subnet"]}}}]}},
        }
        attrs = parse_terraform_json(doc)[0]["attributes"]
        assert "subnet_id" not in attrs


class TestLoadInputs:
    def test_missing_path(self, tmp_path):
        with pytest.raises(ValueError, match="does not exist"):
            load_terraform_resources(str(tmp_path / "nope.json"))

    def test_invalid_json(self, tmp_path):
        p = tmp_path / "plan.json"
        p.write_text("{not json")
        with pytest.raises(ValueError, match="cannot read"):
            load_terraform_resources(str(p))

    def test_json_must_be_an_object(self, tmp_path):
        p = tmp_path / "plan.json"
        p.write_text("[]")
        with pytest.raises(ValueError, match="JSON object"):
            load_terraform_resources(str(p))

    def test_tfstate_file(self, tmp_path):
        p = tmp_path / "prod.tfstate"
        p.write_text(json.dumps({"version": 4, "resources": [
            {"mode": "managed", "type": "aws_instance", "name": "web",
             "instances": [{"attributes": {"associate_public_ip_address": True}}]}]}))
        res = load_terraform_resources(str(p))
        assert res[0]["attributes"]["associate_public_ip_address"] == "true"

    def test_hcl_directory(self, tmp_path):
        (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "logs" {\n  bucket = "x"\n}\n')
        res = load_terraform_resources(str(tmp_path))
        assert res[0]["resource_type"] == "aws_s3_bucket"


class TestGenerateModel:
    def test_model_carries_addresses(self):
        text = generate_model_from_terraform(str(PLAN), title="Shop")
        assert text.startswith("# System Model: Shop\n")
        model = _parse_model_md(text)
        assert model.servers["Orders"]["iac"] == "aws_db_instance.orders"
        assert model.servers["Orders"]["internet_facing"] is True
        assert model.servers["Reports"]["iac"] == "module.storage.aws_s3_bucket.reports"
        assert model.servers["Billing"]["credentials_stored"] is True
        assert model.servers["Billing"]["machine"] == "serverless"
        assert "ApplicationData" in model.data_objects
        assert any(df["from"] == "External User" and df["to"] == "Web Server"
                   for df in model.dataflows.values())

    def test_default_title_from_file_name(self):
        assert generate_model_from_terraform(str(PLAN)).startswith("# System Model: Plan\n")

    def test_no_supported_resource(self, tmp_path):
        p = tmp_path / "plan.json"
        p.write_text(json.dumps({"planned_values": {"root_module": {"resources": [
            {"address": "random_id.x", "type": "random_id", "name": "x", "values": {}}]}}}))
        with pytest.raises(ValueError, match="no supported Terraform resource"):
            generate_model_from_terraform(str(p))


class TestImportCli:
    def test_stdout(self, capsys):
        assert iac_import.main(["terraform", str(PLAN)]) == 0
        assert "## Servers" in capsys.readouterr().out

    def test_written_model_passes_validate(self, tmp_path, capsys):
        out = tmp_path / "m" / "model.md"
        assert iac_import.main(["terraform", str(PLAN), "-o", str(out)]) == 0
        assert out.read_text().startswith("# System Model: Plan")
        assert (tmp_path / "m" / "BOM" / "orders.yaml").exists()
        assert "validate" in capsys.readouterr().err
        failures, _ = validate_model_dir(str(out.parent))
        assert failures == 0

    def test_no_bom(self, tmp_path):
        out = tmp_path / "model.md"
        assert iac_import.main(["terraform", str(PLAN), "-o", str(out), "--no-bom"]) == 0
        assert not (tmp_path / "BOM").exists()

    def test_bom_names_follow_deduplicated_server_names(self, tmp_path):
        (tmp_path / "main.tf").write_text(
            'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'
            'resource "aws_instance" "main" {\n  vpc_id = aws_vpc.main.id\n}\n'
        )
        out = tmp_path / "out" / "model.md"
        assert iac_import.main(["terraform", str(tmp_path / "main.tf"), "-o", str(out)]) == 0
        assert "**Main Instance**" in out.read_text()
        failures, _ = validate_model_dir(str(out.parent))
        assert failures == 0

    def test_refuses_to_overwrite(self, tmp_path):
        out = tmp_path / "model.md"
        out.write_text("mine")
        assert iac_import.main(["terraform", str(PLAN), "-o", str(out)]) == 2
        assert out.read_text() == "mine"
        assert iac_import.main(["terraform", str(PLAN), "-o", str(out), "--force"]) == 0
        assert out.read_text() != "mine"

    def test_bad_input(self, tmp_path, capsys):
        assert iac_import.main(["terraform", str(tmp_path / "missing.json")]) == 2
        assert "Error" in capsys.readouterr().err

    def test_secopstm_import_subcommand(self, monkeypatch, capsys):
        from threat_analysis import __main__ as cli
        monkeypatch.setattr(sys, "argv", ["secopstm", "import", "terraform", str(PLAN)])
        with pytest.raises(SystemExit) as exc:
            cli._main()
        assert exc.value.code == 0
        assert "iac=\"aws_instance.web_server\"" in capsys.readouterr().out
