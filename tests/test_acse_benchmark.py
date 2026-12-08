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

"""ACSE-Eval importer (diagram.py -> DSL, threat-model.json -> ground truth) and scoring."""

import json

import pytest

from tooling.eval import acse_benchmark as bench
from tooling.eval import acse_eval_import as imp

DIAGRAM = '''
from diagrams import Diagram, Cluster, Edge
from diagrams.onprem.client import User
from diagrams.aws.network import CloudFront, APIGateway
from diagrams.aws.compute import Lambda
from diagrams.aws.storage import S3
from diagrams.aws.database import Dynamodb

with Diagram("Shop API", show=False):
    user = User("Customer")
    with Cluster("AWS Cloud"):
        cdn = CloudFront("CloudFront\\nDistribution")
        api = APIGateway("REST API")
        with Cluster("Compute"):
            workers = [Lambda("Orders\\nFunction"), Lambda("Payments\\nFunction")]
        table = Dynamodb("Orders Table")
        bucket = S3("Assets")
    user >> Edge(label="HTTPS") >> cdn >> api
    api >> workers
    for w in workers:
        w >> table
    bucket << cdn
    Edge(label="IAM") >> api
    print("not a node")
'''

THREATS = [
    {"threatID": "THREAT-001", "threatName": "Table exfiltration",
     "affectedComponents": ["Orders Lambda Function", "DynamoDB Orders Table"],
     "frameworks": {"stride": ["Information Disclosure"], "owaspTop10": ["A01:2021-Broken Access Control"],
                    "mitreATT&CK": ["T1530 - Data from Cloud Storage Object", "T1078.004 - Valid Accounts"]},
     "cwe": "CWE-284"},
    {"threatID": "THREAT-002", "threatName": "Open security group",
     "affectedComponents": ["Security Groups"],
     "frameworks": {"stride": ["Tampering"], "mitreATT&CK": ["T1046 - Network Service Discovery"]},
     "cwe": ["CWE-668"]},
]


def test_reader_understands_chains_lists_loops_and_reverse_edges():
    d = imp.read_diagram(DIAGRAM)
    names = {n.name for n in d.nodes.values()}
    assert names == {"Customer", "CloudFront Distribution", "REST API", "Orders Function",
                     "Payments Function", "Orders Table", "Assets"}
    by_name = {n.name: i for i, n in d.nodes.items()}
    edges = {(d.nodes[a].name, d.nodes[b].name, label) for a, b, label in d.edges}
    assert ("Customer", "CloudFront Distribution", "HTTPS") in edges
    assert ("CloudFront Distribution", "REST API", "") in edges
    assert ("REST API", "Payments Function", "") in edges
    assert ("Payments Function", "Orders Table", "") in edges
    assert ("CloudFront Distribution", "Assets", "") in edges  # bucket << cdn
    assert d.nodes[by_name["Orders Function"]].clusters == ["AWS Cloud", "Compute"]
    assert d.title == "Shop API"


def test_markdown_has_actor_untrusted_internet_and_aws_types():
    md = imp.to_markdown("shop", imp.read_diagram(DIAGRAM))
    assert '- **Customer**: boundary="Internet"' in md
    assert "- **Internet**: isTrusted=False" in md
    assert 'type="faas"' in md and 'type="database"' in md and 'type="object-storage"' in md
    assert '**CloudFront Distribution**: boundary="AWS Cloud", type="cdn", description="aws.network CloudFront", internet_facing=True' in md
    assert 'from="Customer", to="CloudFront Distribution", protocol="HTTPS"' in md


def test_ground_truth_extracts_ids_and_normalises_stride():
    truth = imp.ground_truth("shop", THREATS)
    assert truth["attack"] == ["T1046", "T1078", "T1530"]
    assert truth["cwe"] == ["CWE-284", "CWE-668"]
    assert truth["owasp"] == ["A01:2021"]
    assert truth["threats"][0]["stride"] == ["Information Disclosure"]
    assert imp.normalize_stride(["DoS", "Elevation of privilege", "S"]) == [
        "Denial of Service", "Elevation of Privilege", "Spoofing"]


@pytest.fixture
def converted(tmp_path):
    data = tmp_path / "data" / "shop"
    data.mkdir(parents=True)
    (data / "diagram.py").write_text(DIAGRAM, encoding="utf-8")
    (data / "threat-model.json").write_text(json.dumps(THREATS), encoding="utf-8")
    out = tmp_path / "out"
    report = imp.import_dataset(tmp_path / "data", out)
    assert report[0]["nodes"] == 7 and report[0]["unparsed_statements"] == 0
    return out / "shop"


def test_stride_coverage_matches_components_by_name(converted):
    elements = bench.read_model(converted / "model.md")
    assert bench.match_component("Orders Lambda Function", elements) == {"Orders Function"}
    assert bench.match_component("Security Groups", elements) == set()
    truth = imp.yaml.safe_load((converted / "ground_truth.yaml").read_text(encoding="utf-8"))
    flow = "Orders Function to Orders Table"
    threats = [{"target": flow, "stride_category": "Information Disclosure"}]
    cov = bench.stride_coverage(truth, threats, elements)
    assert (cov.covered, cov.unmappable, cov.expert_threats) == (1, 1, 2)
    assert cov.recall == 0.5 and cov.recall_mappable == 1.0
    cov = bench.stride_coverage(truth, [{"target": "Assets", "stride_category": "Information Disclosure"}], elements)
    assert cov.covered == 0


def test_predicted_ids_come_from_technique_fields_not_from_prose():
    threats = [{"mitre_techniques": [{"id": "T1190", "description": "see T1046 and T1068"}],
                "capecs": [{"capec_id": "CAPEC-66"}]}]
    assert bench.predicted_attack(threats, {"T1078.004", "REC-0001"}) == {"T1190", "T1078"}
    assert bench.predicted_cwe(threats, {"CAPEC-66": ["CWE-89"]}) == {"CWE-89"}


def test_converted_model_runs_through_secopstm(converted, monkeypatch):
    monkeypatch.setattr(bench, "REPO_ROOT", converted.parent)
    truth_path = converted / "ground_truth.yaml"
    truth = imp.yaml.safe_load(truth_path.read_text(encoding="utf-8"))
    truth["model"] = "shop/model.md"
    truth_path.write_text(imp.yaml.safe_dump(truth), encoding="utf-8")
    monkeypatch.setattr(bench, "stride_threats", lambda md, ai: [
        {"target": "Orders Function", "stride_category": "Information Disclosure",
         "mitre_techniques": [{"id": "T1530"}]}])
    result = bench.run_case(converted, False, {}, with_paths=False)
    assert result.attack.found == ["T1530"]
    assert result.stride.covered == 1
    summary = bench.summarize([result])
    assert summary["attack"]["recall"] == pytest.approx(1 / 3, abs=1e-3)
    assert summary["attack"]["precision"] == 1.0


def test_paper_style_recall_uses_substrings_like_the_acse_scorer():
    assert bench.paper_style_recall({"T1078", "CWE-79"}, "uses t1078.004 and CWE-798") == 1.0
    assert bench.paper_style_recall({"T1078.004"}, "T1078") == 0.0
    assert bench.paper_style_recall(set(), "anything") is None


PATTERNS = '''
from diagrams import Diagram, Cluster, Edge
from diagrams.aws.compute import EC2, Lambda
from diagrams.aws.network import VPC
from diagrams.aws.security import KMS, Cognito
from diagrams.aws.storage import S3

req = Edge(color="blue", label="Request")
labeled = lambda text: Edge(label=text)

def flow(n):
    return Edge(label=f"{n}. Data Flow")

with Diagram("Patterns"):
    subnets = [VPC("Subnet " + str(i + 1)) for i in range(2)]
    workers = [[EC2(f"Worker {j + 1} in {i + 1}") for j in range(2)] for i in range(2)]
    group = [kms := KMS("KMS"), cognito := Cognito("Cognito")]
    fn = Lambda("Fn")
    bucket = S3("Bucket")
    for i, subnet in enumerate(subnets):
        for worker in workers[i]:
            subnet >> req >> worker
    for idx, (src, dst) in enumerate([(kms, fn), (cognito, fn)]):
        src >> Edge(xlabel="x") >> dst
    fn >> labeled("Store") >> bucket
    fn >> flow("1") >> workers[0][0]
    [kms, cognito] >> \\
        req >> bucket
'''


def test_reader_handles_edge_variables_factories_comprehensions_and_enumerate():
    d = imp.read_diagram(PATTERNS)
    assert d.unparsed == 0
    names = {n.name for n in d.nodes.values()}
    assert {"Subnet 1", "Subnet 2", "Worker 1 in 1", "Worker 2 in 2", "KMS", "Cognito"} <= names
    edges = {(d.nodes[a].name, d.nodes[b].name, label) for a, b, label in d.edges}
    assert ("Subnet 2", "Worker 1 in 2", "Request") in edges
    assert ("Subnet 1", "Worker 2 in 2", "Request") not in edges
    assert ("KMS", "Fn", "x") in edges and ("Cognito", "Fn", "x") in edges
    assert ("Fn", "Bucket", "Store") in edges
    assert ("Fn", "Worker 1 in 1", "1") in edges  # a factory call keeps its own argument as label
    assert ("Cognito", "Bucket", "Request") in edges


def test_reader_walks_diagrams_built_inside_functions_and_spots_generic_users():
    src = '''
from diagrams import Diagram, Edge
from diagrams.generic.virtualization import Virtualbox
from diagrams.aws.compute import Lambda
from diagrams.aws.database import Dynamodb

def create():
    def styled(text):
        return Edge(label=text)
    with Diagram("In a function"):
        people = Virtualbox("End Users\\n(Laptops)")
        fn = Lambda("Fn")
        users_table = Dynamodb("Users Table")
        people >> styled("call") >> fn >> users_table

create()
'''
    d = imp.read_diagram(src)
    assert len(d.nodes) == 3 and len(d.edges) == 2 and d.unparsed == 0
    md = imp.to_markdown("f", d)
    assert '- **End Users (Laptops)**: boundary="Internet"' in md
    assert '**Users Table**: boundary="AWS Cloud", type="database"' in md


def test_diagram_without_users_gets_an_implicit_internet_user_at_its_front_doors():
    src = '''
from diagrams import Diagram
from diagrams.aws.network import APIGateway
from diagrams.aws.compute import Lambda
with Diagram("No users"):
    APIGateway("API") >> Lambda("Fn")
'''
    md = imp.to_markdown("n", imp.read_diagram(src))
    assert "- **Internet**: isTrusted=False" in md
    assert f'- **{imp.IMPLICIT_USER}**: boundary="Internet"' in md
    assert f'from="{imp.IMPLICIT_USER}", to="API"' in md
    assert '**API**: boundary="AWS Cloud", type="api-gateway", description="aws.network APIGateway", internet_facing=True' in md


def test_iam_icons_for_people_and_iot_things_become_actors():
    node = imp.Node
    assert imp.is_actor(node("Admin Users", "IAM", "aws.security", []))
    assert not imp.is_actor(node("IAM Role", "IAM", "aws.security", []))
    assert not imp.is_actor(node("Cognito User Pool", "Cognito", "aws.security", []))
    assert not imp.is_actor(node("Users Table", "Dynamodb", "aws.database", []))
    assert imp.is_actor(node("IoT Devices", "IotFactory", "aws.iot", []))
    assert not imp.is_actor(node("IoT Core", "IotCore", "aws.iot", []))


def test_colons_are_removed_from_names_and_generic_iot_devices_are_actors():
    assert imp.clean_label("Region: us-west-2\\n(Oregon)") == "Region - us-west-2 (Oregon)"
    assert imp.is_actor(imp.Node("IoT Devices", "IoTDevice", "generic.device", []))


def test_acse_regression_floor_on_two_scenarios():
    """Without LLM: 7 of the 13 expert ATT&CK techniques of these two scenarios. It was 8 until
    2026-12-07, with techniques that the generic rules put on every server of every model.
    Few threats matter as much as recall, hence the ceiling."""
    import sys as _sys
    _sys.argv = [_sys.argv[0]]
    capec_cwe = bench.load_capec_cwe()
    found = expected = threats = 0
    for case in ("app-runner", "efs-filesystem"):
        r = bench.run_case(bench.FIXTURES / case, False, capec_cwe, with_paths=False)
        found += len(r.attack.found)
        expected += r.attack.expected
        threats += r.threats
    assert expected == 13
    assert found >= 7
    assert threats <= 70  # 720 with the pytm library, see SECOPSTM_PYTM_LIBRARY
