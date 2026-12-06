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

"""Turn the ACSE-Eval dataset into SecOpsTM models and ground truth files.

ACSE-Eval (Munshi et al., "ACSE-Eval: Can LLMs threat model real-world cloud
infrastructure?", arXiv 2505.11565, https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval)
ships 100 AWS scenarios. Each folder holds a ``diagram.py`` written with the Python
``diagrams`` package and a ``threat-model.json`` written by security engineers.

This importer never runs ``diagram.py``: it reads it with :mod:`ast` and only understands
node creation (``x = Lambda("Label")``), clusters (``with Cluster("Name"):``), edges
(``a >> b``, ``a << b``, ``a - b``, lists on either side, ``Edge(label=...)`` in the
chain) and ``for`` loops over literal lists or list variables. Statements it does not
understand are counted in ``import_notes`` so a weak conversion is visible.

For every scenario it writes ``<out>/<scenario>/model.md`` (SecOpsTM DSL) and
``<out>/<scenario>/ground_truth.yaml`` (ATT&CK ids, STRIDE categories per affected
component, CWE and OWASP ids). The dataset itself is not needed afterwards:

    python -m tooling.eval.acse_eval_import --data-dir _bench_data/acse-eval
    python -m tooling.eval.acse_eval_import --data-dir ... --capec-xml capec_latest.xml
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import yaml

OUT_DEFAULT = Path(__file__).resolve().parent / "fixtures" / "acse_eval"
SOURCE = "https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval (arXiv 2505.11565)"

ATTACK_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CWE_ID = re.compile(r"\bCWE-\d+\b")
OWASP_ID = re.compile(r"\bA\d{2}:20\d{2}\b")
STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information Disclosure",
          "Denial of Service", "Elevation of Privilege"]

# diagrams class name (lower case) -> SecOpsTM server type. Checked before MODULE_TYPES.
CLASS_TYPES: Dict[str, str] = {
    "lambda": "faas", "lambdafunction": "faas", "fargate": "server", "ec2": "server",
    "ec2instance": "server", "ec2instances": "server", "ecs": "server", "elasticcontainerservice": "server",
    "eks": "kubernetes-cluster", "elastickubernetesservice": "kubernetes-cluster",
    "elasticbeanstalk": "app-server", "apprunner": "app-server", "batch": "compute-cluster",
    "ecr": "repository", "elasticcontainerregistry": "repository",
    "rds": "database", "aurora": "database", "dynamodb": "database", "dynamodbtable": "database",
    "elasticache": "database", "documentdb": "database", "neptune": "database", "timestream": "database",
    "redshift": "data-warehouse", "keyspaces": "database", "memorydb": "database",
    "s3": "object-storage", "simplestorageservices3": "object-storage", "s3glacier": "object-storage",
    "efs": "file-server", "elasticfilesystemefs": "file-server", "fsx": "file-server", "ebs": "file-server",
    "backup": "backup", "storagegateway": "file-server",
    "apigateway": "api-gateway", "apigatewayendpoint": "api-gateway", "cloudfront": "cdn",
    "elb": "load-balancer", "elasticloadbalancing": "load-balancer", "alb": "load-balancer",
    "nlb": "load-balancer", "applicationloadbalancer": "load-balancer", "networkloadbalancer": "load-balancer",
    "clb": "load-balancer", "route53": "dns", "route53hostedzone": "dns",
    "sitetositevpn": "vpn-gateway", "clientvpn": "vpn-gateway", "vpnconnection": "vpn-gateway",
    "vpngateway": "vpn-gateway", "directconnect": "vpn-gateway", "transitgateway": "switch",
    "natgateway": "switch", "internetgateway": "switch", "vpc": "switch", "privatesubnet": "switch",
    "publicsubnet": "switch", "endpoint": "switch", "privatelink": "switch", "globalaccelerator": "cdn",
    "networkfirewall": "firewall", "firewall": "firewall",
    "waf": "waf", "wafv2": "waf", "shield": "waf", "firewallmanager": "firewall",
    "cognito": "identity-provider", "iam": "iam", "iamrole": "iam", "iampermissions": "iam",
    "identityandaccessmanagementiam": "iam", "identityandaccessmanagementiamrole": "iam",
    "sso": "identity-provider", "iamidentitycenter": "identity-provider", "directoryservice": "domain-controller",
    "kms": "pki", "keymanagementservice": "pki", "cloudhsm": "pki", "certificatemanager": "pki", "acm": "pki",
    "secretsmanager": "secrets_manager",
    "guardduty": "siem", "securityhub": "siem", "detective": "siem", "inspector": "siem", "macie": "siem",
    "cloudtrail": "monitoring", "cloudwatch": "monitoring", "cloudwatchlogs": "monitoring",
    "cloudwatchalarm": "monitoring", "config": "monitoring", "systemsmanager": "management-server",
    "ssm": "management-server", "parameterstore": "secrets_manager", "organizations": "iam",
    "controltower": "management-server", "cloudformation": "cicd", "xray": "monitoring",
    "sqs": "message-broker", "simplequeueservicesqs": "message-broker", "sns": "message-broker",
    "simplenotificationservicesns": "message-broker", "eventbridge": "scheduler", "eventbridgerule": "scheduler",
    "stepfunctions": "app-server", "mq": "message-broker", "kinesis": "message-broker",
    "kinesisdatastreams": "message-broker", "kinesisdatafirehose": "message-broker", "msk": "message-broker",
    "managedstreamingforkafka": "message-broker", "appsync": "api-gateway", "ses": "mail-server",
    "simpleemailserviceses": "mail-server",
    "glue": "etl-tools", "gluedatacatalog": "etl-tools", "athena": "analytics-engine", "emr": "compute-cluster",
    "quicksight": "bi-tools", "lakeformation": "data-lakehouse", "opensearch": "database",
    "elasticsearchservice": "database", "amazonopensearchservice": "database",
    "sagemaker": "compute-cluster", "sagemakermodel": "app-server", "sagemakernotebook": "workstation",
    "bedrock": "app-server", "comprehend": "app-server", "rekognition": "app-server",
    "codecommit": "repository", "codebuild": "cicd", "codepipeline": "cicd", "codedeploy": "cicd",
    "iotcore": "iot-hub", "iotgreengrass": "iot-gateway", "greengrass": "iot-gateway",
    "workspaces": "workstation", "appstream20": "workstation",
}
MODULE_TYPES: Dict[str, str] = {
    "compute": "server", "database": "database", "storage": "object-storage", "network": "switch",
    "security": "iam", "management": "monitoring", "integration": "message-broker",
    "analytics": "analytics-engine", "ml": "app-server", "devtools": "cicd", "iot": "iot-hub",
    "general": "server", "mobile": "api-gateway", "enduser": "workstation",
}
# Classes that stand for people or devices outside the system: they become Actors.
ACTOR_CLASSES = {"user", "users", "client", "mobileclient", "person", "mobile", "tablet", "laptop",
                 "traditionalserver", "internet", "internetalt1", "internetalt2", "genericoffice",
                 "corporatedatacenter", "officebuilding", "generic", "githubactions", "github"}
ACTOR_MODULES = {"onprem.client", "generic.device", "aws.general"}
UNTRUSTED_CLUSTER = re.compile(r"internet|external|public|client|user|on.?prem|corporate|partner|"
                               r"third|customer|end.?user|mobile|browser|developer", re.I)
EXPOSED_TYPES = {"cdn", "api-gateway", "load-balancer", "waf", "dns", "vpn-gateway"}
PROTOCOL_HINT = re.compile(r"\b(https?|wss?|grpc|tcp|udp|mqtt|sql|jdbc|smtp|ssh|tls|amqp|kafka|"
                           r"postgres(?:ql)?|mysql|redis|nfs|sftp|ftp)\b", re.I)


@dataclass
class Node:
    name: str
    cls: str
    module: str
    clusters: List[str]


@dataclass
class Diagram:
    title: str
    nodes: Dict[int, Node] = field(default_factory=dict)
    edges: List[Tuple[int, int, str]] = field(default_factory=list)
    unparsed: int = 0
    unparsed_lines: List[int] = field(default_factory=list)


def clean_label(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("\\n", " ")).strip().replace('"', "'")


class DiagramReader(ast.NodeVisitor):
    """Collect nodes, clusters and edges from a diagrams script without running it."""

    def __init__(self) -> None:
        self.diagram = Diagram(title="")
        self.imports: Dict[str, str] = {}  # class name -> module path ("aws.compute")
        self.vars: Dict[str, List[int]] = {}
        self.cluster_stack: List[str] = []
        self.names_used: Dict[str, int] = {}

    # -- helpers ---------------------------------------------------------
    def _call_name(self, call: ast.Call) -> str:
        f = call.func
        return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""

    def _const_label(self, call: ast.Call) -> Optional[str]:
        args = list(call.args) + [k.value for k in call.keywords if k.arg in ("label", "name")]
        for a in args:
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                return clean_label(a.value)
            if isinstance(a, ast.JoinedStr):
                return clean_label("".join(v.value for v in a.values if isinstance(v, ast.Constant)))
        return None

    def _is_node_class(self, name: str) -> bool:
        return name in self.imports and name not in ("Diagram", "Cluster", "Edge")

    def _new_node(self, call: ast.Call) -> Optional[int]:
        cls = self._call_name(call)
        if not self._is_node_class(cls):
            return None
        label = self._const_label(call) or cls
        count = self.names_used.get(label, 0) + 1
        self.names_used[label] = count
        name = label if count == 1 else f"{label} ({count})"
        nid = len(self.diagram.nodes)
        self.diagram.nodes[nid] = Node(name, cls, self.imports[cls], list(self.cluster_stack))
        return nid

    def _eval(self, expr: ast.AST) -> Optional[List[int]]:
        """Node ids an expression stands for, or None if it is not a node expression."""
        if isinstance(expr, ast.Name):
            return self.vars.get(expr.id)
        if isinstance(expr, ast.Call):
            nid = self._new_node(expr)
            return [nid] if nid is not None else None
        if isinstance(expr, (ast.List, ast.Tuple)):
            ids: List[int] = []
            for elt in expr.elts:
                got = self._eval(elt)
                if got is None:
                    return None
                ids.extend(got)
            return ids
        if isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Name):
            items = self.vars.get(expr.value.id)
            if items and isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, int):
                idx = expr.slice.value
                return [items[idx]] if -len(items) <= idx < len(items) else None
            return items
        if isinstance(expr, ast.BinOp):
            return self._chain(expr)
        return None

    def _edge_label(self, expr: ast.AST) -> Optional[str]:
        if isinstance(expr, ast.Call) and self._call_name(expr) == "Edge":
            return self._const_label(expr) or ""
        return None

    def _chain(self, expr: ast.BinOp) -> Optional[List[int]]:
        """Evaluate ``a >> Edge() >> b`` style chains; return the right-most operand's ids."""
        operands: List[ast.AST] = []
        ops: List[ast.operator] = []

        def flatten(e: ast.AST) -> None:
            if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.RShift, ast.LShift, ast.Sub)):
                flatten(e.left)
                ops.append(e.op)
                operands.append(e.right)
            else:
                operands.append(e)

        flatten(expr)
        prev: Optional[List[int]] = None
        label = ""
        for i, operand in enumerate(operands):
            edge_label = self._edge_label(operand)
            if edge_label is not None:
                label = edge_label
                continue
            ids = self._eval(operand)
            if ids is None:
                return None
            if prev is not None:
                op = ops[i - 1]
                for a in prev:
                    for b in ids:
                        src, dst = (b, a) if isinstance(op, ast.LShift) else (a, b)
                        self.diagram.edges.append((src, dst, label))
                label = ""
            prev = ids
        return prev

    # -- visitors --------------------------------------------------------
    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = (node.module or "").removeprefix("diagrams").lstrip(".")
        for alias in node.names:
            self.imports[alias.asname or alias.name] = module

    def visit_With(self, node: ast.With) -> None:
        pushed = 0
        for item in node.items:
            call = item.context_expr
            if isinstance(call, ast.Call) and self._call_name(call) == "Cluster":
                self.cluster_stack.append(self._const_label(call) or "Cluster")
                pushed += 1
                if item.optional_vars is not None and isinstance(item.optional_vars, ast.Name):
                    self.vars.setdefault(item.optional_vars.id, [])
            elif isinstance(call, ast.Call) and self._call_name(call) == "Diagram":
                self.diagram.title = self._const_label(call) or ""
        for stmt in node.body:
            self.visit(stmt)
        for _ in range(pushed):
            self.cluster_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        ids = self._eval(node.value)
        if ids is None:
            if isinstance(node.value, (ast.Call, ast.List, ast.BinOp)) and self._mentions_nodes(node.value):
                self._skip(node)
            return
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.vars[target.id] = ids
            elif isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == len(ids):
                for t, i in zip(target.elts, ids):
                    if isinstance(t, ast.Name):
                        self.vars[t.id] = [i]

    def visit_Expr(self, node: ast.Expr) -> None:
        if isinstance(node.value, ast.BinOp):
            if self._chain(node.value) is None:
                self._skip(node)
        elif isinstance(node.value, ast.Call) and self._is_node_class(self._call_name(node.value)):
            self._new_node(node.value)

    def visit_For(self, node: ast.For) -> None:
        items = self._eval(node.iter)
        if items is None or not isinstance(node.target, ast.Name):
            self._skip(node)
            return
        saved = self.vars.get(node.target.id)
        for nid in items:
            self.vars[node.target.id] = [nid]
            for stmt in node.body:
                self.visit(stmt)
        if saved is not None:
            self.vars[node.target.id] = saved

    def _skip(self, node: ast.AST) -> None:
        self.diagram.unparsed += 1
        self.diagram.unparsed_lines.append(getattr(node, "lineno", 0))

    def _mentions_nodes(self, expr: ast.AST) -> bool:
        return any(isinstance(n, ast.Call) and self._is_node_class(self._call_name(n)) for n in ast.walk(expr))


def read_diagram(source: str) -> Diagram:
    reader = DiagramReader()
    reader.visit(ast.parse(source))
    return reader.diagram


def node_type(node: Node) -> str:
    key = node.cls.lower()
    if key in CLASS_TYPES:
        return CLASS_TYPES[key]
    if node.cls == "Custom":
        return "server"
    return MODULE_TYPES.get(node.module.split(".")[-1], "server")


def is_actor(node: Node) -> bool:
    return node.cls.lower() in ACTOR_CLASSES and (node.module in ACTOR_MODULES or node.module.startswith("onprem"))


def boundary_of(node: Node, actor: bool) -> str:
    if node.clusters:
        return clean_label(node.clusters[-1])
    return "Internet" if actor else "AWS Cloud"


def boundary_trusted(name: str, members: List[Node]) -> bool:
    if name == "Internet" or UNTRUSTED_CLUSTER.search(name):
        return False
    return not all(is_actor(n) for n in members)


def to_markdown(scenario: str, diagram: Diagram, description: str = "") -> str:
    nodes = diagram.nodes
    actors = {i for i, n in nodes.items() if is_actor(n)}
    boundaries: Dict[str, List[Node]] = {}
    for i, n in nodes.items():
        boundaries.setdefault(boundary_of(n, i in actors), []).append(n)
    from_actor = {dst for src, dst, _ in diagram.edges if src in actors}

    title = diagram.title or scenario
    lines = [f"# Threat Model: {title}", "", "## Description",
             (description or f"ACSE-Eval scenario '{scenario}', converted from its diagram.py.").strip(),
             "", "## Boundaries"]
    for name, members in boundaries.items():
        trusted = boundary_trusted(name, members)
        lines.append(f"- **{name}**: isTrusted={trusted}")
    lines += ["", "## Actors"]
    for i in sorted(actors):
        n = nodes[i]
        lines.append(f'- **{n.name}**: boundary="{boundary_of(n, True)}"')
    lines += ["", "## Servers"]
    for i, n in nodes.items():
        if i in actors:
            continue
        stype = node_type(n)
        attrs = [f'boundary="{boundary_of(n, False)}"', f'type="{stype}"',
                 f'description="{n.module or "custom"} {n.cls}"']
        if i in from_actor or (stype in EXPOSED_TYPES and not boundary_trusted(boundary_of(n, False), [n])):
            attrs.append("internet_facing=True")
        if stype in ("secrets_manager", "iam", "identity-provider", "pki", "database"):
            attrs.append("credentials_stored=True")
        lines.append(f"- **{n.name}**: {', '.join(attrs)}")
    lines += ["", "## Dataflows"]
    seen = set()
    for src, dst, label in diagram.edges:
        if src == dst:
            continue
        a, b = nodes[src].name, nodes[dst].name
        proto_match = PROTOCOL_HINT.search(label or "")
        protocol = proto_match.group(1).upper() if proto_match else "HTTPS"
        name = f"{a} to {b}"
        if name in seen:
            continue
        seen.add(name)
        lines.append(f'- **{name}**: from="{a}", to="{b}", protocol="{protocol}"')
    return "\n".join(lines) + "\n"


def _as_list(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def normalize_stride(values: Iterable[str]) -> List[str]:
    out = []
    for v in values:
        low = v.lower()
        for cat in STRIDE:
            if cat.lower() in low or low == cat[0].lower():
                out.append(cat)
                break
        else:
            if "privilege" in low:
                out.append("Elevation of Privilege")
            elif "dos" in low or "denial" in low:
                out.append("Denial of Service")
    return sorted(set(out))


def ground_truth(scenario: str, threats: List[dict], capec_note: str = "") -> dict:
    gt_threats = []
    for t in threats:
        fw = t.get("frameworks") or {}
        stride_raw = next((v for k, v in fw.items() if k.lower() == "stride"), [])
        attack_text = json.dumps({k: v for k, v in fw.items() if "mitre" in k.lower() or "att" in k.lower()})
        owasp_text = json.dumps({k: v for k, v in fw.items() if "owasp" in k.lower()})
        gt_threats.append({
            "id": t.get("threatID") or t.get("id"),
            "name": t.get("threatName") or t.get("name"),
            "components": [clean_label(c) for c in _as_list(t.get("affectedComponents"))],
            "stride": normalize_stride(_as_list(stride_raw)),
            "attack": sorted(set(ATTACK_ID.findall(attack_text))),
            "owasp": sorted(set(OWASP_ID.findall(owasp_text))),
            "cwe": sorted(set(CWE_ID.findall(json.dumps(t.get("cwe"))))),
        })
    attack = sorted({a.split(".")[0] for t in gt_threats for a in t["attack"]})
    return {
        "case": scenario,
        "source": SOURCE,
        "model": f"tooling/eval/fixtures/acse_eval/{scenario}/model.md",
        "attack": attack,
        "cwe": sorted({c for t in gt_threats for c in t["cwe"]}),
        "owasp": sorted({o for t in gt_threats for o in t["owasp"]}),
        "threats": gt_threats,
    }


def capec_to_cwe(xml_path: Path) -> Dict[str, List[str]]:
    """CAPEC id -> related CWE ids, read from the official CAPEC XML."""
    mapping: Dict[str, List[str]] = {}
    for _, elem in ET.iterparse(xml_path):
        if elem.tag.endswith("}Attack_Pattern") and elem.get("ID"):
            cwes = sorted({f"CWE-{w.get('CWE_ID')}" for w in elem.iter() if w.tag.endswith("}Related_Weakness")})
            if cwes:
                mapping[f"CAPEC-{elem.get('ID')}"] = cwes
            elem.clear()
    return mapping


def import_dataset(data_dir: Path, out_dir: Path, show_unparsed: bool = False) -> List[dict]:
    index: Dict[str, str] = {}
    jsonl = data_dir / "data.jsonl"
    if jsonl.exists():
        for line in jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                index[row.get("name", "")] = row.get("architecture_description") or ""
    report = []
    for scenario_dir in sorted(p for p in data_dir.iterdir() if (p / "diagram.py").exists()):
        name = scenario_dir.name
        source = (scenario_dir / "diagram.py").read_text(encoding="utf-8")
        diagram = read_diagram(source)
        if show_unparsed and diagram.unparsed_lines:
            src_lines = source.splitlines()
            print(f"--- {name}: {diagram.unparsed} unparsed")
            for ln in diagram.unparsed_lines:
                print(f"  {ln}: {src_lines[ln - 1].strip()[:160] if 0 < ln <= len(src_lines) else '?'}")
        threats = json.loads((scenario_dir / "threat-model.json").read_text(encoding="utf-8"))
        if isinstance(threats, dict):
            threats = threats.get("threats") or next((v for v in threats.values() if isinstance(v, list)), [])
        description = index.get(name, "")
        if len(description) > 1500:
            description = description[:1500].rsplit(" ", 1)[0] + " ..."
        target = out_dir / name
        target.mkdir(parents=True, exist_ok=True)
        (target / "model.md").write_text(to_markdown(name, diagram, description), encoding="utf-8")
        truth = ground_truth(name, threats)
        truth["import_notes"] = {"nodes": len(diagram.nodes), "edges": len(diagram.edges),
                                 "unparsed_statements": diagram.unparsed}
        (target / "ground_truth.yaml").write_text(
            yaml.safe_dump(truth, sort_keys=False, allow_unicode=True, width=120), encoding="utf-8")
        report.append({"case": name, **truth["import_notes"], "threats": len(truth["threats"])})
    return report


NOTICE = """# ACSE-Eval derived fixtures

The `ground_truth.yaml` files in this folder keep the threat models of the ACSE-Eval
dataset (Munshi et al., "ACSE-Eval: Can LLMs threat model real-world cloud
infrastructure?", arXiv 2505.11565), and each `model.md` is converted from the
scenario's `diagram.py`. Source: https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval
(dataset card: CC BY-SA 4.0; `data-metadata.json` says MIT). These files are shared
under CC BY-SA 4.0 with attribution to the ACSE-Eval authors. They were generated with
`python -m tooling.eval.acse_eval_import`; regenerate them rather than editing them.
"""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-dir", type=Path, required=True, help="local clone of the ACSE-Eval dataset")
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    parser.add_argument("--show-unparsed", action="store_true",
                        help="print the source lines the reader did not understand")
    parser.add_argument("--capec-xml", type=Path, help="CAPEC XML, to write capec_to_cwe.json next to the cases")
    args = parser.parse_args(argv)
    report = import_dataset(args.data_dir, args.out, args.show_unparsed)
    (args.out / "NOTICE.md").write_text(NOTICE, encoding="utf-8")
    if args.capec_xml:
        (args.out / "capec_to_cwe.json").write_text(
            json.dumps(capec_to_cwe(args.capec_xml), indent=0, sort_keys=True) + "\n", encoding="utf-8")
    empty = [r["case"] for r in report if r["nodes"] == 0 or r["edges"] == 0]
    shaky = [r["case"] for r in report if r["unparsed_statements"]]
    print(f"{len(report)} scenarios written to {args.out}")
    print(f"  without nodes or edges: {len(empty)} {empty[:10]}")
    print(f"  with unparsed statements: {len(shaky)} {shaky[:10]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
