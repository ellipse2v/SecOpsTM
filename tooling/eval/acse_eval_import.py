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

For every scenario it writes ``threatModel_Template/ACSE_Eval/<scenario>/model.md``
(SecOpsTM DSL, with a placeholder BOM per server) and
``tooling/eval/fixtures/acse_eval/<scenario>/ground_truth.yaml`` (ATT&CK ids, STRIDE categories per affected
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

REPO_ROOT = Path(__file__).resolve().parents[2]
MODELS_DEFAULT = REPO_ROOT / "threatModel_Template" / "ACSE_Eval"
TRUTH_DEFAULT = Path(__file__).resolve().parent / "fixtures" / "acse_eval"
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
CREDENTIAL_TYPES = {"secrets_manager", "iam", "identity-provider", "pki", "database"}
IMPLICIT_ENTRY_TYPES = {"cdn", "api-gateway", "load-balancer", "waf"}
IMPLICIT_USER = "Internet User (implicit)"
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
    # ":" would break the DSL's "**Name**: attrs" lines (e.g. "Region: us-west-2").
    text = text.replace("\\n", " ").replace('"', "'").replace(":", " -")
    return re.sub(r"\s+", " ", text).strip()


class _RangeInt(int):
    """An int produced by range()/enumerate(), bound to loop variables as a number."""


@dataclass
class EdgeLabel:
    label: str


class DiagramReader(ast.NodeVisitor):
    """Collect nodes, clusters and edges from a diagrams script without running it.

    Values are tracked as "structures": a node id (int), a list of structures, or an
    Edge label (EdgeLabel). Loop and comprehension variables over ``range`` are ints too,
    kept apart in ``self.ints``.
    """

    def __init__(self) -> None:
        self.diagram = Diagram(title="")
        self.imports: Dict[str, str] = {}  # class name -> module path ("aws.compute")
        self.vars: Dict[str, object] = {}
        self.ints: Dict[str, int] = {}
        self.edge_factories: set = set()  # names of lambdas/functions that return an Edge
        self.cluster_stack: List[str] = []
        self.names_used: Dict[str, int] = {}

    # -- helpers ---------------------------------------------------------
    def _call_name(self, call: ast.Call) -> str:
        f = call.func
        return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""

    def _text(self, expr: ast.AST) -> Optional[str]:
        """Constant text of a label expression: str literal, f-string or "a" + str(b)."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.JoinedStr):
            parts = []
            for v in expr.values:
                if isinstance(v, ast.Constant):
                    parts.append(str(v.value))
                elif isinstance(v, ast.FormattedValue):
                    val = self._int(v.value)
                    if val is not None:
                        parts.append(str(val))
            return "".join(parts)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left, right = self._text(expr.left), self._text(expr.right)
            if left is not None or right is not None:
                return (left or "") + (right or "")
        if isinstance(expr, ast.Call) and self._call_name(expr) == "str" and expr.args:
            val = self._int(expr.args[0])
            return str(val) if val is not None else ""
        return None

    def _int(self, expr: ast.AST) -> Optional[int]:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, int):
            return expr.value
        if isinstance(expr, ast.Name):
            return self.ints.get(expr.id)
        if isinstance(expr, ast.BinOp):
            a, b = self._int(expr.left), self._int(expr.right)
            if a is not None and b is not None:
                if isinstance(expr.op, ast.Add):
                    return a + b
                if isinstance(expr.op, ast.Sub):
                    return a - b
                if isinstance(expr.op, ast.Mult):
                    return a * b
        return None

    def _const_label(self, call: ast.Call, keys=("label", "name", "xlabel")) -> Optional[str]:
        args = list(call.args) + [k.value for k in call.keywords if k.arg in keys]
        for a in args:
            text = self._text(a)
            if text is not None:
                return clean_label(text)
        return None

    def _is_node_class(self, name: str) -> bool:
        return name in self.imports and name not in ("Diagram", "Cluster", "Edge")

    def _new_node(self, call: ast.Call) -> Optional[int]:
        cls = self._call_name(call)
        if not self._is_node_class(cls):
            return None
        label = self._const_label(call, keys=("label",)) or cls
        count = self.names_used.get(label, 0) + 1
        self.names_used[label] = count
        name = label if count == 1 else f"{label} ({count})"
        nid = len(self.diagram.nodes)
        self.diagram.nodes[nid] = Node(name, cls, self.imports[cls], list(self.cluster_stack))
        return nid

    @staticmethod
    def _flat(struct: object) -> List[int]:
        if isinstance(struct, int):
            return [struct]
        if isinstance(struct, list):
            return [i for s in struct for i in DiagramReader._flat(s)]
        return []

    def _iter_values(self, expr: ast.AST) -> Optional[List[object]]:
        """Items a for loop or comprehension iterates over (structures or ints)."""
        if isinstance(expr, ast.Call) and self._call_name(expr) == "range":
            bounds = [self._int(a) for a in expr.args]
            if bounds and all(b is not None for b in bounds):
                return [_RangeInt(i) for i in range(*bounds)]
            return None
        if isinstance(expr, ast.Call) and self._call_name(expr) == "enumerate" and expr.args:
            items = self._iter_values(expr.args[0])
            return None if items is None else [[_RangeInt(i), item] for i, item in enumerate(items)]
        struct = self._struct(expr)
        if isinstance(struct, list):
            return list(struct)
        return None

    def _bind(self, target: ast.AST, value: object) -> bool:
        if isinstance(target, ast.Name):
            if isinstance(value, _RangeInt):
                self.ints[target.id] = int(value)
            else:
                self.vars[target.id] = value
            return True
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, list) and len(value) == len(target.elts):
            return all(self._bind(t, v) for t, v in zip(target.elts, value))
        return False

    def _struct(self, expr: ast.AST) -> Optional[object]:
        """Structure an expression stands for, or None if it is not a node expression."""
        if isinstance(expr, ast.Name):
            return self.vars.get(expr.id)
        if isinstance(expr, ast.NamedExpr):
            value = self._struct(expr.value)
            if value is not None:
                self.vars[expr.target.id] = value
            return value
        if isinstance(expr, ast.Call):
            name = self._call_name(expr)
            if name == "Edge" or name in self.edge_factories:
                return EdgeLabel(self._const_label(expr) or "")
            return self._new_node(expr)
        if isinstance(expr, (ast.List, ast.Tuple)):
            items = []
            for elt in expr.elts:
                got = self._struct(elt)
                if got is None:
                    return None
                items.append(got)
            return items
        if isinstance(expr, ast.ListComp) and len(expr.generators) == 1:
            gen = expr.generators[0]
            values = self._iter_values(gen.iter)
            if values is None or gen.ifs:
                return None
            out = []
            for v in values:
                if not self._bind(gen.target, v):
                    return None
                got = self._struct(expr.elt)
                if got is None:
                    return None
                out.append(got)
            return out
        if isinstance(expr, ast.Subscript):
            base = self._struct(expr.value)
            idx = self._int(expr.slice)
            if isinstance(base, list) and idx is not None and -len(base) <= idx < len(base):
                return base[idx]
            return None
        if isinstance(expr, ast.BinOp):
            return self._chain(expr)
        return None

    def _chain(self, expr: ast.BinOp) -> Optional[object]:
        """Evaluate ``a >> Edge() >> b`` style chains; return the right-most operand."""
        if not isinstance(expr.op, (ast.RShift, ast.LShift, ast.Sub)):
            return None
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
        last: Optional[object] = None
        label = ""
        for i, operand in enumerate(operands):
            struct = self._struct(operand)
            if struct is None:
                return None
            if isinstance(struct, EdgeLabel):
                label = struct.label
                continue
            ids = self._flat(struct)
            if prev is not None:
                op = ops[i - 1]
                for a in prev:
                    for b in ids:
                        src, dst = (b, a) if isinstance(op, ast.LShift) else (a, b)
                        self.diagram.edges.append((src, dst, label))
                label = ""
            prev, last = ids, struct
        return last

    def _returns_edge(self, expr: Optional[ast.AST]) -> bool:
        return isinstance(expr, ast.Call) and (self._call_name(expr) == "Edge"
                                               or self._call_name(expr) in self.edge_factories)

    # -- visitors --------------------------------------------------------
    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = (node.module or "").removeprefix("diagrams").lstrip(".")
        for alias in node.names:
            self.imports[alias.asname or alias.name] = module

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Top-level returns only: a nested Edge factory must not hide the function that
        # holds it (several scenarios build the whole diagram inside a function).
        if any(isinstance(n, ast.Return) and self._returns_edge(n.value) for n in node.body):
            self.edge_factories.add(node.name)
            return
        for stmt in node.body:
            self.visit(stmt)

    def visit_With(self, node: ast.With) -> None:
        pushed = 0
        for item in node.items:
            call = item.context_expr
            if isinstance(call, ast.Call) and self._call_name(call) == "Cluster":
                self.cluster_stack.append(self._const_label(call) or "Cluster")
                pushed += 1
            elif isinstance(call, ast.Call) and self._call_name(call) == "Diagram":
                self.diagram.title = self._const_label(call) or ""
        for stmt in node.body:
            self.visit(stmt)
        for _ in range(pushed):
            self.cluster_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Lambda) and self._returns_edge(node.value.body):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.edge_factories.add(target.id)
            return
        struct = self._struct(node.value)
        if struct is None:
            if self._mentions_nodes(node.value):
                self._skip(node)
            return
        for target in node.targets:
            if not self._bind(target, struct) and isinstance(target, ast.Name):
                self.vars[target.id] = struct

    def visit_Expr(self, node: ast.Expr) -> None:
        if isinstance(node.value, (ast.BinOp, ast.Call, ast.List)):
            if self._struct(node.value) is None and self._mentions_nodes(node.value):
                self._skip(node)

    def visit_For(self, node: ast.For) -> None:
        values = self._iter_values(node.iter)
        if values is None:
            self._skip(node)
            return
        for v in values:
            if not self._bind(node.target, v):
                self._skip(node)
                return
            for stmt in node.body:
                self.visit(stmt)

    def _skip(self, node: ast.AST) -> None:
        self.diagram.unparsed += 1
        self.diagram.unparsed_lines.append(getattr(node, "lineno", 0))

    def _mentions_nodes(self, expr: ast.AST) -> bool:
        for n in ast.walk(expr):
            if isinstance(n, ast.Call) and self._is_node_class(self._call_name(n)):
                return True
            if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.RShift, ast.LShift)):
                return True
        return False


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


IOT_DEVICE_CLASS = re.compile(r"^Iot(Device|Sensor|Thing|Factory|Car|Bicycle|Camera|Actuator|"
                              r"Lightbulb|Thermostat|Utility|Windfarm|House|Desired|Generic|Travel|"
                              r"Medical|Industrial|Coffee|Door|Hardware|Fire|Plc)", re.I)
PEOPLE_LABEL = re.compile(r"\b(end.?users?|users?|clients?|customers?|viewers?|broadcasters?|players?|"
                          r"admins?|administrators?|operators?|developers?|analysts?|employees?|patients?|"
                          r"partners?|visitors?|consumers?)\b", re.I)


def is_actor(node: Node) -> bool:
    if node.cls.lower() in ACTOR_CLASSES and (node.module in ACTOR_MODULES or node.module.startswith("onprem")):
        return True
    # Field devices drawn with AWS IoT "thing" icons are outside the cloud: sensors, vehicles...
    if (node.module == "aws.iot" and IOT_DEVICE_CLASS.search(node.cls)) or \
            (node.module.startswith("generic") and node.cls.lower().startswith("iot")):
        return True
    # Generic icons (Virtualbox, Custom, Mobile...) labelled as people, e.g. "End Users (Laptops)",
    # and people drawn with an IAM icon ("Admin Users"), but not "Users Table" or "User Pool".
    generic = not node.module.startswith("aws.") or node.module == "aws.general"
    iam_icon = node.module == "aws.security" and node.cls.lower().startswith(("iam", "identityandaccess"))
    return (generic or iam_icon) and bool(PEOPLE_LABEL.search(node.name))


def boundary_of(node: Node, actor: bool) -> str:
    if node.clusters:
        return clean_label(node.clusters[-1])
    return "Internet" if actor else "AWS Cloud"


def boundary_trusted(name: str, members: List[Node]) -> bool:
    if name == "Internet" or UNTRUSTED_CLUSTER.search(name):
        return False
    return not all(is_actor(n) for n in members)


def dataset_commit(data_dir: Path) -> str:
    """Commit of a git clone of the dataset, or "" when it is not a clone."""
    head = data_dir / ".git" / "HEAD"
    try:
        ref = head.read_text(encoding="utf-8").strip()
        if ref.startswith("ref: "):
            ref_path = data_dir / ".git" / ref[5:]
            if ref_path.exists():
                return ref_path.read_text(encoding="utf-8").strip()[:12]
            packed = (data_dir / ".git" / "packed-refs").read_text(encoding="utf-8")
            return next((l.split()[0][:12] for l in packed.splitlines() if l.endswith(ref[5:])), "")
        return ref[:12]
    except OSError:
        return ""


def source_comment(scenario: str, commit: str = "") -> str:
    at = f" at commit {commit}" if commit else ""
    return (
        "<!--\n"
        "Sources:\n"
        "- Paper: S. Munshi, S. Pathak, S. Ghatode, T. Priyadarshini, D. Chandramouleeswaran, A. Rana,\n"
        "  \"ACSE-Eval: Can LLMs threat model real-world cloud infrastructure?\", arXiv 2505.11565 (May 2025),\n"
        "  https://arxiv.org/abs/2505.11565\n"
        f"- Dataset: https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval{at},\n"
        f"  folder {scenario}/ (diagram.py for this model, threat-model.json for ground_truth.yaml)\n"
        "- License of the dataset: CC BY-SA 4.0 (dataset card; data-metadata.json says MIT)\n"
        "- Generated by python -m tooling.eval.acse_eval_import, which reads diagram.py without\n"
        "  running it. Server types, boundary trust, protocols and, when the diagram has no user,\n"
        "  an implicit Internet user are inferred by the importer,\n"
        "  not taken from the dataset. Regenerate rather than edit.\n"
        "-->\n\n"
    )


def to_markdown(scenario: str, diagram: Diagram, description: str = "", commit: str = "") -> str:
    nodes = diagram.nodes
    actors = {i for i, n in nodes.items() if is_actor(n)}
    boundaries: Dict[str, List[Node]] = {}
    for i, n in nodes.items():
        boundaries.setdefault(boundary_of(n, i in actors), []).append(n)
    from_actor = {dst for src, dst, _ in diagram.edges if src in actors}
    # A diagram without any user still serves someone: add one Internet user that reaches
    # the internet-facing front doors (CDN, API gateway, load balancer, WAF), so the model
    # has an untrusted zone and attack paths have an entry point. Marked as inferred.
    implicit_entries: List[str] = []
    if not actors:
        implicit_entries = [n.name for n in nodes.values() if node_type(n) in IMPLICIT_ENTRY_TYPES]
        if implicit_entries:
            boundaries.setdefault("Internet", [])

    title = diagram.title or scenario
    lines = [source_comment(scenario, commit) + f"# Threat Model: {title}", "", "## Description",
             (description or f"ACSE-Eval scenario '{scenario}', converted from its diagram.py.").strip(),
             "", "## Boundaries"]
    for name, members in boundaries.items():
        trusted = boundary_trusted(name, members)
        lines.append(f"- **{name}**: isTrusted={trusted}")
    lines += ["", "## Actors"]
    for i in sorted(actors):
        n = nodes[i]
        lines.append(f'- **{n.name}**: boundary="{boundary_of(n, True)}"')
    if implicit_entries:
        lines.append(f'- **{IMPLICIT_USER}**: boundary="Internet", '
                     'description="Not in diagram.py: added by the importer as the users of the front doors"')
        from_actor |= {i for i, n in nodes.items() if n.name in implicit_entries}
    lines += ["", "## Servers"]
    for i, n in nodes.items():
        if i in actors:
            continue
        stype = node_type(n)
        attrs = [f'boundary="{boundary_of(n, False)}"', f'type="{stype}"',
                 f'description="{n.module or "custom"} {n.cls}"']
        if i in from_actor or (stype in EXPOSED_TYPES and not boundary_trusted(boundary_of(n, False), [n])):
            attrs.append("internet_facing=True")
        if stype in CREDENTIAL_TYPES:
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
    for entry in implicit_entries:
        lines.append(f'- **{IMPLICIT_USER} to {entry}**: from="{IMPLICIT_USER}", to="{entry}", protocol="HTTPS"')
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
        "model": f"threatModel_Template/ACSE_Eval/{scenario}/model.md",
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


def write_bom(model_dir: Path, diagram: Diagram, scenario: str) -> None:
    """One placeholder BOM per server, as `secopstm validate` expects for every template."""
    from threat_analysis.validate import _normalize_bom_key

    bom = model_dir / "BOM"
    bom.mkdir(parents=True, exist_ok=True)
    for n in diagram.nodes.values():
        if is_actor(n):
            continue
        service = f"{n.module} {n.cls}".strip()
        doc = (f"# BOM: {n.name}\n"
               f"# Source: ACSE-Eval scenario {scenario}, diagram.py (arXiv 2505.11565,\n"
               f"# https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval). Placeholder written by\n"
               f"# tooling.eval.acse_eval_import: the dataset gives no versions or CVEs.\n"
               + yaml.safe_dump({"asset": n.name, "software_version": service, "known_cves": [],
                                 "credentials_stored": node_type(n) in CREDENTIAL_TYPES,
                                 "notes": f"diagrams class {service}; no inventory in the dataset."},
                                sort_keys=False, allow_unicode=True))
        (bom / f"{_normalize_bom_key(n.name)}.yaml").write_text(doc, encoding="utf-8")


def import_dataset(data_dir: Path, model_root: Path, truth_root: Optional[Path] = None,
                   show_unparsed: bool = False) -> List[dict]:
    truth_root = truth_root or model_root
    index: Dict[str, str] = {}
    jsonl = data_dir / "data.jsonl"
    if jsonl.exists():
        for line in jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                text = str(row.get("architecture_description") or "")
                # Some rows hold a file path (e.g. "app-runner/diagram.py") instead of prose.
                index[row.get("name", "")] = "" if text.strip().endswith(".py") or " " not in text.strip() else text
    report = []
    commit = dataset_commit(data_dir)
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
        model_dir = model_root / name
        model_dir.mkdir(parents=True, exist_ok=True)
        (model_dir / "model.md").write_text(to_markdown(name, diagram, description, commit), encoding="utf-8")
        write_bom(model_dir, diagram, name)
        target = truth_root / name
        target.mkdir(parents=True, exist_ok=True)
        truth = ground_truth(name, threats)
        try:
            truth["model"] = (model_dir / "model.md").resolve().relative_to(REPO_ROOT).as_posix()
        except ValueError:
            truth["model"] = str((model_dir / "model.md").resolve())
        if commit:
            truth["source"] = f"{SOURCE}, commit {commit}, folder {name}/threat-model.json"
        truth["import_notes"] = {"nodes": len(diagram.nodes), "edges": len(diagram.edges),
                                 "unparsed_statements": diagram.unparsed}
        header = ("# Expert threat model of ACSE-Eval scenario " + name + ", converted by tooling.eval.acse_eval_import.\n"
                  "# Paper: Munshi et al., arXiv 2505.11565, https://arxiv.org/abs/2505.11565\n"
                  "# Dataset: https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval (CC BY-SA 4.0)\n")
        (target / "ground_truth.yaml").write_text(
            header + yaml.safe_dump(truth, sort_keys=False, allow_unicode=True, width=120), encoding="utf-8")
        report.append({"case": name, **truth["import_notes"], "threats": len(truth["threats"])})
    return report


NOTICE = """# ACSE-Eval derived files

The models in threatModel_Template/ACSE_Eval/<scenario>/ (model.md and BOM/) are
converted from each scenario's `diagram.py`, and the `ground_truth.yaml` files in
tooling/eval/fixtures/acse_eval/<scenario>/ keep its expert `threat-model.json`. Both
come from the ACSE-Eval dataset (Munshi et al., "ACSE-Eval: Can LLMs threat model
real-world cloud infrastructure?", arXiv 2505.11565). Source: https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval
(dataset card: CC BY-SA 4.0; `data-metadata.json` says MIT). These files are shared
under CC BY-SA 4.0 with attribution to the ACSE-Eval authors. They were generated with
`python -m tooling.eval.acse_eval_import`; regenerate them rather than editing them.
"""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-dir", type=Path, required=True, help="local clone of the ACSE-Eval dataset")
    parser.add_argument("--models", type=Path, default=MODELS_DEFAULT, help="where the models go")
    parser.add_argument("--truth", type=Path, default=TRUTH_DEFAULT, help="where the ground truth goes")
    parser.add_argument("--show-unparsed", action="store_true",
                        help="print the source lines the reader did not understand")
    parser.add_argument("--capec-xml", type=Path, help="CAPEC XML, to write capec_to_cwe.json next to the cases")
    args = parser.parse_args(argv)
    report = import_dataset(args.data_dir, args.models, args.truth, args.show_unparsed)
    for folder in (args.models, args.truth):
        (folder / "NOTICE.md").write_text(NOTICE, encoding="utf-8")
    if args.capec_xml:
        (args.truth / "capec_to_cwe.json").write_text(
            json.dumps(capec_to_cwe(args.capec_xml), indent=0, sort_keys=True) + "\n", encoding="utf-8")
    empty = [r["case"] for r in report if r["nodes"] == 0 or r["edges"] == 0]
    shaky = [r["case"] for r in report if r["unparsed_statements"]]
    print(f"{len(report)} scenarios: models in {args.models}, ground truth in {args.truth}")
    print(f"  without nodes or edges: {len(empty)} {empty[:10]}")
    print(f"  with unparsed statements: {len(shaky)} {shaky[:10]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
