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


"""Detect drift between a committed model.md and the Terraform it describes.

Usage (via CLI)::

    secopstm drift --model threat_model.md --terraform plan.json [--sarif drift.sarif]

The Terraform side is regenerated with :mod:`threat_analysis.iac_import`, then
compared server by server with the declared model. A model server matches a
Terraform resource by its ``iac="<address>"`` property when it has one,
otherwise by name (case, spaces and punctuation ignored).

Findings:

=================  =======  ====================================================
Rule               Level    Meaning
=================  =======  ====================================================
DRIFT001           warning  Terraform deploys a component the model does not declare
DRIFT002           warning  The model names (iac=) a resource Terraform no longer has
DRIFT003           error    Terraform exposes a component to the internet, the model does not
DRIFT004           warning  Terraform stores credentials on a component, the model does not
DRIFT005           note     Terraform connects two declared components, the model has no dataflow
=================  =======  ====================================================

Exit code: 0 no drift at or above ``--fail-on``, 1 drift, 2 input error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from threat_analysis.iac_import import generate_model_from_terraform
from threat_analysis.validate import ParsedModel, _parse_model_md

try:
    from threat_analysis import __version__ as _SECOPSTM_VERSION
except Exception:  # pragma: no cover
    _SECOPSTM_VERSION = "unknown"

_LEVEL_RANK = {"note": 1, "warning": 2, "error": 3}

RULES: Dict[str, Tuple[str, str, str]] = {
    "DRIFT001": ("UndeclaredComponent", "warning",
                 "Terraform deploys a component the model does not declare."),
    "DRIFT002": ("StaleComponent", "warning",
                 "The model refers to a Terraform resource that no longer exists."),
    "DRIFT003": ("UndeclaredExposure", "error",
                 "Terraform exposes a component to the internet; the model says it is not exposed."),
    "DRIFT004": ("UndeclaredCredentials", "warning",
                 "Terraform stores credentials on a component; the model does not say so."),
    "DRIFT005": ("UndeclaredDataflow", "note",
                 "Terraform connects two declared components; the model has no dataflow between them."),
}


@dataclass
class DriftFinding:
    rule_id: str
    component: str
    message: str
    iac_address: str = ""

    @property
    def level(self) -> str:
        return RULES[self.rule_id][1]


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _truthy(value: Any) -> bool:
    return value is True or str(value).strip().lower() == "true"


def _declared_exposed(model: ParsedModel, props: Dict[str, Any]) -> bool:
    """A server is declared exposed if internet_facing=true or it sits in an untrusted boundary."""
    if _truthy(props.get("internet_facing")):
        return True
    boundary = model.boundaries.get(str(props.get("boundary", "")))
    return boundary is not None and "isTrusted" in boundary and not _truthy(boundary["isTrusted"])


def _address_matches(declared: str, address: str) -> bool:
    """``aws_instance.web`` matches ``module.app.aws_instance.web`` and itself."""
    declared, address = declared.strip(), address.strip()
    return declared == address or address.endswith("." + declared)


def _match_servers(
    model: ParsedModel, iac: ParsedModel
) -> Tuple[Dict[str, str], List[str], List[str]]:
    """Return ``(iac name → model name, unmatched iac names, stale model names)``."""
    matches: Dict[str, str] = {}
    taken: set = set()

    for iac_name, iac_props in iac.servers.items():
        address = str(iac_props.get("iac", ""))
        for m_name, m_props in model.servers.items():
            if m_name not in taken and m_props.get("iac") and _address_matches(str(m_props["iac"]), address):
                matches[iac_name] = m_name
                taken.add(m_name)
                break

    by_norm = {_norm(n): n for n, p in model.servers.items() if n not in taken and not p.get("iac")}
    for iac_name in iac.servers:
        if iac_name in matches:
            continue
        m_name = by_norm.pop(_norm(iac_name), None)
        if m_name:
            matches[iac_name] = m_name
            taken.add(m_name)

    unmatched = [n for n in iac.servers if n not in matches]
    stale = [n for n, p in model.servers.items() if p.get("iac") and n not in taken]
    return matches, unmatched, stale


def detect_drift(model_text: str, iac_model_text: str) -> List[DriftFinding]:
    """Compare a declared model with the model regenerated from Terraform."""
    model = _parse_model_md(model_text)
    iac = _parse_model_md(iac_model_text)
    matches, unmatched, stale = _match_servers(model, iac)
    findings: List[DriftFinding] = []

    for iac_name in unmatched:
        props = iac.servers[iac_name]
        findings.append(DriftFinding(
            "DRIFT001", iac_name,
            f"Terraform resource {props.get('iac', '')} ({props.get('type', 'server')}) is not in the model. "
            f"Add a server for it, or set iac=\"{props.get('iac', '')}\" on the server that stands for it.",
            str(props.get("iac", "")),
        ))

    for m_name in stale:
        findings.append(DriftFinding(
            "DRIFT002", m_name,
            f"Server '{m_name}' refers to {model.servers[m_name]['iac']}, which Terraform no longer defines.",
            str(model.servers[m_name]["iac"]),
        ))

    for iac_name, m_name in matches.items():
        iac_props, m_props = iac.servers[iac_name], model.servers[m_name]
        address = str(iac_props.get("iac", ""))
        if _truthy(iac_props.get("internet_facing")) and not _declared_exposed(model, m_props):
            findings.append(DriftFinding(
                "DRIFT003", m_name,
                f"Terraform makes {address} reachable from the internet (public IP or publicly_accessible), "
                f"but server '{m_name}' is neither internet_facing=true nor in an untrusted boundary.",
                address,
            ))
        if _truthy(iac_props.get("credentials_stored")) and not _truthy(m_props.get("credentials_stored")):
            findings.append(DriftFinding(
                "DRIFT004", m_name,
                f"Terraform gives {address} an IAM profile or secret environment variables, "
                f"but server '{m_name}' is not credentials_stored=true.",
                address,
            ))

    declared_pairs = set()
    for df in model.dataflows.values():
        src, dst = str(df.get("from", "")), str(df.get("to", ""))
        declared_pairs.add((src, dst))
        declared_pairs.add((dst, src))
    for df in iac.dataflows.values():
        src, dst = matches.get(str(df.get("from", ""))), matches.get(str(df.get("to", "")))
        if src and dst and (src, dst) not in declared_pairs:
            findings.append(DriftFinding(
                "DRIFT005", src,
                f"Terraform connects '{src}' to '{dst}' (resource reference), but the model has no dataflow between them.",
            ))
            declared_pairs.update({(src, dst), (dst, src)})

    return findings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _line_of(model_text: str, component: str) -> int:
    pattern = re.compile(r"^\s*-\s*\*\*" + re.escape(component) + r"\*\*\s*:", re.MULTILINE)
    m = pattern.search(model_text)
    return model_text.count("\n", 0, m.start()) + 1 if m else 1


def drift_to_sarif(findings: List[DriftFinding], model_path: str, model_text: str) -> Dict[str, Any]:
    """Return a SARIF 2.1.0 log of the findings, anchored on the model file."""
    uri = model_path.replace("\\", "/").lstrip("/")
    used = sorted({f.rule_id for f in findings})
    rules = [
        {
            "id": rid,
            "name": RULES[rid][0],
            "shortDescription": {"text": RULES[rid][2]},
            "helpUri": "https://github.com/ellipse2v/SecOpsTM",
            "defaultConfiguration": {"level": RULES[rid][1]},
            "properties": {"tags": ["security", "drift", "terraform"]},
        }
        for rid in used
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": f.level,
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": _line_of(model_text, f.component)},
                },
                "logicalLocations": [{"name": f.component, "kind": "module"}],
            }],
            "properties": {"iac_address": f.iac_address},
        }
        for f in findings
    ]
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SecOpsTM drift",
                "informationUri": "https://github.com/ellipse2v/SecOpsTM",
                "version": _SECOPSTM_VERSION,
                "rules": rules,
            }},
            "results": results,
        }],
    }


def format_report(findings: List[DriftFinding]) -> str:
    if not findings:
        return "No drift: the model matches the Terraform configuration."
    lines = [f"{len(findings)} drift finding(s) between the model and Terraform:"]
    for f in sorted(findings, key=lambda x: (-_LEVEL_RANK[x.level], x.rule_id, x.component)):
        lines.append(f"  [{f.level.upper()}] {f.rule_id} {f.component}: {f.message}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI: secopstm drift
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secopstm drift",
        description="Compare a committed model.md with the Terraform it describes.",
    )
    parser.add_argument("--model", required=True, help="Committed model.md.")
    parser.add_argument(
        "--terraform", required=True,
        help="Plan or state JSON (terraform show -json), terraform.tfstate, a .tf file or a directory.",
    )
    parser.add_argument("--sarif", help="Also write the findings as SARIF 2.1.0 to this file.")
    parser.add_argument("--json", dest="json_out", help="Also write the findings as JSON to this file.")
    parser.add_argument(
        "--fail-on", choices=["error", "warning", "note", "none"], default="warning",
        help="Exit 1 when a finding reaches this level (default: warning).",
    )
    args = parser.parse_args(argv)

    try:
        model_text = Path(args.model).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"Error: cannot read model {args.model}: {exc}", file=sys.stderr)
        return 2
    try:
        iac_text = generate_model_from_terraform(args.terraform)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    findings = detect_drift(model_text, iac_text)
    print(format_report(findings))

    if args.sarif:
        Path(args.sarif).write_text(
            json.dumps(drift_to_sarif(findings, args.model, model_text), indent=2), encoding="utf-8"
        )
    if args.json_out:
        Path(args.json_out).write_text(json.dumps([
            {"rule": f.rule_id, "level": f.level, "component": f.component,
             "iac_address": f.iac_address, "message": f.message}
            for f in findings
        ], indent=2), encoding="utf-8")

    if args.fail_on == "none":
        return 0
    threshold = _LEVEL_RANK[args.fail_on]
    return 1 if any(_LEVEL_RANK[f.level] >= threshold for f in findings) else 0
