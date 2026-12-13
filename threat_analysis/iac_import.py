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


"""Generate a SecOpsTM system model (model.md) from Terraform.

Usage (via CLI)::

    terraform plan -out tfplan && terraform show -json tfplan > plan.json
    secopstm import terraform plan.json -o model.md

Accepted inputs:

- the JSON of a plan (``terraform show -json tfplan``): the planned values,
  completed with the references of the configuration for the values only
  known after apply (a subnet id, for instance);
- the JSON of a state (``terraform show -json``);
- a ``terraform.tfstate`` file;
- a ``.tf`` file or a directory of them (parsed by the Terraform plugin).

With ``-o``, a ``BOM/`` folder with one YAML per server is written next to
the model (``--no-bom`` to skip it), so that ``secopstm validate`` passes.

The output holds the system model only: boundaries, actors, servers and
dataflows. Each server carries ``iac="<address>"`` so that ``secopstm drift``
can still match it after the analyst renames it.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from threat_analysis.iac_plugins.terraform_plugin import (
    TerraformPlugin,
    _parse_tfstate,
    flatten_attributes,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Terraform JSON (plan / state) parsing
# ---------------------------------------------------------------------------

def _walk_modules(module: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    """Yield every resource of *module* and of its child modules."""
    for res in module.get("resources", []) or []:
        yield res
    for child in module.get("child_modules", []) or []:
        yield from _walk_modules(child)


def _walk_configuration(module: Dict[str, Any], prefix: str = "") -> Iterable[tuple]:
    """Yield ``(address, configuration resource)`` for a configuration tree."""
    for res in module.get("resources", []) or []:
        yield prefix + res.get("address", f"{res.get('type')}.{res.get('name')}"), res
    for call_name, call in (module.get("module_calls", {}) or {}).items():
        yield from _walk_configuration(call.get("module", {}) or {}, f"{prefix}module.{call_name}.")


def _strip_index(address: str) -> str:
    """``aws_instance.web[0]`` → ``aws_instance.web``."""
    return address.split("[", 1)[0]


def _config_references(document: Dict[str, Any]) -> Dict[str, Dict[str, List[str]]]:
    """Return ``{address: {attribute: [resource refs]}}`` from a plan's configuration.

    Only references to other resources are kept (``aws_subnet.app``), not
    variables, locals or module outputs.
    """
    root = (document.get("configuration") or {}).get("root_module") or {}
    refs: Dict[str, Dict[str, List[str]]] = {}
    for address, res in _walk_configuration(root):
        for attr, expr in (res.get("expressions") or {}).items():
            if not isinstance(expr, dict):
                continue
            targets: List[str] = []
            for ref in expr.get("references", []) or []:
                parts = str(ref).split(".")
                if len(parts) >= 2 and "_" in parts[0] and parts[0] not in ("data",):
                    target = _strip_index(f"{parts[0]}.{parts[1]}")
                    if target not in targets:
                        targets.append(target)
            if targets:
                refs.setdefault(address, {})[attr] = targets
    return refs


def parse_terraform_json(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return the managed resources of a Terraform plan or state JSON document.

    Each resource is ``{"resource_type", "name", "address", "attributes"}``,
    the shape the Terraform plugin renders.
    """
    if "planned_values" in document:
        root = (document.get("planned_values") or {}).get("root_module") or {}
    elif "values" in document:
        root = (document.get("values") or {}).get("root_module") or {}
    else:
        raise ValueError(
            "not a Terraform plan or state JSON (no planned_values or values): "
            "produce it with `terraform show -json`"
        )

    raw = [r for r in _walk_modules(root) if r.get("mode", "managed") == "managed"]
    config_refs = _config_references(document)

    # Real ids and ARNs (state, or values known at plan time) → resource key,
    # so that subnet_id = "subnet-0abc" points at aws_subnet.app.
    id_to_key: Dict[str, str] = {}
    for res in raw:
        key = f"{res.get('type')}.{res.get('name')}"
        values = res.get("values") or {}
        for id_attr in ("id", "arn", "self_link"):
            val = values.get(id_attr)
            if isinstance(val, str) and val:
                id_to_key.setdefault(val, key)

    resources: List[Dict[str, Any]] = []
    for res in raw:
        rtype = res.get("type", "")
        name = res.get("name", "unknown")
        index = res.get("index")
        if index is not None:
            name = f"{name}_{index}"
        address = res.get("address") or f"{rtype}.{name}"
        attrs = flatten_attributes(res.get("values") or {})

        for attr, val in list(attrs.items()):
            if isinstance(val, str) and val in id_to_key:
                attrs[attr] = id_to_key[val]
            elif isinstance(val, list):
                attrs[attr] = [id_to_key.get(v, v) for v in val]

        # Values unknown until apply are absent from the plan: take the
        # resource references written in the configuration instead.
        module_prefix = address[: address.rfind(f"{rtype}.")] if f"{rtype}." in address else ""
        conf_address = module_prefix + f"{rtype}.{res.get('name')}"
        for attr, targets in config_refs.get(conf_address, {}).items():
            current = attrs.get(attr)
            if not current or current in ("", "null"):
                attrs[attr] = targets if len(targets) > 1 or attr.endswith("s") else targets[0]

        resources.append(
            {"resource_type": rtype, "name": name, "address": address, "attributes": attrs}
        )
    logger.info("Terraform JSON: %d managed resources", len(resources))
    return resources


def load_terraform_resources(path: str) -> List[Dict[str, Any]]:
    """Load the resources of any accepted Terraform input (see module doc)."""
    p = Path(path)
    if not p.exists():
        raise ValueError(f"Terraform input does not exist: {path}")
    if p.is_file() and p.suffix == ".json":
        try:
            document = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read {path}: {exc}") from exc
        if not isinstance(document, dict):
            raise ValueError(f"{path}: expected a JSON object")
        return parse_terraform_json(document)
    if p.is_file() and p.suffix == ".tfstate":
        return _parse_tfstate(p)
    return TerraformPlugin().parse_iac_config(str(p))["resources"]


def generate_model_from_terraform(path: str, title: Optional[str] = None) -> str:
    """Return a complete model.md (title + system model) for a Terraform input."""
    resources = load_terraform_resources(path)
    body = TerraformPlugin().generate_threat_model_components(
        {"resources": resources}, include_iac_address=True
    )
    if not body.strip():
        raise ValueError(
            f"no supported Terraform resource found in {path} "
            "(compute, databases, storage, load balancers, networks, IAM)"
        )
    title = title or Path(path).resolve().stem.replace("_", " ").replace("-", " ").title()
    return f"# System Model: {title}\n\n{body.rstrip()}\n"


# ---------------------------------------------------------------------------
# CLI: secopstm import terraform <path>
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secopstm import",
        description="Generate a SecOpsTM model.md from infrastructure as code.",
    )
    parser.add_argument("source", choices=["terraform"], help="IaC format.")
    parser.add_argument(
        "path",
        help="Plan or state JSON (terraform show -json), terraform.tfstate, "
             "a .tf file or a Terraform directory.",
    )
    parser.add_argument("-o", "--output", help="model.md to write (default: standard output).")
    parser.add_argument("--title", help="Model title (default: from the input name).")
    parser.add_argument("--no-bom", action="store_true",
                        help="Do not write the BOM/ folder (one YAML per server) next to the output.")
    parser.add_argument("--force", action="store_true", help="Overwrite an existing output file.")
    args = parser.parse_args(argv)

    try:
        model = generate_model_from_terraform(args.path, title=args.title)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not args.output:
        sys.stdout.write(model)
        return 0

    out = Path(args.output)
    if out.exists() and not args.force:
        print(f"Error: {out} exists; pass --force to overwrite it.", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(model, encoding="utf-8")
    print(f"Model written to {out}", file=sys.stderr)
    if not args.no_bom:
        written = TerraformPlugin().generate_bom_files(
            {"resources": load_terraform_resources(args.path)}, str(out.parent)
        )
        print(f"{len(written)} BOM file(s) written to {out.parent / 'BOM'}", file=sys.stderr)
    print("Review boundaries, data and dataflows, then run: secopstm validate "
          f"--model-dir {out.parent}", file=sys.stderr)
    return 0
