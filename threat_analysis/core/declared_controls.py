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


"""Mark the threats that a control declared in the model covers.

A model can say that a server has a WAF or enforces MFA, or that a flow is encrypted.
Before, the threat list ignored it: "waf=True" on a web server left its injection
threats as they were, with nothing to tell the reader that the model already answers
them. This module reads config/declared_controls.yaml and adds to each covered threat
a ``declared_controls`` list of labels ("WAF", "MFA"...). The threat is kept: the model
states the control, nobody checked it. The CI gate still counts it.
"""

import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

_CONFIG = Path(__file__).resolve().parent.parent / "config" / "declared_controls.yaml"
# Nodes that sit in front of a server: their WAF protects what they forward to.
_FRONT_TYPES = frozenset({"load-balancer", "firewall", "ingress", "api-gateway", "cdn", "reverse-proxy"})


@lru_cache(maxsize=1)
def load_controls() -> Dict[str, Dict[str, Any]]:
    """The controls of config/declared_controls.yaml, patterns compiled."""
    try:
        with open(_CONFIG, encoding="utf-8") as fh:
            raw = (yaml.safe_load(fh) or {}).get("controls", {}) or {}
    except (OSError, yaml.YAMLError) as exc:
        logging.warning("declared controls not loaded (%s): %s", _CONFIG, exc)
        return {}
    controls = {}
    for name, spec in raw.items():
        controls[name] = {
            "label": spec.get("label", name),
            "applies_to": spec.get("applies_to", "server"),
            "when": spec.get("when", {}) or {},
            "techniques": [str(t).upper() for t in spec.get("techniques", []) or []],
            "patterns": [re.compile(p, re.IGNORECASE) for p in spec.get("patterns", []) or []],
        }
    return controls


def _norm(value: Any) -> Any:
    if hasattr(value, "name") and not isinstance(value, (str, dict)):
        value = value.name
    if isinstance(value, str):
        low = value.strip().lower().replace("_", "-")
        if low in ("true", "false"):
            return low == "true"
        return low
    return value


def _attr(element: Any, key: str) -> Any:
    if isinstance(element, dict):
        found = element.get(key)
        if found is None and element.get("object") is not None:
            found = getattr(element["object"], key, None)
        return found
    return getattr(element, key, None)


def _condition_holds(element: Any, when: Dict[str, Any]) -> bool:
    """Every attribute of ``when`` is declared on the element with a matching value."""
    for key, expected in when.items():
        value = _attr(element, key)
        if value is None or value == "":
            return False
        value = _norm(value)
        if isinstance(expected, dict) and "not" in expected:
            if value in {_norm(v) for v in expected["not"]}:
                return False
        elif isinstance(expected, list):
            if value not in {_norm(v) for v in expected}:
                return False
        elif value != _norm(expected):
            return False
    return True


def _technique_ids(threat: Dict) -> List[str]:
    ids = []
    for tech in threat.get("mitre_techniques") or []:
        tid = tech.get("id") if isinstance(tech, dict) else tech
        if tid:
            ids.append(str(tid).upper())
    return ids


def _covers(control: Dict[str, Any], threat: Dict) -> bool:
    for tid in _technique_ids(threat):
        if any(tid == t or tid.startswith(t + ".") for t in control["techniques"]):
            return True
    description = str(threat.get("description") or "")
    return any(p.search(description) for p in control["patterns"])


class DeclaredControls:
    """Which controls each server and dataflow of a model declares."""

    def __init__(self, threat_model: Any, controls: Optional[Dict[str, Dict[str, Any]]] = None):
        self.controls = load_controls() if controls is None else controls
        self._servers = {
            str(p.get("name", "")).strip().lower(): p
            for p in getattr(threat_model, "servers", []) or []
            if isinstance(p, dict)
        }
        self._props_by_object = {
            id(p["object"]): p for p in getattr(threat_model, "servers", []) or []
            if isinstance(p, dict) and p.get("object") is not None
        }
        self._flows_by_pair: Dict[str, List[Any]] = {}
        self._flows_into: Dict[int, List[Any]] = {}
        for flow in getattr(threat_model, "dataflows", []) or []:
            src = getattr(getattr(flow, "source", None), "name", "")
            dst = getattr(getattr(flow, "sink", None), "name", "")
            self._flows_by_pair.setdefault(f"{src} → {dst}".lower(), []).append(flow)
            self._flows_by_pair.setdefault(str(getattr(flow, "name", "")).lower(), []).append(flow)
            sink = getattr(flow, "sink", None)
            if sink is not None:
                self._flows_into.setdefault(id(sink), []).append(flow)

    def _waf_in_front(self, server: Dict) -> bool:
        """Every flow into the server comes from a WAF, or a front node declaring waf=True."""
        flows = self._flows_into.get(id(server.get("object")), [])
        if not flows:
            return False
        for flow in flows:
            front = self._props_by_object.get(id(getattr(flow, "source", None)))
            if front is None:
                return False
            front_type = _norm(front.get("type") or "")
            if front_type == "waf":
                continue
            if front_type in _FRONT_TYPES and _norm(front.get("waf")) is True:
                continue
            return False
        return True

    def present(self, target: str) -> List[str]:
        """Names of the controls the target (a server name, or "A → B" for a flow) declares."""
        key = str(target or "").strip().lower()
        found = []
        server = self._servers.get(key)
        flows = self._flows_by_pair.get(key, [])
        for name, control in self.controls.items():
            if control["applies_to"] == "server" and server is not None:
                if _condition_holds(server, control["when"]) or (name == "waf" and self._waf_in_front(server)):
                    found.append(name)
            elif control["applies_to"] == "dataflow" and flows:
                # Several flows between the same two elements: all must declare it.
                if all(_condition_holds(f, control["when"]) for f in flows):
                    found.append(name)
        return found

    def mark(self, threats: Iterable[Dict]) -> int:
        """Adds ``declared_controls`` (labels) to each covered threat; returns how many."""
        marked = 0
        cache: Dict[str, List[str]] = {}
        for threat in threats:
            target = str(threat.get("target") or "")
            if target not in cache:
                cache[target] = self.present(target)
            labels = [
                self.controls[name]["label"] for name in cache[target]
                if _covers(self.controls[name], threat)
            ]
            if labels:
                threat["declared_controls"] = labels
                marked += 1
        return marked
