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

"""Attack Flow Builder (.afb) file format, as of CTID Attack Flow v4.0.

Shared by AttackFlowGenerator (STRIDE paths) and AttackFlowBuilder (GDAF
scenarios). The templates below mirror the Builder's own definitions in
src/attack_flow_builder/src/assets/configuration/AttackFlowTemplates/
(AttackFlow.ts, AttackFlowObjects.ts, AnchorFormat.ts) of
https://github.com/center-for-threat-informed-defense/attack-flow, so the
Builder opens the files without losing anchors, lines or properties:

* blocks list their properties in the template order, unset ones as null;
* each block carries exactly the anchors of its template, with the template's
  anchor type (vertical anchors at 60-120 and 240-300 degrees);
* a condition has no 240/270/300 anchors but ``branch:True`` / ``branch:False``;
* an action's ``ttp`` holds the ATT&CK tactic ID (TA0001), not its slug;
* v4 adds ``mitigation``, ``detection`` and ``countermeasure`` (D3FEND) blocks,
  linked from the action they counter (action -> countermeasure).
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_ID = "attack_flow_v2"   # file schema id, unchanged in Builder v3 and v4
THEME = "dark_theme"
ATTACK_FLOW_VERSION = "4.0"

_VERTICAL = {"60", "90", "120", "240", "270", "300"}
STANDARD_ANCHORS: Dict[str, str] = {
    str(a): ("vertical_anchor" if str(a) in _VERTICAL else "horizontal_anchor")
    for a in range(0, 360, 30)
}
CONDITION_ANCHORS: Dict[str, str] = {
    "0": "horizontal_anchor", "30": "horizontal_anchor", "60": "vertical_anchor",
    "90": "vertical_anchor", "120": "vertical_anchor", "150": "horizontal_anchor",
    "180": "horizontal_anchor", "210": "horizontal_anchor", "330": "horizontal_anchor",
    "branch:True": "vertical_anchor", "branch:False": "vertical_anchor",
}

# Property order of each block template (AttackFlowObjects.ts).
BLOCK_PROPERTIES: Dict[str, Tuple[str, ...]] = {
    "action": ("name", "ttp", "description", "confidence", "execution_start", "execution_end", "tags"),
    "mitigation": ("name", "mitigation_id", "description", "system", "tags"),
    "detection": ("name", "detection_id", "description", "system", "log_sources", "tags"),
    "countermeasure": ("countermeasure_id", "name", "description", "tags"),
    "asset": ("name", "description", "tags"),
    "condition": ("description", "orientation", "pattern", "pattern_type", "pattern_version", "date", "tags"),
    "AND_operator": ("operator",),
    "OR_operator": ("operator",),
}
FLOW_PROPERTIES = (
    "name", "description", "tags", "author", "scope", "classification",
    "ttp_frameworks", "external_references", "created",
)
# Objects the flow canvas lists directly (blocks and lines; anchors, latches
# and handles hang off them).
CANVAS_OBJECTS = frozenset(BLOCK_PROPERTIES) | {"dynamic_line"}

# ATT&CK tactic short names -> IDs (Enterprise and ICS reuse some short names).
ENTERPRISE_TACTICS = {
    "reconnaissance": "TA0043", "resource-development": "TA0042",
    "initial-access": "TA0001", "execution": "TA0002", "persistence": "TA0003",
    "privilege-escalation": "TA0004", "defense-evasion": "TA0005",
    "credential-access": "TA0006", "discovery": "TA0007", "lateral-movement": "TA0008",
    "collection": "TA0009", "command-and-control": "TA0011", "exfiltration": "TA0010",
    "impact": "TA0040",
}
ICS_TACTICS = {
    "initial-access": "TA0108", "execution": "TA0104", "persistence": "TA0110",
    "privilege-escalation": "TA0111", "evasion": "TA0103", "discovery": "TA0102",
    "lateral-movement": "TA0109", "collection": "TA0100", "command-and-control": "TA0101",
    "inhibit-response-function": "TA0107", "impair-process-control": "TA0106",
    "impact": "TA0105",
}
_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")
_SPARTA_RE = re.compile(r"^[A-Z]{2,4}-\d{4}")


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text).strip().lower()).strip("-")


def tactic_id(tactic: Optional[str], technique_id: str = "") -> Optional[str]:
    """ATT&CK tactic ID for a tactic given as ID, short name or display name.

    ICS techniques (T0xxx) resolve against the ICS matrix. SPARTA tactics
    (ST00xx) pass through. Unknown tactics give None (the Builder leaves the
    tactic empty rather than showing an invalid value).
    """
    if not tactic:
        return None
    value = str(tactic).strip()
    if _TACTIC_ID_RE.match(value) or value.startswith("ST"):
        return value
    slug = _slug(value)
    if slug == "command-control":
        slug = "command-and-control"
    table = ICS_TACTICS if str(technique_id).upper().startswith("T0") else ENTERPRISE_TACTICS
    return table.get(slug)


def new_id() -> str:
    return str(uuid.uuid4())


def make_block(template: str, values: Dict[str, Any]) -> Dict[str, Any]:
    """A block with all its template properties and anchors.

    Returns the block dict; its anchor objects are kept under ``_anchors_list``
    until ``finalize`` strips the key.
    """
    order = BLOCK_PROPERTIES[template]
    unknown = set(values) - set(order)
    if unknown:
        raise ValueError(f"{template} has no propert{'y' if len(unknown) == 1 else 'ies'} {sorted(unknown)}")
    if template == "condition":
        values = {"orientation": "left-to-right", **values}
    if template in ("AND_operator", "OR_operator"):
        values = {"operator": template.split("_", 1)[0], **values}
    anchor_types = CONDITION_ANCHORS if template == "condition" else STANDARD_ANCHORS
    anchors: Dict[str, str] = {}
    anchor_objs: List[Dict[str, Any]] = []
    for position, anchor_type in anchor_types.items():
        aid = new_id()
        anchors[position] = aid
        anchor_objs.append({"id": anchor_type, "instance": aid, "latches": []})
    return {
        "id": template,
        "instance": new_id(),
        "properties": [[key, values.get(key)] for key in order],
        "anchors": anchors,
        "_anchors_list": anchor_objs,
    }


def flatten(block: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The block followed by its anchor objects."""
    return [block] + list(block.get("_anchors_list", []))


def action_block(name: str, technique_id: str, tactic: Optional[str], description: str = "") -> Dict[str, Any]:
    return make_block("action", {
        "name": name,
        "ttp": [["tactic", tactic_id(tactic, technique_id)], ["technique", technique_id]],
        "description": description or None,
    })


def countermeasure_block(cm: Dict[str, str], description: str = "") -> Dict[str, Any]:
    """D3FEND countermeasure block (cm from core.d3fend_mapping.countermeasure)."""
    text = description or (f"MITRE D3FEND {cm.get('tactic')} technique. {cm.get('url', '')}".strip()
                           if cm.get("tactic") else cm.get("url", ""))
    return make_block("countermeasure", {
        "countermeasure_id": cm["id"],
        "name": cm["name"],
        "description": text or None,
    })


def connect(source: Dict[str, Any], target: Dict[str, Any],
            source_anchor: str = "0", target_anchor: str = "180") -> List[Dict[str, Any]]:
    """A dynamic line from one block anchor to another (latches registered on both anchors)."""
    src_latch, tgt_latch, handle, line = new_id(), new_id(), new_id(), new_id()
    for block, position, latch in ((source, source_anchor, src_latch), (target, target_anchor, tgt_latch)):
        anchor_uuid = (block.get("anchors") or {}).get(position)
        anchor = next((a for a in block.get("_anchors_list", []) if a["instance"] == anchor_uuid), None)
        if anchor is not None:
            anchor.setdefault("latches", []).append(latch)
    return [
        {"id": "dynamic_line", "instance": line, "source": src_latch, "target": tgt_latch, "handles": [handle]},
        {"id": "generic_latch", "instance": src_latch},
        {"id": "generic_latch", "instance": tgt_latch},
        {"id": "generic_handle", "instance": handle},
    ]


def outgoing_anchor(block: Dict[str, Any]) -> str:
    """Anchor a forward edge leaves from: a condition continues on its True branch."""
    return "branch:True" if block["id"] == "condition" else "0"


def flow_file(name: str, description: str, objects: List[Dict[str, Any]], layout: Dict[str, List[int]],
              author: str = "SecOpsTM", scope: str = "attack-tree",
              camera: Optional[Dict[str, float]] = None,
              external_references: Iterable[Dict[str, str]] = ()) -> Dict[str, Any]:
    """The complete .afb document: flow canvas + objects + layout.

    Strips the ``_anchors_list`` helper keys from ``objects`` in place.
    """
    for obj in objects:
        obj.pop("_anchors_list", None)
    techniques = [
        dict(dict(o["properties"]).get("ttp") or []).get("technique") or ""
        for o in objects if o.get("id") == "action"
    ]
    now = datetime.now().astimezone()
    refs = [
        [new_id().replace("-", ""), [["source_name", r.get("source_name")],
                                     ["description", r.get("description")],
                                     ["url", r.get("url")]]]
        for r in external_references
    ]
    values = {
        "name": name,
        "description": description,
        "tags": [],
        "author": [["name", author], ["identity_class", "system"], ["contact_information", None]],
        "scope": scope,
        "classification": [["marking", None], ["group", None]],
        "ttp_frameworks": {
            "ENT": True,
            "MOB": False,
            "ICS": any(t.upper().startswith("T0") for t in techniques),
        },
        "external_references": refs,
        "created": {"time": now.isoformat(), "zone": str(now.tzinfo)},
    }
    flow = {
        "id": "flow",
        "instance": new_id(),
        "properties": [[key, values[key]] for key in FLOW_PROPERTIES],
        "objects": [o["instance"] for o in objects if o.get("id") in CANVAS_OBJECTS],
    }
    return {
        "schema": SCHEMA_ID,
        "theme": THEME,
        "objects": [flow] + objects,
        "layout": layout,
        "camera": camera or {"x": 0, "y": 0, "k": 0.7},
    }


def is_sparta(technique_id: str) -> bool:
    return bool(_SPARTA_RE.match(technique_id or ""))
