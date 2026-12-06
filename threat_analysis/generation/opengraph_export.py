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

"""Export the GDAF graph and attack paths as BloodHound OpenGraph JSON.

BloodHound CE (v8+) ingests any graph through OpenGraph: a JSON file of nodes and
edges with custom kinds (https://bloodhound.specterops.io/opengraph/developer/graph-data).
Uploading this file lets a team explore the threat model's attack paths with
BloodHound's path finding and Cypher, e.g.:

    MATCH p=(:STMThreatActor)-[:STMEntersAt|STMAttackStep*1..8]->(:STMServer)
            -[:STMReachesObjective]->(o:STMObjective) RETURN p

Kinds (prefix STM, one primary kind per node):
  nodes  STMServer, STMActor (model actors), STMThreatActor (GDAF actor profiles),
         STMObjective (GDAF attack objectives)
  edges  STMDataflow     model dataflow, source → sink (protocol, auth, encryption)
         STMEntersAt     threat actor → its entry point in a scenario
         STMAttackStep   one GDAF hop, previous node → hop node, aggregated over
                         scenarios (techniques, best success probability, count)
         STMReachesObjective  scenario target → objective

Node properties follow OpenGraph's rules: primitives or homogeneous arrays of
primitives, no nested objects; ids contain no colon.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

SOURCE_KIND = "SecOpsTM"


def _id(prefix: str, name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(name)).strip("-").lower()
    return f"stm-{prefix}-{slug or 'unnamed'}"


def _clean(props: Dict[str, Any]) -> Dict[str, Any]:
    out = {}
    for k, v in props.items():
        if v is None:
            continue
        if isinstance(v, (set, tuple)):
            v = sorted(str(x) for x in v)
        if isinstance(v, list):
            v = [x if isinstance(x, (str, int, float, bool)) else str(x) for x in v]
            if len({type(x) for x in v}) > 1:
                v = [str(x) for x in v]
        elif not isinstance(v, (str, int, float, bool)):
            v = str(v)
        out[k] = v
    return out


def build_opengraph(
    graph: Dict[str, Dict[str, Any]],
    scenarios: Iterable[Any],
    choke_points: Optional[Dict[str, Any]] = None,
    model_name: str = "",
) -> Dict[str, Any]:
    """OpenGraph payload from a GDAF graph (GDAFEngine._build_graph) and scenarios."""
    scenarios = list(scenarios or [])
    choke_names = {f["name"] for f in (choke_points or {}).get("fixes", []) if f.get("kind") == "node"}
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: Dict[tuple, Dict[str, Any]] = {}

    def node_id(name: str) -> str:
        kind = (graph.get(name) or {}).get("kind", "server")
        return _id("actor" if kind == "actor" else "server", name)

    for name, info in graph.items():
        is_actor = info.get("kind") == "actor"
        attrs = info.get("attrs") or {}
        nodes[node_id(name)] = {
            "id": node_id(name),
            "kinds": ["STMActor" if is_actor else "STMServer"],
            "properties": _clean({
                "name": name,
                "displayname": name,
                "model": model_name,
                "asset_type": info.get("type", ""),
                "boundary_trusted": bool(info.get("boundary_trusted", True)),
                "internet_facing": bool(info.get("internet_facing", False)),
                "confidentiality": str(info.get("confidentiality", attrs.get("confidentiality", "")) or ""),
                "integrity": str(info.get("integrity", attrs.get("integrity", "")) or ""),
                "availability": str(info.get("availability", attrs.get("availability", "")) or ""),
                "kev_cves": list(info.get("kev_cves", []) or []),
                "choke_point": name in choke_names,
            }),
        }
        for e in info.get("edges", []) or []:
            target = e.get("target")
            if target not in graph:
                continue
            key = ("STMDataflow", node_id(name), node_id(target), e.get("dataflow_name", ""))
            edges[key] = {
                "kind": "STMDataflow",
                "start": {"value": node_id(name), "match_by": "id"},
                "end": {"value": node_id(target), "match_by": "id"},
                "properties": _clean({
                    "name": e.get("dataflow_name", ""),
                    "protocol": e.get("protocol", ""),
                    "is_encrypted": bool(e.get("is_encrypted", False)),
                    "is_authenticated": bool(e.get("is_authenticated", False)),
                }),
            }

    for s in scenarios:
        hops = list(getattr(s, "hops", []) or [])
        if not hops:
            continue
        actor_id = _id("threat-actor", getattr(s, "actor_id", "") or getattr(s, "actor_name", ""))
        nodes.setdefault(actor_id, {
            "id": actor_id,
            "kinds": ["STMThreatActor"],
            "properties": _clean({"name": getattr(s, "actor_name", ""),
                                  "displayname": getattr(s, "actor_name", ""),
                                  "sophistication": getattr(s, "actor_sophistication", "")}),
        })
        obj_id = _id("objective", getattr(s, "objective_id", "") or getattr(s, "objective_name", ""))
        nodes.setdefault(obj_id, {
            "id": obj_id,
            "kinds": ["STMObjective"],
            "properties": _clean({"name": getattr(s, "objective_name", ""),
                                  "displayname": getattr(s, "objective_name", ""),
                                  "business_impact": getattr(s, "objective_business_impact", "")}),
        })
        entry = getattr(s, "entry_point", "")
        if entry in graph:
            _bump(edges, "STMEntersAt", actor_id, node_id(entry), s, None)
        prev = node_id(entry) if entry in graph else actor_id
        for h in hops:
            if h.asset_name not in graph:
                continue
            cur = node_id(h.asset_name)
            _bump(edges, "STMAttackStep", prev, cur, s, h)
            prev = cur
        _bump(edges, "STMReachesObjective", prev, obj_id, s, None)

    return {
        "metadata": {"source_kind": SOURCE_KIND},
        "graph": {"nodes": list(nodes.values()), "edges": list(edges.values())},
    }


def _bump(edges: Dict[tuple, Dict[str, Any]], kind: str, start: str, end: str, s: Any, hop: Any) -> None:
    key = (kind, start, end, "")
    e = edges.get(key)
    if e is None:
        e = edges[key] = {
            "kind": kind,
            "start": {"value": start, "match_by": "id"},
            "end": {"value": end, "match_by": "id"},
            "properties": {"scenarios": 0, "scenario_ids": [], "techniques": [],
                           "max_risk_score": 0.0},
        }
    p = e["properties"]
    p["scenarios"] += 1
    sid = str(getattr(s, "scenario_id", ""))
    if sid and sid not in p["scenario_ids"]:
        p["scenario_ids"].append(sid)
    p["max_risk_score"] = max(p["max_risk_score"], float(getattr(s, "path_score", 0.0) or 0.0))
    if hop is not None:
        for t in [*(getattr(hop, "enablers", []) or []), *(t.id for t in hop.techniques[:3])]:
            if t not in p["techniques"]:
                p["techniques"].append(t)
        p["success_probability"] = max(p.get("success_probability", 0.0),
                                       float(getattr(hop, "success_probability", 0.0) or 0.0))
        p["dataflow"] = getattr(hop, "dataflow_name", "") or p.get("dataflow", "")


def write_opengraph(path: Path, payload: Dict[str, Any]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
