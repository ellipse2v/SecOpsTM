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

"""SPARTA deliverable for space systems, built from the GDAF paths.

SPARTA (Space Attack Research and Tactic Analysis, The Aerospace Corporation) is the
ATT&CK-style matrix of attacks on spacecraft. This module turns the SPARTA view that
GDAF and ``sparta_crosswalk`` put on the attack paths into the deliverable a space
programme expects:

- the scope, split into space segment, space link and ground segment;
- the SPARTA matrix of the techniques found, by tactic (ST0001 to ST0009), with the
  number of paths and the elements each one appears on;
- the techniques per element;
- the SPARTA chain of each attack path;
- countermeasures. The bundled SPARTA data holds techniques only (no SPARTA
  countermeasures), so the measures are the D3FEND countermeasures of the ATT&CK
  techniques that the crosswalk maps to each SPARTA technique, and the choke points
  that cut the most paths. The deliverable says so.
"""

from __future__ import annotations

import datetime
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper
from threat_analysis.core.choke_points import greedy_fixes
from threat_analysis.core.ebios_rm import _attack_ids_for, _countermeasures
from threat_analysis.core.sparta_crosswalk import sparta_index
from threat_analysis.generation.afb_format import is_sparta

SPARTA_TACTICS = [
    ("ST0001", "Reconnaissance"),
    ("ST0002", "Resource Development"),
    ("ST0003", "Initial Access"),
    ("ST0004", "Execution"),
    ("ST0005", "Persistence"),
    ("ST0006", "Defense Evasion"),
    ("ST0007", "Lateral Movement"),
    ("ST0008", "Exfiltration"),
    ("ST0009", "Impact"),
]

_BUNDLE = Path(__file__).resolve().parents[1] / "external_data" / "sparta-attack.json"


def sparta_version() -> str:
    try:
        return str(json.loads(_BUNDLE.read_text(encoding="utf-8")).get("x_sparta_version", ""))
    except (OSError, ValueError):
        return ""


def _endpoint_name(element: Any) -> str:
    return str(getattr(element, "name", "") or "")


def classify_segments(threat_model: Any, mapper: Optional[AssetTechniqueMapper] = None) -> Dict[str, str]:
    """Element name -> 'space', 'link', 'ground' or 'other'.

    'space' and 'ground' come from the asset type registry (category: space); a space
    type whose name says link (ttc-link) is the space link; any other element that
    sends a dataflow to the space segment (a command server wired straight to the
    TT&C link) is ground segment too.
    """
    mapper = mapper or AssetTechniqueMapper()
    types = mapper._load_asset_types()
    segment: Dict[str, str] = {}
    for server in getattr(threat_model, "servers", []) or []:
        name = server.get("name", "")
        resolved = mapper._normalize_type(server.get("type", "") or "")
        entry = types.get(resolved, {})
        if entry.get("category") == "space":
            seg = entry.get("segment", "space")
            segment[name] = "link" if seg == "space" and "link" in resolved else seg
        else:
            segment[name] = "other"
    space = {n for n, s in segment.items() if s in ("space", "link")}
    for flow in getattr(threat_model, "dataflows", []) or []:
        src, dst = _endpoint_name(getattr(flow, "source", None)), _endpoint_name(getattr(flow, "sink", None))
        if dst in space and segment.get(src) == "other":
            segment[src] = "ground"
    return segment


def is_space_model(threat_model: Any) -> bool:
    return any(s in ("space", "link") for s in classify_segments(threat_model).values())


def build_sparta_report(threat_model: Any, scenarios: List[Any], measures: int = 3) -> Dict[str, Any]:
    """Return the SPARTA deliverable as a JSON-serialisable dict."""
    scenarios = [s for s in (scenarios or []) if getattr(s, "hops", None)]
    index = sparta_index()
    segments = classify_segments(threat_model)

    found: Dict[str, Dict[str, Any]] = {}
    per_asset: Dict[str, Dict[str, Dict[str, str]]] = defaultdict(dict)
    paths = []
    for s in sorted(scenarios, key=lambda x: -x.path_score):
        chain = []
        for hop in s.hops:
            techs = [t for t in hop.techniques if is_sparta(t.id) and t.id in index]
            if not techs:
                continue
            chain.append({
                "asset": hop.asset_name,
                "segment": segments.get(hop.asset_name, "other"),
                "techniques": [{"id": t.id, "name": index[t.id]["name"],
                                "tactic": (index[t.id]["tactics"] or [""])[0],
                                "url": index[t.id]["url"],
                                "rationale": t.rationale} for t in techs],
            })
            for t in techs:
                entry = found.setdefault(t.id, {
                    "id": t.id, "name": index[t.id]["name"], "url": index[t.id]["url"],
                    "tactics": list(index[t.id]["tactics"]), "paths": set(), "assets": set(),
                })
                entry["paths"].add(s.scenario_id)
                entry["assets"].add(hop.asset_name)
                per_asset[hop.asset_name][t.id] = index[t.id]["name"]
        if chain:
            paths.append({
                "id": s.scenario_id,
                "objective": s.objective_name,
                "actor": s.actor_name,
                "entry": s.entry_point,
                "target": s.target_asset,
                "route": [h.asset_name for h in s.hops],
                "risk_level": s.risk_level,
                "path_score": round(float(s.path_score), 2),
                "chain": chain,
            })

    matrix = []
    for tid, tname in SPARTA_TACTICS:
        techniques = sorted(
            ({"id": e["id"], "name": e["name"], "url": e["url"], "paths": len(e["paths"]),
              "assets": sorted(e["assets"])}
             for e in found.values() if tid in e["tactics"]),
            key=lambda x: (-x["paths"], x["id"]),
        )
        matrix.append({"tactic_id": tid, "tactic_name": tname, "techniques": techniques})

    assets = [{"name": name, "segment": segments.get(name, "other"),
               "techniques": [{"id": k, "name": v} for k, v in sorted(techs.items())]}
              for name, techs in sorted(per_asset.items(),
                                        key=lambda kv: (["space", "link", "ground", "other"].index(
                                            segments.get(kv[0], "other")), kv[0]))]

    countermeasures = []
    for entry in sorted(found.values(), key=lambda e: (-len(e["paths"]), e["id"])):
        via = _attack_ids_for(entry["id"])
        countermeasures.append({
            "technique": entry["id"],
            "name": entry["name"],
            "paths": len(entry["paths"]),
            "via_attack": via,
            "countermeasures": _countermeasures([entry["id"]]) if via else [],
        })

    return {
        "framework": "SPARTA",
        "sparta_version": sparta_version(),
        "model_name": str(getattr(getattr(threat_model, "tm", None), "name", "") or ""),
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "segments": [{"name": n, "segment": seg} for n, seg in sorted(segments.items())],
        "coverage": {
            "techniques": len(found),
            "catalogue": len(index),
            "tactics_hit": sum(1 for row in matrix if row["techniques"]),
            "tactics": len(SPARTA_TACTICS),
            "paths": len(paths),
            "paths_total": len(scenarios),
        },
        "matrix": matrix,
        "assets": assets,
        "paths": paths,
        "countermeasures": countermeasures,
        "choke_points": greedy_fixes(scenarios, measures),
    }
