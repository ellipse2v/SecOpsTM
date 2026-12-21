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

"""SPARTA view of GDAF attack paths in space systems.

GDAF ranks SPARTA techniques only on space elements (satellite, on-board computer, TT&C
link, ground station). The ground and user hops of the same path carry ATT&CK techniques
only, and the steps that exist because the target is a spacecraft (TT&C access gained on
the ground, rogue ground station, encryption bypass, impact effect) appear nowhere.

``annotate_scenarios`` adds them, after the paths are built, so path choice and scores
do not change. It only touches paths that reach the space segment, or a ground element
that sends dataflows to it, in a model that holds an element of the space segment.
Each added technique says why in its rationale. The table and the rules live in
``threat_analysis/config/sparta_crosswalk.yaml``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

import yaml

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper, ScoredTechnique

logger = logging.getLogger(__name__)

_CROSSWALK_PATH = Path(__file__).resolve().parents[1] / "config" / "sparta_crosswalk.yaml"

_crosswalk: Optional[Dict[str, Any]] = None
_sparta_index: Optional[Dict[str, Dict[str, Any]]] = None


def load_crosswalk() -> Dict[str, Any]:
    """Return sparta_crosswalk.yaml (cached)."""
    global _crosswalk
    if _crosswalk is None:
        try:
            _crosswalk = yaml.safe_load(_CROSSWALK_PATH.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            logger.error("Cannot load sparta_crosswalk.yaml: %s", exc)
            _crosswalk = {}
    return _crosswalk


def sparta_index() -> Dict[str, Dict[str, Any]]:
    """SPARTA technique id -> {name, url, tactics} from the bundled SPARTA STIX."""
    global _sparta_index
    if _sparta_index is None:
        index: Dict[str, Dict[str, Any]] = {}
        for tech in AssetTechniqueMapper._load_raw_sparta():
            ref = next((r for r in tech.get("external_references", []) if r.get("source_name") == "sparta"), None)
            if not ref:
                continue
            phases = [p for p in tech.get("kill_chain_phases", []) if p.get("kill_chain_name") == "sparta"]
            index[ref["external_id"]] = {
                "name": tech.get("name", ""),
                "url": ref.get("url", ""),
                "tactics": [p["sparta_tactic_id"] for p in phases if p.get("sparta_tactic_id")]
                or [p.get("phase_name", "") for p in phases],
            }
        _sparta_index = index
    return _sparta_index


def _lookup(table: Dict[str, List[str]], technique_id: str) -> List[str]:
    """Sub-technique entry first, then its family entry."""
    if technique_id in table:
        return list(table[technique_id] or [])
    return list(table.get(technique_id.split(".", 1)[0]) or [])


def crosswalk_attack(technique_id: str) -> List[str]:
    """SPARTA techniques equivalent to an ATT&CK technique (empty when none)."""
    return _lookup(load_crosswalk().get("attack_to_sparta") or {}, technique_id)


def execution_impact(technique_id: str) -> List[str]:
    """SPARTA v4 impact effect of a SPARTA execution technique (empty when none)."""
    return _lookup(load_crosswalk().get("execution_to_impact") or {}, technique_id)


class _Segments:
    """Which graph nodes are in the space segment, on the ground or elsewhere."""

    def __init__(self, graph: Dict[str, Dict], mapper: AssetTechniqueMapper):
        types = mapper._load_asset_types()
        self.segment: Dict[str, str] = {}
        self.types: Dict[str, str] = {}
        for name, node in graph.items():
            if node.get("kind") == "actor":
                continue
            resolved = mapper._normalize_type(node.get("type", ""))
            self.types[name] = resolved
            entry = types.get(resolved, {})
            if entry.get("category") == "space":
                self.segment[name] = entry.get("segment", "space")
        space = {n for n, s in self.segment.items() if s == "space"}
        # A ground element is any non-space element that sends a dataflow to the space
        # segment (ground station, command server wired straight to a TT&C link).
        self.commanding: Set[str] = {
            name for name, node in graph.items()
            if name not in space and node.get("kind") != "actor"
            and any(e.get("target") in space for e in node.get("edges", []))
        }
        self.space = space

    def is_space(self, name: str) -> bool:
        return name in self.space


def is_space_system(graph: Dict[str, Dict], mapper: Optional[AssetTechniqueMapper] = None) -> bool:
    """True when the graph holds an element of the space segment."""
    return bool(_Segments(graph, mapper or AssetTechniqueMapper()).space)


def _user_segment_entry(graph: Dict[str, Dict], entry: str) -> bool:
    """The entry element also serves authenticated users from outside the trusted boundaries."""
    for node in graph.values():
        if node.get("kind") != "actor" or node.get("is_trusted", True):
            continue
        if any(e.get("target") == entry and e.get("is_authenticated") for e in node.get("edges", [])):
            return True
    return False


def _add(hop: Any, ids: Iterable[str], why: str) -> int:
    index = sparta_index()
    present = {t.id for t in hop.techniques}
    floor = min((t.score for t in hop.techniques), default=1.0)
    added = 0
    for sid in ids:
        if sid in present or sid not in index:
            continue
        info = index[sid]
        hop.techniques.append(ScoredTechnique(
            id=sid,
            name=info["name"],
            tactics=list(info["tactics"]),
            score=round(floor, 2),
            rationale=f"SPARTA view: {why}",
            url=info["url"],
        ))
        present.add(sid)
        added += 1
    return added


def annotate_scenario(scenario: Any, graph: Dict[str, Dict], segments: _Segments, hop_techniques: int = 3) -> int:
    """Add the SPARTA view of one attack path to its hops; return how many techniques were added."""
    rules = load_crosswalk().get("context_rules") or {}
    computer_types = set(load_crosswalk().get("spacecraft_computer_types") or ["onboard-computer"])
    hops = list(getattr(scenario, "hops", []) or [])
    # Only paths that reach the space segment or a ground element commanding it: a path
    # that never touches the mission (e.g. a GNSS receiver path in a ship model) keeps
    # its ATT&CK techniques only.
    if not any(segments.is_space(h.asset_name) or h.asset_name in segments.commanding for h in hops):
        return 0
    original = {id(h): len(h.techniques) for h in hops}
    added = 0
    previous = getattr(scenario, "entry_point", "")
    last_space_hop = None
    for hop in hops:
        name = hop.asset_name
        if segments.is_space(name):
            last_space_hop = hop
            from_ground = not segments.is_space(previous)
            if from_ground and not hop.is_authenticated:
                added += _add(hop, rules.get("unauthenticated_space_link", []),
                              f"unauthenticated space link from {previous}")
            if from_ground and hop.is_encrypted:
                added += _add(hop, rules.get("encrypted_space_link", []),
                              f"encrypted space link from {previous}")
            if segments.types.get(name) in computer_types:
                added += _add(hop, rules.get("spacecraft_computer", []), "spacecraft computer on the path")
        else:
            # ATT&CK techniques shown on the hop, and the enablers that led to it
            shown = [t.id for t in hop.techniques[:hop_techniques]] + list(getattr(hop, "enablers", []) or [])
            for tid in shown:
                added += _add(hop, crosswalk_attack(tid), f"SPARTA equivalent of {tid}")
            if name in segments.commanding:
                added += _add(hop, rules.get("ground_commanding_node", []),
                              f"{name} sends dataflows to the space segment")
        previous = name

    entry_hop = hops[0]
    if _user_segment_entry(graph, entry_hop.asset_name):
        added += _add(entry_hop, rules.get("user_segment_entry", []),
                      f"{entry_hop.asset_name} serves authenticated users from outside the trusted boundaries")
    impact = str(getattr(scenario, "objective_mitre_final_tactic", "") or "").lower() == "impact"
    if segments.is_space(getattr(scenario, "target_asset", "")):
        added += _add(entry_hop, rules.get("space_target", []), "the objective targets a space element")
        if impact:
            added += _add(entry_hop, rules.get("space_target_impact", []),
                          "the objective disrupts a space element")
    if impact and last_space_hop is not None:
        # One effect per path: that of the best-ranked technique on the hop that has one.
        shown = last_space_hop.techniques[:min(hop_techniques, original[id(last_space_hop)])]
        effects = next((execution_impact(t.id) for t in shown if execution_impact(t.id)), [])
        added += _add(last_space_hop, effects,
                      "impact effect of the execution technique on the last space hop")
    return added


def annotate_scenarios(scenarios: List[Any], graph: Dict[str, Dict],
                       mapper: Optional[AssetTechniqueMapper] = None, hop_techniques: int = 3) -> int:
    """Add the SPARTA view to every path of a space system; return the techniques added."""
    segments = _Segments(graph, mapper or AssetTechniqueMapper())
    if not segments.space or not scenarios:
        return 0
    total = sum(annotate_scenario(s, graph, segments, hop_techniques) for s in scenarios)
    logger.info("GDAF: SPARTA view added %d techniques to %d paths", total, len(scenarios))
    return total
