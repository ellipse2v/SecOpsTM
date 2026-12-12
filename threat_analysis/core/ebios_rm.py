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

"""EBIOS Risk Manager deliverable built from the model, its GDAF context and the GDAF paths.

EBIOS RM is the risk analysis method of ANSSI (the French national cybersecurity
agency, guide of 2018, updated 2024). It runs in five workshops. This module fills
each one from what SecOpsTM already knows, and says where a value is estimated
rather than declared:

1. Scope and security baseline: missions, business values, supporting assets,
   feared events with their severity (G1 to G4), the security baseline.
2. Risk origins and target objectives (RO/TO pairs) from ``threat_actors``.
3. Strategic scenarios: risk origin, ecosystem entry point, business value, feared
   event, and the stakeholders of the ecosystem.
4. Operational scenarios: the GDAF paths, their techniques sorted into the EBIOS
   attack sequence (know, get in, find, exploit), and a likelihood V1 to V4.
5. Risk treatment: the severity x likelihood map, the measures that cut the most
   paths (choke points) with D3FEND countermeasures, and the residual risk.

Feared events are declared in the GDAF context YAML, never in model.md::

    feared_events:
      - id: FE-01
        name: "Loss of command authority over the satellite"
        business_value: "Operator command authority"
        impacts: ["Mission loss", "Debris liability"]
        severity: G4
    attack_objectives:
      - id: obj-payload-disruption
        feared_event: FE-01
        ...

Without ``feared_events``, each attack objective becomes a feared event and its
severity is estimated from ``min_severity_score`` (or G3 when the objective has
none); the deliverable flags those values as estimated.
"""

from __future__ import annotations

import datetime
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

from threat_analysis.core import d3fend_mapping
from threat_analysis.core.choke_points import greedy_fixes, _route
from threat_analysis.core.sparta_crosswalk import load_crosswalk

PHASES = ("know", "enter", "find", "exploit")

LABELS: Dict[str, Dict[str, Any]] = {
    "fr": {
        "severity": {1: "Mineure", 2: "Significative", 3: "Grave", 4: "Critique"},
        "likelihood": {1: "Peu vraisemblable", 2: "Vraisemblable", 3: "Très vraisemblable", 4: "Quasi certain"},
        "pertinence": {"high": "Élevée", "medium": "Moyenne", "low": "Faible"},
        "risk": {"high": "Inacceptable", "medium": "À traiter", "low": "Acceptable"},
        "phase": {"know": "Connaître", "enter": "Rentrer", "find": "Trouver", "exploit": "Exploiter"},
        "source": {"declared": "déclaré", "estimated": "estimé"},
        "baseline_status": "à évaluer",
    },
    "en": {
        "severity": {1: "Minor", 2: "Significant", 3: "Serious", 4: "Critical"},
        "likelihood": {1: "Unlikely", 2: "Likely", 3: "Very likely", 4: "Almost certain"},
        "pertinence": {"high": "High", "medium": "Medium", "low": "Low"},
        "risk": {"high": "Unacceptable", "medium": "To be treated", "low": "Acceptable"},
        "phase": {"know": "Know", "enter": "Get in", "find": "Find", "exploit": "Exploit"},
        "source": {"declared": "declared", "estimated": "estimated"},
        "baseline_status": "to be assessed",
    },
}

# GDAF risk level -> EBIOS likelihood (V1..V4). The risk level already accounts for
# exposure, authentication, CVEs and the actor's capability along the whole path.
_LIKELIHOOD_FROM_RISK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

_SOPHISTICATION_PERTINENCE = {
    "low": "low", "script-kiddie": "low", "opportunistic": "low",
    "medium": "medium", "intermediate": "medium",
    "high": "high", "advanced": "high", "expert": "high", "very-high": "high",
    "nation-state": "high", "apt": "high",
}

# Tactics (ATT&CK Enterprise, ATT&CK for ICS, SPARTA ids) -> EBIOS attack sequence phase.
# Anything not listed is "find" (moving and settling inside the system).
_PHASE_OF_TACTIC = {
    "reconnaissance": "know", "resource-development": "know", "ST0001": "know", "ST0002": "know",
    "initial-access": "enter", "ST0003": "enter",
    "collection": "exploit", "exfiltration": "exploit", "impact": "exploit",
    "command-and-control": "exploit", "impair-process-control": "exploit",
    "inhibit-response-function": "exploit", "ST0008": "exploit", "ST0009": "exploit",
}

DEFAULT_RISK_THRESHOLDS = {"high": 9, "medium": 4}  # on severity x likelihood (1..16)


def parse_severity(value: Any) -> Optional[int]:
    """'G3', 'g3', 3 or '3' -> 3; anything else -> None."""
    if value is None or isinstance(value, bool):
        return None
    match = re.fullmatch(r"\s*[Gg]?\s*([1-4])\s*", str(value))
    return int(match.group(1)) if match else None


def severity_from_score(score: Any) -> Optional[int]:
    """Estimate a severity from an objective's ``min_severity_score`` (0..10)."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 9:
        return 4
    if s >= 7:
        return 3
    if s >= 5:
        return 2
    return 1


def likelihood_of(scenario: Any) -> int:
    return _LIKELIHOOD_FROM_RISK.get(str(getattr(scenario, "risk_level", "")).upper(), 1)


def risk_level(severity: int, likelihood: int, thresholds: Optional[Dict[str, int]] = None) -> str:
    t = {**DEFAULT_RISK_THRESHOLDS, **(thresholds or {})}
    product = severity * likelihood
    if product >= int(t["high"]):
        return "high"
    if product >= int(t["medium"]):
        return "medium"
    return "low"


def phase_of(tactics: Iterable[str], hop_position: str) -> str:
    """EBIOS attack sequence phase of a technique on a hop.

    Reconnaissance is "know" and impact, collection or exfiltration is "exploit"
    wherever they happen. Anything else follows the hop: the entry hop is "get in",
    the hops in between are "find" (moving towards the target), the target is
    "exploit".
    """
    phases = {_PHASE_OF_TACTIC.get(str(t), "find") for t in tactics or []}
    if "exploit" in phases:
        return "exploit"
    if phases == {"know"}:
        return "know"
    if hop_position == "single":  # entry and target at once: getting in, then exploiting
        return "enter" if "enter" in phases else "exploit"
    return {"entry": "enter", "target": "exploit"}.get(hop_position, "find")


def _boundary_info(element: Dict[str, Any]) -> Tuple[str, Optional[bool]]:
    boundary = element.get("boundary")
    if boundary is None:
        return "", None
    name = getattr(boundary, "name", "") or ""
    trusted = getattr(boundary, "isTrusted", None)
    return str(name), (bool(trusted) if trusted is not None else None)


def _supporting_assets(threat_model: Any) -> List[Dict[str, Any]]:
    assets = []
    for server in getattr(threat_model, "servers", []) or []:
        boundary, trusted = _boundary_info(server)
        assets.append({"name": server.get("name", ""), "kind": "server", "type": server.get("type", ""),
                       "boundary": boundary, "trusted": trusted})
    data_objects = getattr(threat_model, "data_objects", {}) or {}
    items = data_objects.values() if isinstance(data_objects, dict) else data_objects
    for data in items:
        name = getattr(data, "name", "") or str(data)
        classification = getattr(getattr(data, "classification", None), "name", "") or ""
        assets.append({"name": name, "kind": "data", "type": classification, "boundary": "", "trusted": None})
    return assets


def _feared_events(context: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Feared events and objective id -> feared event id."""
    objectives = context.get("attack_objectives") or []
    declared = context.get("feared_events") or []
    events: List[Dict[str, Any]] = []
    link: Dict[str, str] = {}
    by_id: Dict[str, Dict[str, Any]] = {}
    for i, fe in enumerate(declared, 1):
        if not isinstance(fe, dict):
            continue
        sev = parse_severity(fe.get("severity", fe.get("gravity")))
        event = {
            "id": str(fe.get("id") or f"FE-{i:02d}"),
            "name": str(fe.get("name", "")),
            "business_value": str(fe.get("business_value", "")),
            "impacts": [str(x) for x in (fe.get("impacts") or [])],
            "severity": sev or 3,
            "source": "declared" if sev else "estimated",
            "objectives": [],
        }
        events.append(event)
        by_id[event["id"]] = event
    for obj in objectives:
        oid = str(obj.get("id", ""))
        fe_id = obj.get("feared_event")
        if fe_id and str(fe_id) in by_id:
            link[oid] = str(fe_id)
            by_id[str(fe_id)]["objectives"].append(oid)
            continue
        # Objective with no declared feared event: it is its own feared event.
        sev = severity_from_score(obj.get("min_severity_score"))
        event = {
            "id": f"FE-{oid}",
            "name": str(obj.get("name", oid)),
            "business_value": "",
            "impacts": [str(obj["business_impact"])] if obj.get("business_impact") else [],
            "severity": sev or 3,
            "source": "estimated",
            "objectives": [oid],
        }
        events.append(event)
        by_id[event["id"]] = event
        link[oid] = event["id"]
    return events, link


def _business_values(context: Dict[str, Any], events: List[Dict[str, Any]],
                     objectives: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    values: Dict[str, Dict[str, Any]] = {}
    for fe in events:
        name = fe["business_value"]
        if not name:
            continue
        entry = values.setdefault(name, {"name": name, "feared_events": [], "supporting_assets": []})
        entry["feared_events"].append(fe["id"])
        for oid in fe["objectives"]:
            for asset in objectives.get(oid, {}).get("target_asset_names", []) or []:
                if asset not in entry["supporting_assets"]:
                    entry["supporting_assets"].append(asset)
    for goal in context.get("business_goals_to_protect") or []:
        goal = str(goal).strip()
        if goal and goal not in values:
            values[goal] = {"name": goal, "feared_events": [], "supporting_assets": []}
    out = list(values.values())
    for i, v in enumerate(out, 1):
        v["id"] = f"BV-{i:02d}"
    return out


def _actor_pertinence(actor: Dict[str, Any]) -> str:
    declared = str(actor.get("pertinence", "")).lower()
    if declared in ("high", "medium", "low"):
        return declared
    return _SOPHISTICATION_PERTINENCE.get(str(actor.get("sophistication", "medium")).lower(), "medium")


def _stakeholders(context: Dict[str, Any], threat_model: Any, scenarios: List[Any]) -> List[Dict[str, Any]]:
    """Ecosystem stakeholders: declared ones with their EBIOS threat level, else entry points."""
    by_name = {s.get("name"): s for s in getattr(threat_model, "servers", []) or []}
    by_name.update({a.get("name"): a for a in getattr(threat_model, "actors", []) or []})
    used_entries: Dict[str, int] = defaultdict(int)
    for s in scenarios:
        hops = getattr(s, "hops", None) or []
        if hops:
            used_entries[hops[0].asset_name] += 1
    declared = context.get("stakeholders") or []
    out = []
    if declared:
        for st in declared:
            if not isinstance(st, dict):
                continue
            elements = [str(e) for e in (st.get("elements") or [])]
            try:
                dep, pen = float(st.get("dependency", 0)), float(st.get("penetration", 0))
                mat, trust = float(st.get("maturity", 0)), float(st.get("trust", 0))
                threat = round(dep * pen / (mat * trust), 2) if dep and pen and mat and trust else None
            except (TypeError, ValueError):
                threat = None
            out.append({
                "name": str(st.get("name", "")),
                "category": str(st.get("category", "")),
                "elements": elements,
                "threat_level": threat,
                "source": "declared",
                "scenarios": sum(n for e, n in used_entries.items() if e in elements),
            })
        return out
    for name, count in sorted(used_entries.items(), key=lambda kv: (-kv[1], kv[0])):
        element = by_name.get(name, {})
        boundary, trusted = _boundary_info(element)
        if trusted:
            continue  # an entry inside a trusted boundary is not an ecosystem party
        out.append({
            "name": name,
            "category": element.get("type", "actor") if element else "",
            "elements": [name],
            "boundary": boundary,
            "threat_level": None,
            "source": "estimated",
            "scenarios": count,
        })
    return out


def _attack_ids_for(technique_id: str) -> List[str]:
    """ATT&CK ids to look up D3FEND for: the id itself, or the ATT&CK techniques
    whose SPARTA equivalent it is (D3FEND has no SPARTA mapping)."""
    if technique_id.startswith("T"):
        return [technique_id]
    table = load_crosswalk().get("attack_to_sparta") or {}
    return sorted(a for a, sparta in table.items() if technique_id in (sparta or []))


def _countermeasures(technique_ids: Iterable[str], limit: int = 3) -> List[Dict[str, Any]]:
    attack = [a for t in technique_ids for a in _attack_ids_for(t)]
    return [{"id": c["id"], "name": c["name"], "tactic": c.get("tactic", ""), "url": c.get("url", "")}
            for c in d3fend_mapping.countermeasures_for_many(attack, limit=limit)]


def _hop_techniques(hop: Any, n: int) -> List[Any]:
    return list(getattr(hop, "techniques", []) or [])[:n]


def build_ebios_rm(
    threat_model: Any,
    scenarios: List[Any],
    context: Dict[str, Any],
    lang: str = "fr",
    hop_techniques: int = 3,
    measures: int = 3,
) -> Dict[str, Any]:
    """Return the five EBIOS RM workshops as a JSON-serialisable dict."""
    lang = lang if lang in LABELS else "fr"
    labels = LABELS[lang]
    context = context or {}
    scenarios = [s for s in (scenarios or []) if getattr(s, "hops", None)]
    objectives = {str(o.get("id", "")): o for o in context.get("attack_objectives") or []}
    actors = context.get("threat_actors") or []
    ebios_cfg = context.get("ebios_rm") or {}
    thresholds = {**DEFAULT_RISK_THRESHOLDS, **(ebios_cfg.get("risk_thresholds") or {})}

    events, fe_of_objective = _feared_events(context)
    fe_by_id = {fe["id"]: fe for fe in events}
    for fe in events:
        fe["severity_label"] = f"G{fe['severity']} {labels['severity'][fe['severity']]}"

    # ── Workshop 1 ────────────────────────────────────────────────────────────
    missions = []
    for key in ("system_description", "project_description"):
        if context.get(key):
            missions.append(" ".join(str(context[key]).split()))
            break
    workshop1 = {
        "missions": missions,
        "sector": " ".join(str(context.get("sector", "")).split()),
        "business_values": _business_values(context, events, objectives),
        "supporting_assets": _supporting_assets(threat_model),
        "feared_events": events,
        "security_baseline": [{"reference": " ".join(str(r).split()), "status": labels["baseline_status"]}
                              for r in context.get("compliance_requirements") or []],
    }

    # ── Workshop 2 ────────────────────────────────────────────────────────────
    paths_by_pair: Dict[Tuple[str, str], List[Any]] = defaultdict(list)
    for s in scenarios:
        paths_by_pair[(s.actor_id, s.objective_id)].append(s)
    risk_origins = []
    for actor in actors:
        aid = str(actor.get("id", ""))
        pertinence = _actor_pertinence(actor)
        pairs = []
        for oid in actor.get("objectives") or []:
            oid = str(oid)
            obj = objectives.get(oid, {})
            n = len(paths_by_pair.get((aid, oid), []))
            pairs.append({
                "objective_id": oid,
                "objective_name": str(obj.get("name", oid)),
                "feared_event": fe_of_objective.get(oid, ""),
                "pertinence": pertinence,
                "pertinence_label": labels["pertinence"][pertinence],
                "paths": n,
                "retained": n > 0,
            })
        risk_origins.append({
            "id": aid,
            "name": str(actor.get("name", aid)),
            "sophistication": str(actor.get("sophistication", "")),
            "entry_preference": str(actor.get("entry_preference", "")),
            "known_ttps": [str(t) for t in actor.get("known_ttps") or []],
            "target_objectives": pairs,
        })

    # ── Workshops 3 and 4 ─────────────────────────────────────────────────────
    strategic: List[Dict[str, Any]] = []
    operational: List[Dict[str, Any]] = []
    strategic_of: Dict[Tuple[str, str], Dict[str, Any]] = {}
    ordered = sorted(scenarios, key=lambda s: (s.actor_id, s.objective_id, -s.path_score))
    for s in ordered:
        key = (s.actor_id, s.objective_id)
        ss = strategic_of.get(key)
        if ss is None:
            fe = fe_by_id.get(fe_of_objective.get(s.objective_id, ""), {})
            ss = {
                "id": f"SS-{len(strategic) + 1:02d}",
                "risk_origin": s.actor_name,
                "risk_origin_id": s.actor_id,
                "target_objective": s.objective_name,
                "objective_id": s.objective_id,
                "feared_event": fe.get("id", ""),
                "feared_event_name": fe.get("name", ""),
                "business_value": fe.get("business_value", ""),
                "severity": fe.get("severity", 3),
                "entry_points": [],
                "targets": [],
                "operational": [],
                "likelihood": 1,
            }
            strategic.append(ss)
            strategic_of[key] = ss
        entry = s.hops[0].asset_name
        if entry not in ss["entry_points"]:
            ss["entry_points"].append(entry)
        if s.target_asset not in ss["targets"]:
            ss["targets"].append(s.target_asset)

        v = likelihood_of(s)
        phases: Dict[str, List[Dict[str, str]]] = {p: [] for p in PHASES}
        steps = []
        last = len(s.hops) - 1
        for idx, hop in enumerate(s.hops):
            techs = _hop_techniques(hop, hop_techniques)
            position = "single" if last == 0 else ("entry" if idx == 0 else ("target" if idx == last else "intermediate"))
            steps.append({
                "asset": hop.asset_name,
                "position": position,
                "dataflow": hop.dataflow_name,
                "protocol": hop.protocol,
                "techniques": [{"id": t.id, "name": t.name} for t in techs],
            })
            for t in techs:
                phase = phase_of(t.tactics, position)
                if not any(x["id"] == t.id for x in phases[phase]):
                    phases[phase].append({"id": t.id, "name": t.name, "asset": hop.asset_name})
        so = {
            "id": f"OS-{len(operational) + 1:02d}",
            "strategic": ss["id"],
            "gdaf_id": s.scenario_id,
            "risk_origin": s.actor_name,
            "entry_actor": s.entry_point,
            "route": [h.asset_name for h in s.hops],
            "steps": steps,
            "phases": phases,
            "likelihood": v,
            "likelihood_label": f"V{v} {labels['likelihood'][v]}",
            "gdaf_risk_level": s.risk_level,
            "path_score": round(float(s.path_score), 2),
            "path_probability": round(float(getattr(s, "path_probability", 0.0) or 0.0), 3),
            "detection_coverage": round(float(getattr(s, "detection_coverage", 0.0) or 0.0), 2),
        }
        operational.append(so)
        ss["operational"].append(so["id"])
        ss["likelihood"] = max(ss["likelihood"], v)

    stakeholders = _stakeholders(context, threat_model, scenarios)
    for ss in strategic:
        ss["likelihood_label"] = f"V{ss['likelihood']} {labels['likelihood'][ss['likelihood']]}"
        ss["stakeholders"] = [st["name"] for st in stakeholders
                              if any(e in st["elements"] for e in ss["entry_points"])]

    # ── Workshop 5 ────────────────────────────────────────────────────────────
    fixes = greedy_fixes(scenarios, measures)
    cut_ids = set()
    measure_rows = []
    for fix in fixes:
        cut_here = []
        techs: List[str] = []
        for s in scenarios:
            nodes, flows = _route(s)
            if (fix["kind"] == "node" and fix["name"] in nodes) or (fix["kind"] == "dataflow" and fix["name"] in flows):
                cut_here.append(s.scenario_id)
                for hop in s.hops:
                    if (fix["kind"] == "node" and hop.asset_name == fix["name"]) or \
                       (fix["kind"] == "dataflow" and hop.dataflow_name == fix["name"]):
                        techs.extend(t.id for t in _hop_techniques(hop, hop_techniques))
        cut_ids.update(cut_here)
        measure_rows.append({
            "kind": fix["kind"],
            "name": fix["name"],
            "scenarios_cut": fix["scenarios"],
            "cumulative_share": fix["cumulative_cut_share"],
            "countermeasures": _countermeasures(dict.fromkeys(techs)),
        })

    gdaf_of_os = {so["id"]: so["gdaf_id"] for so in operational}
    v_of_os = {so["id"]: so["likelihood"] for so in operational}
    risks = []
    grid = {(g, v): [] for g in range(1, 5) for v in range(1, 5)}
    residual_grid = {(g, v): [] for g in range(1, 5) for v in range(1, 5)}
    for i, ss in enumerate(sorted(strategic, key=lambda x: (-x["severity"] * x["likelihood"], x["id"])), 1):
        g, v = ss["severity"], ss["likelihood"]
        remaining = [v_of_os[o] for o in ss["operational"] if gdaf_of_os[o] not in cut_ids]
        rv = max(remaining) if remaining else 1  # EBIOS never takes a likelihood to zero
        techs = [t["id"] for so in operational if so["strategic"] == ss["id"]
                 for step in so["steps"] for t in step["techniques"]]
        level, residual = risk_level(g, v, thresholds), risk_level(g, rv, thresholds)
        risk = {
            "id": f"R{i:02d}",
            "strategic": ss["id"],
            "label": f"{ss['risk_origin']} → {ss['target_objective']}",
            "feared_event": ss["feared_event"],
            "severity": g,
            "likelihood": v,
            "level": level,
            "level_label": labels["risk"][level],
            "residual_likelihood": rv,
            "residual_level": residual,
            "residual_level_label": labels["risk"][residual],
            "paths": len(ss["operational"]),
            "paths_cut": len(ss["operational"]) - len(remaining),
            "countermeasures": _countermeasures(dict.fromkeys(techs)),
        }
        risks.append(risk)
        grid[(g, v)].append(risk["id"])
        residual_grid[(g, rv)].append(risk["id"])

    def _grid_rows(cells: Dict[Tuple[int, int], List[str]]) -> List[Dict[str, Any]]:
        return [{"severity": g,
                 "cells": [{"likelihood": v, "risks": cells[(g, v)], "level": risk_level(g, v, thresholds)}
                           for v in range(1, 5)]}
                for g in range(4, 0, -1)]

    workshop5 = {
        "risk_thresholds": thresholds,
        "risks": risks,
        "risk_map": _grid_rows(grid),
        "residual_risk_map": _grid_rows(residual_grid),
        "measures": measure_rows,
        "share_of_paths_cut": round(len(cut_ids) / len(scenarios), 3) if scenarios else 0.0,
    }

    return {
        "method": "EBIOS Risk Manager",
        "lang": lang,
        "labels": {k: ({str(i): x for i, x in v.items()} if isinstance(v, dict) else v)
                   for k, v in labels.items()},
        "model_name": str(getattr(getattr(threat_model, "tm", None), "name", "") or ""),
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "estimated_values": sorted({fe["id"] for fe in events if fe["source"] == "estimated"}),
        "workshop1": workshop1,
        "workshop2": {"risk_origins": risk_origins},
        "workshop3": {"stakeholders": stakeholders, "strategic_scenarios": strategic},
        "workshop4": {"operational_scenarios": operational},
        "workshop5": workshop5,
    }
