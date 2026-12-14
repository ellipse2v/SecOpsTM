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
   paths (choke points) with the report's own measures for the threats on them and
   D3FEND countermeasures (config/treatment_priorities.yaml puts first the one that
   removes the technique's precondition, e.g. MFA for valid accounts), recovery
   measures for availability feared events of severity G3-G4, and the residual risk.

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
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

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
        "nature": {"information": "Information", "process": "Processus", "": "Non précisée"},
        "criteria": {"D": "Disponibilité", "I": "Intégrité", "C": "Confidentialité", "T": "Traçabilité"},
        "effort": {"low": "Faible", "medium": "Moyenne", "high": "Élevée"},
        "priority": {"quick_win": "Quick win", "major": "Projet structurant",
                     "complement": "Complément", "recover": "Reprise", "reconsider": "À reconsidérer"},
        "measure_source": {"threat": "Mesure du rapport", "d3fend": "D3FEND", "recover": "Reprise (D3FEND)"},
        "zone": {"danger": "Danger", "control": "Contrôle", "watch": "Veille"},
        "consistency": {"aligned": "Cohérent", "ebios_lower": "À revoir : menace CRITICAL sur un risque acceptable",
                        "ebios_higher": "À revoir : risque inacceptable sans menace au-dessus de MEDIUM",
                        "no_threats": "Aucune menace du rapport sur ces chemins",
                        "legitimate_access": "À revoir : risque jugé acceptable alors que la source de risque "
                                             "entre avec un compte légitime",
                        "": ""},
        "baseline_status": "à évaluer",
        "severity_def": {
            4: "Incapacité d'assurer tout ou partie de l'activité, impacts graves possibles sur la sécurité "
               "des personnes et des biens ; l'organisation ne surmontera vraisemblablement pas la situation.",
            3: "Forte dégradation de l'activité, impacts significatifs possibles sur la sécurité des personnes "
               "et des biens ; l'organisation surmontera la situation avec de sérieuses difficultés.",
            2: "Dégradation de l'activité sans impact sur la sécurité des personnes et des biens ; "
               "l'organisation surmontera la situation malgré quelques difficultés.",
            1: "Aucun impact opérationnel ni sur la sécurité des personnes et des biens ; l'organisation "
               "surmontera la situation sans trop de difficultés.",
        },
        "likelihood_def": {
            4: "La source de risque va certainement atteindre son objectif par l'un des modes opératoires "
               "envisagés. Chemin GDAF de niveau CRITICAL.",
            3: "La source de risque va probablement atteindre son objectif. Chemin GDAF de niveau HIGH.",
            2: "La source de risque est susceptible d'atteindre son objectif. Chemin GDAF de niveau MEDIUM.",
            1: "La source de risque a peu de chances d'atteindre son objectif. Chemin GDAF de niveau LOW.",
        },
        "effort_def": {
            "low": "Configuration ou règle sur l'existant, quelques jours, sans achat.",
            "medium": "Projet d'équipe : déploiement d'un outil, d'une supervision ou d'une segmentation.",
            "high": "Changement d'architecture ou de matériel, ou élément sans voie de mise à jour (segment spatial).",
        },
    },
    "en": {
        "severity": {1: "Minor", 2: "Significant", 3: "Serious", 4: "Critical"},
        "likelihood": {1: "Unlikely", 2: "Likely", 3: "Very likely", 4: "Almost certain"},
        "pertinence": {"high": "High", "medium": "Medium", "low": "Low"},
        "risk": {"high": "Unacceptable", "medium": "To be treated", "low": "Acceptable"},
        "phase": {"know": "Know", "enter": "Get in", "find": "Find", "exploit": "Exploit"},
        "source": {"declared": "declared", "estimated": "estimated"},
        "nature": {"information": "Information", "process": "Process", "": "Not stated"},
        "criteria": {"D": "Availability", "I": "Integrity", "C": "Confidentiality", "T": "Traceability"},
        "effort": {"low": "Low", "medium": "Medium", "high": "High"},
        "priority": {"quick_win": "Quick win", "major": "Major project",
                     "complement": "Complement", "recover": "Recovery", "reconsider": "Reconsider"},
        "measure_source": {"threat": "Report measure", "d3fend": "D3FEND", "recover": "Recovery (D3FEND)"},
        "zone": {"danger": "Danger", "control": "Control", "watch": "Watch"},
        "consistency": {"aligned": "Consistent", "ebios_lower": "Review: CRITICAL threat on an acceptable risk",
                        "ebios_higher": "Review: unacceptable risk with no threat above MEDIUM",
                        "no_threats": "No report threat on these paths",
                        "legitimate_access": "Review: rated acceptable while the risk origin gets in "
                                             "with a legitimate account",
                        "": ""},
        "baseline_status": "to be assessed",
        "severity_def": {
            4: "Unable to carry out all or part of the activity, possible serious impact on the safety of "
               "people and property; the organisation will probably not overcome the situation.",
            3: "Heavy degradation of the activity, possible significant impact on the safety of people and "
               "property; the organisation will overcome the situation with serious difficulty.",
            2: "Degraded activity with no impact on the safety of people and property; the organisation "
               "will overcome the situation despite some difficulty.",
            1: "No operational impact and no impact on the safety of people and property; the organisation "
               "will overcome the situation without much difficulty.",
        },
        "likelihood_def": {
            4: "The risk origin will certainly reach its objective through one of the operating modes "
               "considered. GDAF path of level CRITICAL.",
            3: "The risk origin will probably reach its objective. GDAF path of level HIGH.",
            2: "The risk origin may reach its objective. GDAF path of level MEDIUM.",
            1: "The risk origin is unlikely to reach its objective. GDAF path of level LOW.",
        },
        "effort_def": {
            "low": "Configuration or rule on what exists, a few days, nothing to buy.",
            "medium": "Team project: deploying a tool, monitoring or segmentation.",
            "high": "Architecture or hardware change, or an element with no update path (space segment).",
        },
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


def _supporting_assets(threat_model: Any,
                       index: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> List[Dict[str, Any]]:
    assets = []
    for server in getattr(threat_model, "servers", []) or []:
        boundary, trusted = _boundary_info(server)
        name = server.get("name", "")
        summary = threat_summary((index or {}).get(name, []))
        assets.append({"name": name, "kind": "server", "type": server.get("type", ""),
                       "boundary": boundary, "trusted": trusted,
                       "threats": summary["total"], "threats_max_level": summary["max_level"]})
    data_objects = getattr(threat_model, "data_objects", {}) or {}
    items = data_objects.values() if isinstance(data_objects, dict) else data_objects
    for data in items:
        name = getattr(data, "name", "") or str(data)
        classification = getattr(getattr(data, "classification", None), "name", "") or ""
        assets.append({"name": name, "kind": "data", "type": classification, "boundary": "", "trusted": None,
                       "threats": 0, "threats_max_level": ""})
    return assets


_CRITERIA_WORDS = {
    "d": "D", "a": "D", "availability": "D", "disponibilite": "D", "disponibilité": "D",
    "i": "I", "integrity": "I", "integrite": "I", "intégrité": "I",
    "c": "C", "confidentiality": "C", "confidentialite": "C", "confidentialité": "C",
    "t": "T", "traceability": "T", "tracabilite": "T", "traçabilité": "T", "accountability": "T",
}

# Final tactic of an objective -> DICT criteria it breaches, when the feared event does
# not declare them.
_CRITERIA_OF_TACTIC = {
    "impact": ["D", "I"],
    "exfiltration": ["C"], "collection": ["C"], "credential-access": ["C"], "reconnaissance": ["C"],
    "defense-evasion": ["T"],
}


def parse_criteria(value: Any) -> List[str]:
    """['D', 'integrity', 'C'] or 'DIC' -> ['D', 'I', 'C'] (ordered D, I, C, T)."""
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else (
        list(str(value)) if re.fullmatch(r"[DICTdict]+", str(value).strip()) else [value])
    found = {_CRITERIA_WORDS.get(str(x).strip().lower()) for x in items}
    return [c for c in "DICT" if c in found]


def estimate_criteria(objectives: Iterable[Dict[str, Any]]) -> List[str]:
    found = set()
    for obj in objectives:
        tactic = str(obj.get("mitre_final_tactic") or obj.get("attacker_intent") or "").lower()
        found.update(_CRITERIA_OF_TACTIC.get(tactic, ["I"]))
    return [c for c in "DICT" if c in found] or ["I"]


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
        criteria = parse_criteria(fe.get("criteria"))
        event = {
            "id": str(fe.get("id") or f"FE-{i:02d}"),
            "name": str(fe.get("name", "")),
            "business_value": str(fe.get("business_value", "")),
            "impacts": [str(x) for x in (fe.get("impacts") or [])],
            "severity": sev or 3,
            "source": "declared" if sev else "estimated",
            "criteria": criteria,
            "criteria_source": "declared" if criteria else "estimated",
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
            "criteria": [],
            "criteria_source": "estimated",
            "objectives": [oid],
        }
        events.append(event)
        by_id[event["id"]] = event
        link[oid] = event["id"]
    objectives_by_id = {str(o.get("id", "")): o for o in objectives}
    for event in events:
        if not event["criteria"]:
            event["criteria"] = estimate_criteria(objectives_by_id[o] for o in event["objectives"]
                                                  if o in objectives_by_id)
    return events, link


_INFORMATION_HINTS = ("data", "information", "telemetry", "record", "database", "file", "document",
                      "confidential", "secret", "key", "credential", "donnée", "fichier", "télémesure")


def _nature(value: Any) -> str:
    v = str(value or "").strip().lower()
    if v in ("information", "info", "data", "donnée", "données"):
        return "information"
    if v in ("process", "processus", "service", "mission", "activity", "activité"):
        return "process"
    return ""


def _business_values(context: Dict[str, Any], events: List[Dict[str, Any]],
                     objectives: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Declared ``business_values`` first, then the feared events' and ``business_goals_to_protect``.

    A business value is an information or a process (EBIOS RM). Undeclared ones get
    a nature guessed from their name, flagged as estimated.
    """
    values: Dict[str, Dict[str, Any]] = {}
    alias: Dict[str, str] = {}
    for bv in context.get("business_values") or []:
        if not isinstance(bv, dict) or not bv.get("name"):
            continue
        name = str(bv["name"])
        nature = _nature(bv.get("nature"))
        values[name] = {"id": str(bv.get("id") or ""), "name": name, "nature": nature,
                        "nature_source": "declared" if nature else "estimated",
                        "description": " ".join(str(bv.get("description", "")).split()),
                        "supporting_assets": [str(a) for a in bv.get("supporting_assets") or []]}
        if bv.get("id"):
            alias[str(bv["id"])] = name
    for goal in context.get("business_goals_to_protect") or []:
        goal = str(goal).strip()
        if goal and goal not in values:
            values[goal] = {"id": "", "name": goal, "nature": "", "nature_source": "estimated",
                            "description": "", "supporting_assets": []}
    for fe in events:
        name = alias.get(fe["business_value"], fe["business_value"])
        fe["business_value"] = name
        if not name:
            continue
        entry = values.setdefault(name, {"id": "", "name": name, "nature": "", "nature_source": "estimated",
                                         "description": "", "supporting_assets": []})
        for oid in fe["objectives"]:
            for asset in objectives.get(oid, {}).get("target_asset_names", []) or []:
                if asset not in entry["supporting_assets"]:
                    entry["supporting_assets"].append(asset)
    out = list(values.values())
    for i, v in enumerate(out, 1):
        v["id"] = v["id"] or f"BV-{i:02d}"
        if not v["nature"]:
            low = v["name"].lower()
            v["nature"] = "information" if any(h in low for h in _INFORMATION_HINTS) else "process"
    ids = {v["name"]: v["id"] for v in out}
    for fe in events:
        fe["business_value_id"] = ids.get(fe["business_value"], "")
    return out


def _actor_pertinence(actor: Dict[str, Any]) -> str:
    declared = str(actor.get("pertinence", "")).lower()
    if declared in ("high", "medium", "low"):
        return declared
    return _SOPHISTICATION_PERTINENCE.get(str(actor.get("sophistication", "medium")).lower(), "medium")


DEFAULT_STAKEHOLDER_ZONES = {"danger": 3.0, "control": 1.5}  # threat level thresholds


def stakeholder_zone(threat: Optional[float], zones: Optional[Dict[str, float]] = None) -> str:
    z = {**DEFAULT_STAKEHOLDER_ZONES, **(zones or {})}
    if threat is None:
        return ""
    if threat >= float(z["danger"]):
        return "danger"
    if threat >= float(z["control"]):
        return "control"
    return "watch"


def _rating(value: Any) -> Optional[float]:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return v if 1 <= v <= 4 else None


def _threat_calc(dep: float, pen: float, mat: float, trust: float) -> Dict[str, float]:
    exposure, reliability = dep * pen, mat * trust
    return {"dependency": dep, "penetration": pen, "maturity": mat, "trust": trust,
            "exposure": round(exposure, 2), "reliability": round(reliability, 2),
            "threat_level": round(exposure / reliability, 2)}


def _flow_endpoints(flow: Any) -> Tuple[str, str]:
    return (str(getattr(getattr(flow, "source", None), "name", "") or ""),
            str(getattr(getattr(flow, "sink", None), "name", "") or ""))


def _estimate_stakeholder(element: str, threat_model: Any, trusted: Dict[str, bool]) -> Dict[str, float]:
    """EBIOS ratings guessed from the model for an undeclared stakeholder.

    Dependency: number of dataflows between the element and trusted elements.
    Penetration: 1, plus one per such flow that is unauthenticated or unencrypted.
    Maturity and trust: 2 (unknown), to be rated with the stakeholder.
    """
    flows = 0
    weak = 0
    for flow in getattr(threat_model, "dataflows", []) or []:
        src, dst = _flow_endpoints(flow)
        other = dst if src == element else (src if dst == element else None)
        if other is None or not trusted.get(other):
            continue
        flows += 1
        if not getattr(flow, "is_authenticated", False) or not getattr(flow, "is_encrypted", False):
            weak += 1
    return _threat_calc(float(min(4, max(1, flows))), float(min(4, 1 + weak)), 2.0, 2.0)


def _stakeholders(context: Dict[str, Any], threat_model: Any, scenarios: List[Any],
                  zones: Dict[str, float]) -> List[Dict[str, Any]]:
    """Ecosystem stakeholders with the EBIOS threat level and its calculation.

    Declared ones (``stakeholders:``) use their own ratings; otherwise the path entry
    points outside the trusted boundaries are rated from the model and flagged.
    """
    elements = list(getattr(threat_model, "servers", []) or []) + list(getattr(threat_model, "actors", []) or [])
    by_name = {e.get("name"): e for e in elements}
    trusted = {name: bool(_boundary_info(e)[1]) for name, e in by_name.items()}
    used_entries: Dict[str, int] = defaultdict(int)
    for s in scenarios:
        hops = getattr(s, "hops", None) or []
        if hops:
            used_entries[hops[0].asset_name] += 1
    out = []
    for st in context.get("stakeholders") or []:
        if not isinstance(st, dict):
            continue
        names = [str(e) for e in (st.get("elements") or [])]
        ratings = [_rating(st.get(k)) for k in ("dependency", "penetration", "maturity", "trust")]
        calc = _threat_calc(*ratings) if all(r is not None for r in ratings) else None
        out.append({
            "name": str(st.get("name", "")), "category": str(st.get("category", "")), "elements": names,
            "calc": calc, "threat_level": calc["threat_level"] if calc else None,
            "zone": stakeholder_zone(calc["threat_level"] if calc else None, zones),
            "source": "declared", "scenarios": sum(n for e, n in used_entries.items() if e in names),
        })
    if out:
        return out
    for name, count in sorted(used_entries.items(), key=lambda kv: (-kv[1], kv[0])):
        if trusted.get(name):
            continue  # an entry inside a trusted boundary is not an ecosystem party
        element = by_name.get(name, {})
        calc = _estimate_stakeholder(name, threat_model, trusted)
        out.append({
            "name": name, "category": element.get("type", "actor") if element else "",
            "elements": [name], "boundary": _boundary_info(element)[0] if element else "",
            "calc": calc, "threat_level": calc["threat_level"], "zone": stakeholder_zone(calc["threat_level"], zones),
            "source": "estimated", "scenarios": count,
        })
    return out


# Implementation effort of a D3FEND countermeasure: by id, then by D3FEND tactic.
# Low = configuration on what exists; high = hardware or architecture change.
_EFFORT_BY_ID = {
    "D3-SPP": "low", "D3-SCP": "low", "D3-SU": "low", "D3-EF": "low", "D3-ACH": "low", "D3-CH": "low", "D3-ITF": "low", "D3-OTF": "low",
    "D3-HCI": "low", "D3-SWI": "low", "D3-AI": "low", "D3-NM": "low", "D3-ANET": "low", "D3-UAP": "low",
    "D3-LFP": "low", "D3-SU": "low", "D3-DTP": "low", "D3-RAC": "low", "D3-ANCI": "low",
    "D3-MFA": "medium", "D3-NI": "medium", "D3-BDI": "medium", "D3-EAL": "medium", "D3-MAN": "medium",
    "D3-TBI": "high", "D3-RH": "high", "D3-FV": "high", "D3-BA": "high", "D3-DE": "high", "D3-DO": "high",
    "D3-FEMC": "high", "D3-FBA": "high", "D3-SFV": "high", "D3-DKP": "high", "D3-PSEP": "high",
    "D3-DA": "high", "D3-HBPI": "high",
}
_EFFORT_BY_TACTIC = {"Model": "low", "Harden": "medium", "Isolate": "medium", "Detect": "medium",
                     "Evict": "medium", "Restore": "medium", "Deceive": "high"}
_EFFORT_ORDER = ["low", "medium", "high"]


def measure_effort(countermeasure: Dict[str, Any], segment: str = "",
                   overrides: Optional[Dict[str, str]] = None) -> str:
    """Effort to implement a countermeasure; one level up on the space segment (no patch path)."""
    cid = str(countermeasure.get("id", ""))
    effort = (overrides or {}).get(cid) or _EFFORT_BY_ID.get(cid) or \
        _EFFORT_BY_TACTIC.get(str(countermeasure.get("tactic", "")), "medium")
    if effort not in _EFFORT_ORDER:
        effort = "medium"
    if segment == "space" and effort != "high":
        effort = _EFFORT_ORDER[_EFFORT_ORDER.index(effort) + 1]
    return effort


def priority_of(effort: str, gain_share: float, high_gain: float = 0.25) -> str:
    """Effort x gain quadrant: quick win, major project, complement, reconsider."""
    high = gain_share >= high_gain
    if effort == "low":
        return "quick_win" if high else "complement"
    if effort == "medium":
        return "major" if high else "complement"
    return "major" if high else "reconsider"


_NARRATIVE = {
    "fr": {
        "strategic": "{ro}{soph} vise « {obj} ». {entry_sentence} Depuis là, il atteint {targets}{bv}, "
                     "ce qui provoque l'événement redouté « {fe} » ({sev}, {crit}). "
                     "{n} mode(s) opératoire(s) trouvé(s), le plus vraisemblable en {v}.",
        "entry_one": "Il entre par {entries}{via}.",
        "via": " (opéré par {who})",
        "bv": ", support de la valeur métier « {bv} »",
        "soph": " (sophistication {s})",
        "step_entry": "{asset} : {actor} y accède depuis {entry}{flow}.",
        "step_next": "{asset} : il rebondit depuis {prev}{flow}.",
        "step_target": "{asset} (cible) : il l'atteint depuis {prev}{flow}.",
        "flow": " par le flux {name} ({proto}{props})",
        "plain": "en clair", "noauth": "non authentifié", "enc": "chiffré", "auth": "authentifié",
        "techniques": " Techniques : {t}.",
        "outcome": "Résultat : « {fe} ».",
    },
    "en": {
        "strategic": "{ro}{soph} targets “{obj}”. {entry_sentence} From there it reaches {targets}{bv}, "
                     "which causes the feared event “{fe}” ({sev}, {crit}). "
                     "{n} operating mode(s) found, the most likely at {v}.",
        "entry_one": "It gets in through {entries}{via}.",
        "via": " (operated by {who})",
        "bv": ", which supports the business value “{bv}”",
        "soph": " (sophistication {s})",
        "step_entry": "{asset}: {actor} reaches it from {entry}{flow}.",
        "step_next": "{asset}: it moves on from {prev}{flow}.",
        "step_target": "{asset} (target): it reaches it from {prev}{flow}.",
        "flow": " through dataflow {name} ({proto}{props})",
        "plain": "not encrypted", "noauth": "not authenticated", "enc": "encrypted", "auth": "authenticated",
        "techniques": " Techniques: {t}.",
        "outcome": "Outcome: “{fe}”.",
    },
}


def _flow_text(step: Dict[str, Any], words: Dict[str, str]) -> str:
    if not step.get("dataflow") or str(step["dataflow"]).startswith("internal:"):
        return ""
    props = [words["enc"] if step.get("encrypted") else words["plain"],
             words["auth"] if step.get("authenticated") else words["noauth"]]
    proto = str(step.get("protocol") or "?").upper()
    return words["flow"].format(name=step["dataflow"], proto=proto, props=", " + ", ".join(props))


def writeup(so: Dict[str, Any], fe_name: str, lang: str) -> List[str]:
    """Step-by-step account of an operational scenario, like a CTF write-up."""
    words = _NARRATIVE[lang]
    lines = []
    prev = ""
    for i, step in enumerate(so["steps"]):
        key = "step_entry" if i == 0 else ("step_target" if i == len(so["steps"]) - 1 else "step_next")
        line = words[key].format(asset=step["asset"], actor=so["risk_origin"], prev=prev, entry=so["entry_actor"],
                                 flow=_flow_text(step, words))
        if step["techniques"]:
            line += words["techniques"].format(t=", ".join(f"{t['id']} {t['name']}" for t in step["techniques"]))
        lines.append(line)
        prev = step["asset"]
    lines.append(words["outcome"].format(fe=fe_name))
    return lines


def strategic_narrative(ss: Dict[str, Any], fe: Dict[str, Any], sophistication: str,
                        labels: Dict[str, Any], lang: str) -> str:
    words = _NARRATIVE[lang]
    via = words["via"].format(who=", ".join(ss["stakeholders"])) if ss["stakeholders"] else ""
    return words["strategic"].format(
        ro=ss["risk_origin"],
        soph=words["soph"].format(s=sophistication) if sophistication else "",
        obj=ss["target_objective"],
        entry_sentence=words["entry_one"].format(entries=", ".join(ss["entry_points"]), via=via),
        targets=", ".join(ss["targets"]),
        bv=words["bv"].format(bv=ss["business_value"]) if ss["business_value"] else "",
        fe=fe.get("name", ss["feared_event"]),
        sev=f"G{ss['severity']} {labels['severity'][ss['severity']]}",
        crit=", ".join(labels["criteria"][c] for c in fe.get("criteria", [])),
        n=len(ss["operational"]),
        v=f"V{ss['likelihood']}",
    )


def _attack_ids_for(technique_id: str) -> List[str]:
    """ATT&CK ids to look up D3FEND for: the id itself, or the ATT&CK techniques
    whose SPARTA equivalent it is (D3FEND has no SPARTA mapping)."""
    if technique_id.startswith("T"):
        return [technique_id]
    table = load_crosswalk().get("attack_to_sparta") or {}
    return sorted(a for a, sparta in table.items() if technique_id in (sparta or []))


_PRIORITIES_FILE = Path(__file__).resolve().parent.parent / "config" / "treatment_priorities.yaml"


@lru_cache(maxsize=1)
def treatment_priorities() -> Dict[str, Any]:
    """config/treatment_priorities.yaml: countermeasures that go first, recovery ones."""
    try:
        raw = yaml.safe_load(_PRIORITIES_FILE.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        raw = {}
    return {
        "priority": {str(k).upper(): [str(c) for c in v or []]
                     for k, v in (raw.get("priority_countermeasures") or {}).items()},
        "recover": [str(c) for c in raw.get("recover_countermeasures") or []],
    }


def _priority_ids(technique_ids: Iterable[str]) -> List[str]:
    table = treatment_priorities()["priority"]
    out: List[str] = []
    for tid in technique_ids:
        tid = str(tid).upper()
        for d3f in table.get(tid) or table.get(tid.split(".")[0]) or []:
            if d3f not in out:
                out.append(d3f)
    return out


def _cm(d3f_id: str) -> Optional[Dict[str, Any]]:
    c = d3fend_mapping.countermeasure(d3f_id)
    if not c:
        return None
    return {"id": c["id"], "name": c["name"], "tactic": c.get("tactic", ""), "url": c.get("url", "")}


def _countermeasures(technique_ids: Iterable[str], limit: int = 3) -> List[Dict[str, Any]]:
    """D3FEND countermeasures for these techniques: first those that remove a technique's
    precondition (config/treatment_priorities.yaml), then those linked to the most of
    the techniques."""
    technique_ids = list(dict.fromkeys(technique_ids))
    attack = [a for t in technique_ids for a in _attack_ids_for(t)]
    picked = [c for c in (_cm(i) for i in _priority_ids(attack)) if c][:limit]
    for c in d3fend_mapping.countermeasures_for_many(attack, limit=limit + len(picked)):
        if len(picked) >= limit:
            break
        if all(p["id"] != c["id"] for p in picked):
            picked.append({"id": c["id"], "name": c["name"], "tactic": c.get("tactic", ""), "url": c.get("url", "")})
    return picked


def _hop_techniques(hop: Any, n: int) -> List[Any]:
    return list(getattr(hop, "techniques", []) or [])[:n]


_THREAT_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _base_technique(technique_id: str) -> str:
    return str(technique_id).split(".")[0].upper()


def _threat_ref(threat: Dict[str, Any]) -> Dict[str, Any]:
    severity = threat.get("severity") or {}
    if not isinstance(severity, dict):
        severity = {"level": str(severity)}
    level = str(severity.get("level", "") or "").upper()
    try:
        score = float(severity.get("score") or 0.0)
    except (TypeError, ValueError):
        score = 0.0
    techniques = []
    for t in threat.get("mitre_techniques") or []:
        tid = t.get("id") if isinstance(t, dict) else t
        if tid:
            techniques.append(_base_technique(tid))
    return {
        "id": str(threat.get("id", "")),
        "target": str(threat.get("target", "")),
        "stride": str(threat.get("stride_category", "")),
        "level": level if level in _THREAT_LEVELS else "",
        "score": round(score, 1),
        "techniques": list(dict.fromkeys(techniques)),
        "description": " ".join(str(threat.get("description", "")).split())[:200],
        "measures": [" ".join(str(m).split())[:300] for m in threat.get("mitigations") or []
                     if isinstance(m, str) and m.strip()],
    }


def threat_index(threats: Optional[Iterable[Dict[str, Any]]]) -> Dict[str, List[Dict[str, Any]]]:
    """Threats of the HTML/JSON report grouped by target (element or dataflow name).

    Only threats that carry a report id (``T-0001``) are kept: an id is what lets the
    EBIOS deliverable point at the same row of the main report.
    """
    index: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for threat in threats or []:
        if not isinstance(threat, dict) or not threat.get("id"):
            continue
        ref = _threat_ref(threat)
        if ref["target"]:
            index[ref["target"]].append(ref)
    return index


def linked_threats(index: Dict[str, List[Dict[str, Any]]], names: Iterable[str],
                   technique_ids: Iterable[str] = (), focus: Iterable[str] = ()) -> List[Dict[str, Any]]:
    """Report threats on these elements/dataflows: those on a ``focus`` element (the
    scenario's targets) first, then those sharing an ATT&CK technique, then by score."""
    techs = {_base_technique(t) for t in technique_ids if t}
    focus = set(focus)
    seen: Dict[str, Dict[str, Any]] = {}
    for name in names:
        for ref in index.get(str(name), []):
            seen.setdefault(ref["id"], ref)
    return sorted(seen.values(),
                  key=lambda r: (r["target"] not in focus, not (techs & set(r["techniques"])),
                                 -r["score"], r["id"]))


def threat_summary(refs: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_level = {lvl: sum(1 for r in refs if r["level"] == lvl) for lvl in _THREAT_LEVELS}
    top = next((lvl for lvl in _THREAT_LEVELS if by_level[lvl]), "")
    return {"total": len(refs), "by_level": by_level, "max_level": top}


def threat_consistency(ebios_level: str, summary: Dict[str, Any]) -> str:
    """Cross-check of an EBIOS risk level with the severity of the report threats on its paths.

    ``ebios_lower``: risk rated acceptable while a CRITICAL threat sits on its paths
    (feared event of low severity, or unlikely path: worth a second look).
    ``ebios_higher``: risk rated unacceptable while no threat on its paths is above
    MEDIUM (the danger comes from the chain, not from one element).
    """
    if not summary.get("total"):
        return "no_threats"
    top = summary.get("max_level", "")
    if ebios_level == "low" and top == "CRITICAL":
        return "ebios_lower"
    if ebios_level == "high" and top in ("MEDIUM", "LOW"):
        return "ebios_higher"
    return "aligned"


_PLAN_LEVELS = ("CRITICAL", "HIGH")
# A report measure that shortens an incident rather than prevents it
_RECOVERY_WORDS = re.compile(
    r"\b(restor\w*|recover\w*|backups?|offline|spares?|manual\w*|by hand|fallback|second (?:path|means)|"
    r"rehears\w*|local (?:operation|operating|control)|break-glass|redundan\w*)\b", re.IGNORECASE)


def threat_measures(index: Dict[str, List[Dict[str, Any]]], names: Iterable[str],
                    limit: int = 3) -> List[Dict[str, Any]]:
    """The report's own measures for the threats on these elements and dataflows.

    HIGH and CRITICAL threats first (MEDIUM when there are none), by score. Each
    measure keeps the threats it comes from, so the plan links to the report rows.
    """
    refs: Dict[str, Dict[str, Any]] = {}
    for name in names:
        for ref in index.get(str(name), []):
            refs.setdefault(ref["id"], ref)
    ranked = sorted(refs.values(), key=lambda r: (-r["score"], r["id"]))
    chosen = [r for r in ranked if r["level"] in _PLAN_LEVELS] or [r for r in ranked if r["level"] == "MEDIUM"]
    out: List[Dict[str, Any]] = []
    for ref in chosen:
        for text in ref.get("measures") or []:
            same = next((m for m in out if m["name"].lower() == text.lower()), None)
            if same:
                same["threats"].append(ref["id"])
                continue
            if len(out) < limit:
                out.append({"name": text, "threats": [ref["id"]], "level": ref["level"]})
    return out


def business_validation(ebios_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Who validated workshop 1 with the business owners, from ``ebios_rm: business_validation``.

    ``business_validation: {by: "Head of operations", date: "2026-11-02"}`` (``note`` optional).
    Anything else, or nothing, means not validated.
    """
    raw = ebios_cfg.get("business_validation")
    if not isinstance(raw, dict) or not str(raw.get("by", "") or "").strip():
        return {"validated": False, "by": "", "date": "", "note": ""}
    return {"validated": True,
            "by": " ".join(str(raw.get("by", "")).split()),
            "date": " ".join(str(raw.get("date", "") or "").split()),
            "note": " ".join(str(raw.get("note", "") or "").split())}


def build_ebios_rm(
    threat_model: Any,
    scenarios: List[Any],
    context: Dict[str, Any],
    lang: str = "en",
    hop_techniques: int = 3,
    measures: int = 3,
    threats: Optional[List[Dict[str, Any]]] = None,
    step_threats: int = 5,
) -> Dict[str, Any]:
    """Return the five EBIOS RM workshops as a JSON-serialisable dict.

    ``threats`` is the threat list of the main report (with ``T-0001`` ids); when
    given, supporting assets, attack steps and risks point at those threats.
    """
    lang = lang if lang in LABELS else "en"
    index = threat_index(threats)
    referenced: Dict[str, Dict[str, Any]] = {}
    labels = LABELS[lang]
    context = context or {}
    scenarios = [s for s in (scenarios or []) if getattr(s, "hops", None)]
    objectives = {str(o.get("id", "")): o for o in context.get("attack_objectives") or []}
    actors = context.get("threat_actors") or []
    ebios_cfg = context.get("ebios_rm") or {}
    thresholds = {**DEFAULT_RISK_THRESHOLDS, **(ebios_cfg.get("risk_thresholds") or {})}
    zones = {**DEFAULT_STAKEHOLDER_ZONES, **(ebios_cfg.get("stakeholder_zones") or {})}
    effort_overrides = {str(k): str(v) for k, v in (ebios_cfg.get("measure_effort") or {}).items()}

    events, fe_of_objective = _feared_events(context)
    fe_by_id = {fe["id"]: fe for fe in events}
    for fe in events:
        fe["severity_label"] = f"G{fe['severity']} {labels['severity'][fe['severity']]}"
        fe["criteria_label"] = ", ".join(labels["criteria"][c] for c in fe["criteria"])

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
        "supporting_assets": _supporting_assets(threat_model, index),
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
            step_refs = linked_threats(index, [hop.asset_name] + ([hop.dataflow_name] if hop.dataflow_name else []),
                                       [t.id for t in techs])
            for r in step_refs[:step_threats]:
                referenced[r["id"]] = r
            steps.append({
                "threats": [r["id"] for r in step_refs[:step_threats]],
                "threats_total": len(step_refs),
                "asset": hop.asset_name,
                "position": position,
                "dataflow": hop.dataflow_name,
                "protocol": hop.protocol,
                "encrypted": bool(hop.is_encrypted),
                "authenticated": bool(hop.is_authenticated),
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
            # Credentials stolen on the way (phishing → device → login) rather than assumed
            "credential_chain": bool(getattr(s, "credential_chain", False)),
        }
        operational.append(so)
        ss["operational"].append(so["id"])
        ss["likelihood"] = max(ss["likelihood"], v)

    stakeholders = _stakeholders(context, threat_model, scenarios, zones)
    sophistication = {str(a.get("id", "")): str(a.get("sophistication", "")) for a in actors}
    for ss in strategic:
        ss["likelihood_label"] = f"V{ss['likelihood']} {labels['likelihood'][ss['likelihood']]}"
        ss["stakeholders"] = [st["name"] for st in stakeholders
                              if any(e in st["elements"] for e in ss["entry_points"])]
        fe = fe_by_id.get(ss["feared_event"], {})
        ss["criteria"] = list(fe.get("criteria", []))
        ss["narrative"] = strategic_narrative(ss, fe, sophistication.get(ss["risk_origin_id"], ""), labels, lang)
    ss_by_id = {ss["id"]: ss for ss in strategic}
    for so in operational:
        ss = ss_by_id[so["strategic"]]
        so["writeup"] = writeup(so, ss["feared_event_name"] or ss["target_objective"], lang)

    # ── Workshop 5 ────────────────────────────────────────────────────────────
    fixes = greedy_fixes(scenarios, measures)
    from threat_analysis.core.sparta_report import classify_segments  # noqa: PLC0415 (circular)
    try:
        segments = classify_segments(threat_model)
    except Exception:  # segment is only a hint for the effort
        segments = {}
    cut_ids = set()
    measure_rows = []
    for fix in fixes:
        cut_here = []
        techs: List[str] = []
        names = [fix["name"]]  # the element, and the flows that enter or leave it on the cut paths
        for s in scenarios:
            nodes, flows = _route(s)
            if (fix["kind"] == "node" and fix["name"] in nodes) or (fix["kind"] == "dataflow" and fix["name"] in flows):
                cut_here.append(s.scenario_id)
                for i, hop in enumerate(s.hops):
                    if (fix["kind"] == "node" and hop.asset_name == fix["name"]) or \
                       (fix["kind"] == "dataflow" and hop.dataflow_name == fix["name"]):
                        techs.extend(t.id for t in _hop_techniques(hop, hop_techniques))
                        names += [n for n in (hop.dataflow_name, hop.asset_name) if n]
                        if fix["kind"] == "node" and i + 1 < len(s.hops) and s.hops[i + 1].dataflow_name:
                            names.append(s.hops[i + 1].dataflow_name)
        cut_ids.update(cut_here)
        segment = segments.get(fix["name"], "") if fix["kind"] == "node" else ""
        gain = round(fix["scenarios"] / len(scenarios), 3) if scenarios else 0.0
        cms = [dict(c, source="d3fend") for c in _countermeasures(dict.fromkeys(techs), limit=measures)]
        # The report's measures for the threats on this element come first: they are
        # written for the element ("MFA and a jump host for the VPN"), D3FEND is generic.
        for m in reversed(threat_measures(index, dict.fromkeys(names), limit=measures)):
            cms.insert(0, {"id": m["threats"][0], "name": m["name"], "tactic": "", "url": "",
                           "source": "threat", "threats": m["threats"], "threat_level": m["level"]})
        for c in cms:
            c["effort"] = measure_effort(c, segment, effort_overrides) if c["source"] == "d3fend" else "medium"
            c["effort_estimated"] = c["source"] != "d3fend"
            c["effort_label"] = labels["effort"][c["effort"]]
            c["priority"] = priority_of(c["effort"], gain)
            c["priority_label"] = labels["priority"][c["priority"]]
            c["source_label"] = labels["measure_source"][c["source"]]
        measure_rows.append({
            "kind": fix["kind"],
            "name": fix["name"],
            "segment": segment,
            "scenarios_cut": fix["scenarios"],
            "gain_share": gain,
            "cumulative_share": fix["cumulative_cut_share"],
            "countermeasures": cms,
        })
    # Elements to treat for which neither the report nor D3FEND has a measure: an
    # empty plan line would read as "nothing to do".
    gaps = [m["name"] for m in measure_rows if not m["countermeasures"]]

    # Recovery: availability feared events of severity G3-G4 can still happen through a
    # path the model does not show; what shortens them is restoring their targets.
    recover_rows = []
    recover_targets: List[str] = []
    for ss in strategic:
        fe = fe_by_id.get(ss["feared_event"], {})
        if ss["severity"] >= 3 and "D" in (fe.get("criteria") or ["D"]):
            recover_targets += [t for t in ss["targets"] if t not in recover_targets]
    restore = [c for c in (_cm(i) for i in treatment_priorities()["recover"]) if c]
    for target in recover_targets:
        # The report's own recovery measures for this element (offline images, spares,
        # manual operation); the generic D3FEND restore ones only when it has none.
        texts = []
        for ref in sorted(index.get(target, []), key=lambda r: (-r["score"], r["id"])):
            for text in ref.get("measures") or []:
                if _RECOVERY_WORDS.search(text) and all(m["name"].lower() != text.lower() for m in texts):
                    texts.append({"name": text, "threats": [ref["id"]], "level": ref["level"]})
        items = [{"id": m["threats"][0], "name": m["name"], "tactic": "", "url": "", "source": "threat",
                  "threats": m["threats"], "threat_level": m["level"]} for m in texts[:2]]
        if not items:
            items = [dict(c, source="recover") for c in restore]
        for c in items:
            c.update({
                "element": target, "kind": "node", "scenarios_cut": 0, "gain_share": 0.0,
                "effort": measure_effort(c, segments.get(target, ""), effort_overrides) if c["source"] != "threat" else "medium",
                "effort_estimated": c["source"] == "threat",
                "priority": "recover",
                "priority_label": labels["priority"]["recover"],
                "source_label": labels["measure_source"][c["source"]],
            })
            c["effort_label"] = labels["effort"][c["effort"]]
            recover_rows.append(c)

    _order = {"quick_win": 0, "major": 1, "complement": 2, "recover": 3, "reconsider": 4}
    _source_order = {"threat": 0, "d3fend": 1, "recover": 2}
    action_plan = sorted(
        [{"element": m["name"], "kind": m["kind"], "scenarios_cut": m["scenarios_cut"],
          "gain_share": m["gain_share"], **c} for m in measure_rows for c in m["countermeasures"]]
        + recover_rows,
        key=lambda a: (_order[a["priority"]], -a["scenarios_cut"], a["element"],
                       _source_order.get(a.get("source", ""), 9), _EFFORT_ORDER.index(a["effort"]), a["id"]),
    )

    refs_by_id = {r["id"]: r for refs in index.values() for r in refs}
    for a in action_plan:
        for tid in a.get("threats") or []:
            if tid in refs_by_id:
                referenced[tid] = refs_by_id[tid]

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
        names = {n for so in operational if so["strategic"] == ss["id"]
                 for step in so["steps"] for n in (step["asset"], step["dataflow"]) if n}
        risk_refs = linked_threats(index, sorted(names), techs, focus=ss["targets"])
        summary = threat_summary(risk_refs)
        for r in risk_refs[:step_threats]:
            referenced[r["id"]] = r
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
            "threats": [r["id"] for r in risk_refs[:step_threats]],
            "threat_summary": summary,
            "consistency": threat_consistency(level, summary) if index else "",
        }
        if level == "low" and any(so["steps"] and so["steps"][0]["authenticated"]
                                  for so in operational if so["strategic"] == ss["id"]):
            # The origin enters through a login flow, i.e. with an account the
            # organisation gave it (experimenter, contractor): a path score cannot say
            # how likely its misuse is, so an "acceptable" rating needs a human look.
            risk["consistency"] = "legitimate_access"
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
        "stakeholder_zones": zones,
        "risks": risks,
        "risk_map": _grid_rows(grid),
        "residual_risk_map": _grid_rows(residual_grid),
        "measures": measure_rows,
        "action_plan": action_plan,
        "quick_wins": sum(1 for a in action_plan if a["priority"] == "quick_win"),
        "gaps": gaps,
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
        "estimated": {
            "severity": sorted(fe["id"] for fe in events if fe["source"] == "estimated"),
            "criteria": sorted(fe["id"] for fe in events if fe["criteria_source"] == "estimated"),
            "nature": [v["id"] for v in workshop1["business_values"] if v["nature_source"] == "estimated"],
            "stakeholders": any(st["source"] == "estimated" for st in stakeholders),
        },
        # SecOpsTM computes workshops 3 to 5 from the model. Workshops 1 and 2 (business
        # values, feared events and their severity, risk origins) come from the context
        # YAML: they mean something only once the business owners agreed with them.
        "business_validation": business_validation(ebios_cfg),
        "workshop1": workshop1,
        "workshop2": {"risk_origins": risk_origins},
        "workshop3": {"stakeholders": stakeholders, "strategic_scenarios": strategic},
        "workshop4": {"operational_scenarios": operational},
        "workshop5": workshop5,
        "threats": {tid: referenced[tid] for tid in sorted(referenced)},
        "threats_linked": bool(index),
    }
