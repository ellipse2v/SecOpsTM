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

"""Remediation plan: the 3 corrections that cut the most GDAF attack paths.

core/choke_points.py says which node or dataflow most paths go through. That is
where to look, not what to do: "isolate the web server" is rarely an option. This
module proposes concrete controls and measures what each one does to the paths,
by replaying the stateful engine with the control added:

- ``mfa``      enforce MFA on a server (takes brute force away, config control_gates);
- ``auth``     authenticate a dataflow (an account is now needed to use it);
- ``encrypt``  encrypt a dataflow (takes AiTM and sniffing away);
- ``patch``    fix the known CVEs of a server's BOM (no exploit prior, no CVE boost);
- ``detect``   raise detection on a server to high (lowers every hop's success).

A path is **cut** by a correction when, with the correction, it is no longer an
attack path (some hop cannot get its lead technique's preconditions any more) or
its risk falls under the context's ``acceptable_risk_score``. Paths are first
counted one correction at a time on the routes already found (cheap), the three
corrections are then picked greedily (set cover, ties broken by the risk removed),
and the plan is **verified** by re-running the whole path search with the three
corrections applied: a hardened route can push the attacker to another one, which
only a new search sees.

Same deliverable as attack path management tools ("critical paths eliminated",
XM Cyber, Microsoft Security Exposure Management) and as the hardening analyses of
logic attack graphs (Noel & Jajodia, "Optimal IDS sensor placement and alert
prioritization using attack graphs", 2008; Ou et al., MulVAL, 2005), here on a
design-time model instead of a scanned inventory.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from threat_analysis.core.models_module import is_adversary_actor

logger = logging.getLogger(__name__)

_HIGH_DETECTION = 0.8


@dataclass(frozen=True)
class Fix:
    kind: str    # mfa | auth | encrypt | patch | detect
    target: str  # node name (mfa, patch, detect) or dataflow name (auth, encrypt)

    @property
    def label(self) -> str:
        return {
            "mfa": f"Enforce MFA on {self.target}",
            "auth": f"Authenticate dataflow {self.target}",
            "encrypt": f"Encrypt dataflow {self.target}",
            "patch": f"Patch the known CVEs of {self.target}",
            "detect": f"Raise detection on {self.target} to high",
        }[self.kind]


def _route_edges(scenario: Any, graph: Dict) -> Optional[List[Tuple[str, Dict]]]:
    """The scenario's path as ``_build_scenario`` takes it, rebuilt from ``graph``."""
    path: List[Tuple[str, Dict]] = [(scenario.entry_point, {})]
    current = scenario.entry_point
    for hop in scenario.hops:
        edges = graph.get(current, {}).get("edges", [])
        edge = next((e for e in edges if e["target"] == hop.asset_name
                     and e.get("dataflow_name", "") == hop.dataflow_name), None)
        edge = edge or next((e for e in edges if e["target"] == hop.asset_name), None)
        if edge is None:
            return None
        path.append((hop.asset_name, edge))
        current = hop.asset_name
    return path


def candidate_fixes(scenarios: List[Any], graph: Dict) -> List[Fix]:
    """Controls missing on the routes of ``scenarios`` (targets included)."""
    out: Set[Fix] = set()
    for s in scenarios:
        path = _route_edges(s, graph)
        if not path:
            continue
        for (source, _), (name, edge) in zip(path, path[1:]):
            node = graph.get(name, {})
            flow = edge.get("dataflow_name", "")
            src = graph.get(source, {})
            # The attacker's own dataflow is not ours to authenticate or encrypt.
            if src.get("kind") == "actor" and is_adversary_actor(src.get("attrs", {}) or {}):
                flow = ""
            if node.get("kind") == "server":
                if not node.get("mfa_enabled", False):
                    out.add(Fix("mfa", name))
                if node.get("cve_count", 0) or node.get("exploit_prior", 0.0):
                    out.add(Fix("patch", name))
                if float(node.get("detection_coverage", 0.0) or 0.0) < _HIGH_DETECTION:
                    out.add(Fix("detect", name))
            if flow and not flow.startswith("internal:"):
                if not edge.get("is_authenticated", False):
                    out.add(Fix("auth", flow))
                if not edge.get("is_encrypted", False):
                    out.add(Fix("encrypt", flow))
    return sorted(out, key=lambda f: (f.kind, f.target))


def _flow_base(name: str) -> str:
    return name[: -len(" (reverse)")] if name.endswith(" (reverse)") else name


def apply_fixes(graph: Dict, fixes: List[Fix]) -> Dict:
    """A copy of ``graph`` with ``fixes`` applied; ``graph`` is left as it was.

    Nodes and edges are copied one level deep (the fixes only change their own
    keys): a deep copy would also copy the pytm objects under ``attrs``, which
    do not survive it.
    """
    g = {}
    for name, node in graph.items():
        n = dict(node)
        n["edges"] = [dict(e) for e in node.get("edges", [])]
        g[name] = n
    for fix in fixes:
        if fix.kind in ("auth", "encrypt"):
            for node in g.values():
                for edge in node.get("edges", []):
                    if _flow_base(edge.get("dataflow_name", "")) == _flow_base(fix.target):
                        if fix.kind == "auth":
                            edge["is_authenticated"] = True
                            if edge.get("authentication", "none") in ("none", "", None):
                                edge["authentication"] = "required"
                        else:
                            edge["is_encrypted"] = True
            continue
        node = g.get(fix.target)
        if node is None:
            continue
        if fix.kind == "mfa":
            node["mfa_enabled"] = True
        elif fix.kind == "patch":
            node["cve_count"] = 0
            node["exploit_prior"] = 0.0
            node["kev_cves"] = []
            node["cve_techniques"] = []
        elif fix.kind == "detect":
            node["detection_coverage"] = max(float(node.get("detection_coverage", 0.0) or 0.0), _HIGH_DETECTION)
    return g


def _touches(fix: Fix, scenario: Any) -> bool:
    if fix.kind in ("auth", "encrypt"):
        return any(_flow_base(h.dataflow_name or "") == _flow_base(fix.target) for h in scenario.hops)
    return any(h.asset_name == fix.target for h in scenario.hops)


class _Replay:
    """Rebuilds scenarios on a modified graph without disturbing the engine."""

    def __init__(self, engine: Any):
        self.engine = engine
        ctx = getattr(engine, "context", {}) or {}
        self.objectives = {o.get("id"): o for o in ctx.get("attack_objectives", []) or []}
        self.actors = {a.get("id"): a for a in ctx.get("threat_actors", []) or []}
        rc = ctx.get("risk_criteria", {}) or {}
        defaults = getattr(engine, "_gdaf_defaults", {}) or {}
        self.acceptable = float(rc.get("acceptable_risk_score", defaults.get("acceptable_risk_score", 5.0)))

    def rebuild(self, scenario: Any, graph: Dict) -> Optional[Any]:
        """The scenario on ``graph``; None when the route no longer exists."""
        path = _route_edges(scenario, graph)
        objective = self.objectives.get(scenario.objective_id)
        actor = self.actors.get(scenario.actor_id)
        if not path or objective is None or actor is None:
            return None
        # _pick_lead counts lead usage model-wide: keep the real run's counts.
        saved = dict(getattr(self.engine, "_lead_usage", {}) or {})
        try:
            return self.engine._build_scenario(path, objective, actor, graph, self.acceptable)
        finally:
            self.engine._lead_usage = saved

    def is_cut(self, after: Optional[Any], threshold: Optional[float]) -> bool:
        if after is None or not after.feasible:
            return True
        return threshold is not None and after.path_score < threshold


def _path_key(s: Any) -> Tuple[str, Tuple[str, ...]]:
    return (s.objective_id, (s.entry_point,) + tuple(h.asset_name for h in s.hops))


def plan(engine: Any, scenarios: List[Any], k: int = 3, verify: bool = True) -> Dict[str, Any]:
    """Up to ``k`` corrections that cut the most paths, and the verified result.

    Paths that matter (``basis``): the scenarios with ``unacceptable_risk``
    (cut = infeasible or under ``acceptable_risk_score``); without any, those at
    or above the HIGH threshold (cut = infeasible or under it); without any,
    every scenario (cut = infeasible only, the fixes are then ranked by the risk
    they remove).
    """
    scenarios = [s for s in scenarios or [] if getattr(s, "hops", None)]
    if not scenarios:
        return {}
    graph = getattr(engine, "_graph", None) or engine._build_graph()
    replay = _Replay(engine)
    high = float((getattr(engine, "_risk_thresholds", {}) or {}).get("HIGH", 2.8))
    focus = [s for s in scenarios if s.unacceptable_risk]
    basis, threshold = "unacceptable", replay.acceptable
    if not focus:
        focus = [s for s in scenarios if s.path_score >= high]
        basis, threshold = "high", high
    if not focus:
        focus, basis, threshold = scenarios, "all", None

    cuts: Dict[Fix, Set[int]] = {}
    drops: Dict[Fix, Dict[int, float]] = {}  # path_score removed, per path
    for fix in candidate_fixes(focus, graph):
        touched = [i for i, s in enumerate(focus) if _touches(fix, s)]
        if not touched:
            continue
        g = apply_fixes(graph, [fix])
        hit: Set[int] = set()
        drop: Dict[int, float] = {}
        for i in touched:
            after = replay.rebuild(focus[i], g)
            if replay.is_cut(after, threshold):
                hit.add(i)
                drop[i] = focus[i].path_score
            else:
                drop[i] = max(focus[i].path_score - after.path_score, 0.0)
        cuts[fix] = hit
        drops[fix] = drop

    def risk_left(fix: Fix, cut: Set[int]) -> float:
        """Risk the fix removes from the paths not cut yet."""
        return round(sum(v for i, v in drops[fix].items() if i not in cut), 3)

    chosen: List[Dict[str, Any]] = []
    cut: Set[int] = set()
    remaining = dict(cuts)
    for _ in range(k):
        if not remaining:
            break
        fix, hit = max(
            remaining.items(),
            key=lambda kv: (len(kv[1] - cut), risk_left(kv[0], cut), kv[0].kind == "patch",
                            kv[0].kind, kv[0].target),
        )
        removed = risk_left(fix, cut)
        if not (hit - cut) and removed <= 0:
            break
        new = len(hit - cut)
        cut |= hit
        del remaining[fix]
        chosen.append({
            "kind": fix.kind,
            "target": fix.target,
            "label": fix.label,
            "paths_cut": len(hit),
            "new": new,
            "cumulative_cut_share": round(len(cut) / len(focus), 3),
            "risk_removed": round(removed, 2),
        })

    objectives = sorted({s.objective_name for s in focus})
    result: Dict[str, Any] = {
        "basis": basis,
        "paths": len(focus),
        "acceptable_risk_score": replay.acceptable,
        "threshold": threshold,
        "fixes": chosen,
        "estimated_cut_share": round(len(cut) / len(focus), 3) if focus else 0.0,
        "objectives": objectives,
    }
    if verify and chosen:
        result["verified"] = _verify(engine, graph, scenarios, focus, chosen, threshold)
    return result


def _verify(engine: Any, graph: Dict, scenarios: List[Any], focus: List[Any],
            chosen: List[Dict[str, Any]], threshold: Optional[float]) -> Dict[str, Any]:
    """Re-runs the whole path search with the chosen corrections applied."""
    fixes = [Fix(c["kind"], c["target"]) for c in chosen]
    saved_usage = dict(getattr(engine, "_lead_usage", {}) or {})
    saved_graph = getattr(engine, "_graph", None)
    saved_infeasible = getattr(engine, "infeasible_paths", 0)
    try:
        engine._lead_usage = {}
        after = engine.run(graph=apply_fixes(graph, fixes))
    except Exception as exc:  # the plan must never break the report
        logger.warning("Remediation: verification run failed: %s", exc)
        return {}
    finally:
        engine._lead_usage = saved_usage
        engine._graph = saved_graph
        engine.infeasible_paths = saved_infeasible
    remaining = [s for s in after if threshold is None or s.path_score >= threshold]
    before_keys = {_path_key(s) for s in focus}
    still = sum(1 for s in remaining if _path_key(s) in before_keys)
    reached_before = {s.objective_name for s in focus}
    reached_after = {s.objective_name for s in remaining}
    return {
        "paths_before": len(focus),
        "paths_after": len(remaining),
        "cut_share": round(max(0.0, 1 - len(remaining) / len(focus)), 3) if focus else 0.0,
        "same_paths_left": still,
        "new_paths": len(remaining) - still,
        "objectives_closed": sorted(reached_before - reached_after),
        "objectives_still_reached": sorted(reached_after),
        "scenarios_before": len(scenarios),
        "scenarios_after": len(after),
    }
