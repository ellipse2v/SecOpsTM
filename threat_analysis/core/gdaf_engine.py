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

"""
GDAFEngine — Goal-Driven Attack Flow Engine.

Reads attack objectives and threat actor profiles from a YAML context file,
builds a directed graph from ThreatModel dataflows, finds all paths from
entry points to target assets, assigns MITRE techniques per hop, and returns
a ranked list of AttackScenario objects.

All processing is offline — only disk reads, no network calls.
"""

import hashlib
import logging
import yaml
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper, ScoredTechnique
from threat_analysis.core.bom_loader import BOMLoader
from threat_analysis.core.cve_service import ctid_attack_mapping
from threat_analysis.core.submodel_inheritance import entry_components
from threat_analysis.core import technique_states
from threat_analysis.core.exploit_priors import node_prior
from threat_analysis.core.technique_cooccurrence import affinity

logger = logging.getLogger(__name__)

# Upper bounds for path-search settings that a model's context YAML can otherwise inflate.
_MAX_HOPS_LIMIT = 15
_MAX_PATHS_LIMIT = 50
_MAX_BFS_EXPANSIONS = 200_000

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_PKG_ROOT = Path(__file__).resolve().parents[1]
_SCORING_CONFIG_PATH = _PKG_ROOT / "config" / "scoring_config.yaml"

# Default constants — also exported for backward compatibility with existing tests.
# GDAFEngine instances override these via config/scoring_config.yaml at runtime.
_CLASSIFICATION_SCORE = {
    "top_secret": 1.0,
    "secret": 0.7,
    "restricted": 0.4,
    "public": 0.0,
    "unknown": 0.1,
}

_TRAVERSAL_BONUS = {"low": 0.3, "medium": 0.1, "high": 0.0}

_DETECTION_COVERAGE = {"none": 0.0, "low": 0.2, "medium": 0.5, "high": 0.8}

# Server types an `entry_preference: supply-chain` actor starts from
_SUPPLY_CHAIN_TYPE_MARKERS = ("cicd", "ci-cd", "pipeline", "build", "repository", "repo", "registry", "package", "artifact")

# Highest risk level a scenario can keep given its rank among the model's scenarios
# (fraction of scenarios ranked above it). Absolute thresholds alone saturated: IoT gave
# 28/28 CRITICAL. A level is never raised, only capped.
# Devices on which a user types the credentials of their other accounts: an attacker
# who controls one (phishing, malware) captures them with a keylogger or a session theft.
_USER_ENDPOINT_TYPES = frozenset({"workstation", "engineering-workstation", "client-browser", "mobile-application"})
_CREDENTIAL_CAPTURE = "T1056.001"  # Input Capture: Keylogging


def needs_credentials(edge: Dict) -> bool:
    """True when the flow logs in (authenticated, or an authentication method is declared)."""
    auth = str(edge.get("authentication", "none") or "none").strip().lower()
    return bool(edge.get("is_authenticated", False)) or auth not in ("", "none", "false", "no")


_RELATIVE_LEVEL_CAPS = ((0.10, "CRITICAL"), (0.35, "HIGH"), (0.75, "MEDIUM"))
_LEVEL_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def cap_risk_levels_by_rank(scenarios: List["AttackScenario"]) -> None:
    """Caps each scenario's risk_level by its path_score rank within the list, in place."""
    if len(scenarios) < 2:
        return
    ranked = sorted(scenarios, key=lambda sc: sc.path_score, reverse=True)
    first_rank: Dict[float, int] = {}  # ties share the rank of the first one
    for i, scenario in enumerate(ranked):
        first_rank.setdefault(scenario.path_score, i)
    for scenario in ranked:
        fraction = first_rank[scenario.path_score] / len(ranked)
        cap = next((level for limit, level in _RELATIVE_LEVEL_CAPS if fraction < limit), "LOW")
        if _LEVEL_ORDER.index(scenario.risk_level) > _LEVEL_ORDER.index(cap):
            scenario.risk_level = cap


def compute_risk_level(path_score: float, thresholds: Dict[str, float]) -> str:
    """Classify a GDAF path_score into CRITICAL/HIGH/MEDIUM/LOW using calibrated thresholds."""
    if path_score >= thresholds.get("CRITICAL", 4.0):
        return "CRITICAL"
    if path_score >= thresholds.get("HIGH", 2.8):
        return "HIGH"
    if path_score >= thresholds.get("MEDIUM", 1.8):
        return "MEDIUM"
    return "LOW"


@dataclass
class AttackHop:
    asset_name: str
    asset_type: str
    techniques: List[ScoredTechnique]
    dataflow_name: str
    protocol: str
    is_encrypted: bool
    is_authenticated: bool
    hop_score: float  # sum of top technique scores × vulnerability weight
    hop_position: str  # "entry" | "intermediate" | "target"
    # Attacker state (core/technique_states.py): techniques run first to obtain the
    # lead technique's preconditions, what the hop gives the attacker, and any
    # precondition no enabler could provide ("blocked:<control>" when every
    # candidate technique is taken away by a control on the hop, e.g. MFA).
    enablers: List[str] = field(default_factory=list)
    grants: List[str] = field(default_factory=list)
    unmet: List[str] = field(default_factory=list)
    # Probability the hop succeeds (see GDAFEngine._hop_probability).
    success_probability: float = 0.0
    kev_cves: List[str] = field(default_factory=list)  # node CVEs in CISA KEV
    # Reached with credentials captured on a user's device (see _add_credential_reuse_edges)
    credential_reuse: bool = False


@dataclass
class AttackScenario:
    scenario_id: str
    objective_id: str
    objective_name: str
    objective_description: str
    objective_business_impact: str
    objective_mitre_final_tactic: str
    actor_id: str
    actor_name: str
    actor_sophistication: str
    entry_point: str
    target_asset: str
    hops: List[AttackHop]
    path_score: float
    risk_level: str  # CRITICAL | HIGH | MEDIUM | LOW
    detection_coverage: float  # 0.0 (no detection controls mapped)
    unacceptable_risk: bool
    min_technique_score: float = 0.8  # threshold for OR-branch rendering in .afb
    actor_entry_preference: str = ""  # sets the attacker's starting state
    # Product of the hops' success probabilities: long or hard chains score lower.
    path_probability: float = 0.0
    path_score_pre_debate: Optional[float] = None  # set by RedBlueDebateEngine; None if never debated
    debate_factor: float = 1.0  # multiplier applied to path_score by RedBlueDebateEngine
    # The path takes a user's device before a login hop: credentials are stolen on the
    # way instead of assumed (phishing → workstation → credential theft → VPN).
    credential_chain: bool = False

    @property
    def feasible(self) -> bool:
        """True when every hop's lead technique has its preconditions on that hop."""
        return all(not h.unmet for h in self.hops)


def _component_path(flow: Any, end: str) -> str:
    """Full ``to_component=`` / ``from_component=`` value of a flow ("A/B"), or ""."""
    value = getattr(flow, f"{end}_component", None)
    return "/".join(p.strip() for p in str(value).split("/") if p.strip()) if value else ""


class GDAFEngine:
    """Builds goal-driven attack scenarios from ThreatModel + context YAML.

    In project mode, pass ``extra_models`` to include assets and dataflows from
    sub-models in the attack graph — enabling cross-boundary paths that span
    multiple markdown files.
    """

    _scoring_config: Optional[Dict] = None  # class-level lazy cache

    @classmethod
    def _load_scoring_config(cls) -> Dict:
        """Load scoring_config.yaml once; falls back to empty dict on error."""
        if cls._scoring_config is not None:
            return cls._scoring_config
        try:
            with open(_SCORING_CONFIG_PATH, "r", encoding="utf-8") as f:
                cls._scoring_config = yaml.safe_load(f) or {}
            logger.info("GDAFEngine: loaded scoring config from %s", _SCORING_CONFIG_PATH)
        except Exception as exc:
            logger.warning("GDAFEngine: cannot load scoring_config.yaml: %s — using defaults", exc)
            cls._scoring_config = {}
        return cls._scoring_config

    @classmethod
    def get_risk_thresholds(cls) -> Dict[str, float]:
        """Return merged risk_thresholds (scoring_config.yaml overrides over built-in defaults)."""
        cfg = cls._load_scoring_config().get("gdaf", {})
        rt = cfg.get("risk_thresholds", {})
        return {
            "CRITICAL": float(rt.get("CRITICAL", 4.0)),
            "HIGH": float(rt.get("HIGH", 2.8)),
            "MEDIUM": float(rt.get("MEDIUM", 1.8)),
        }

    def __init__(
        self,
        threat_model: Any,
        context_path: Optional[str] = None,
        extra_models: Optional[List[Any]] = None,
        bom_directory: Optional[str] = None,
    ):
        self.threat_model = threat_model
        # All models whose nodes/edges should be merged into the unified graph
        self._all_models: List[Any] = [threat_model] + (extra_models or [])

        # Load scoring config and compute instance-level scoring attributes
        _cfg = self._load_scoring_config().get("gdaf", {})
        self._classification_scores: Dict[str, float] = {
            **_CLASSIFICATION_SCORE, **{k: float(v) for k, v in _cfg.get("classification_scores", {}).items()}
        }
        self._traversal_bonus_map: Dict[str, float] = {
            **_TRAVERSAL_BONUS, **{k: float(v) for k, v in _cfg.get("traversal_bonus", {}).items()}
        }
        self._detection_coverage_map: Dict[str, float] = {
            **_DETECTION_COVERAGE, **{k: float(v) for k, v in _cfg.get("detection_coverage", {}).items()}
        }
        _hw = _cfg.get("hop_weights", {})
        self._hop_weights: Dict[str, float] = {
            "no_auth":          float(_hw.get("no_auth", 0.4)),
            "no_encryption":    float(_hw.get("no_encryption", 0.3)),
            "no_mfa":           float(_hw.get("no_mfa", 0.2)),
            "cia_contribution": float(_hw.get("cia_contribution", 0.1)),
            "data_value_factor":float(_hw.get("data_value_factor", 0.3)),
            "cve_per_cve":      float(_hw.get("cve_per_cve", 0.15)),
            "cve_cap":          float(_hw.get("cve_cap", 0.5)),
        }
        self._target_cia_bonus: float = float(_cfg.get("target_cia_bonus", 0.5))
        _rt = _cfg.get("risk_thresholds", {})
        self._risk_thresholds: Dict[str, float] = {
            "CRITICAL": float(_rt.get("CRITICAL", 4.0)),
            "HIGH":     float(_rt.get("HIGH", 2.8)),
            "MEDIUM":   float(_rt.get("MEDIUM", 1.8)),
        }
        _dfl = _cfg.get("defaults", {})
        self._gdaf_defaults: Dict[str, Any] = {
            "max_hops":               int(_dfl.get("max_hops", 7)),
            "max_paths_per_objective":int(_dfl.get("max_paths_per_objective", 3)),
            "acceptable_risk_score":  float(_dfl.get("acceptable_risk_score", 5.0)),
            "gdaf_min_technique_score": float(_dfl.get("gdaf_min_technique_score", 0.8)),
        }
        ctx = self._merge_submodel_contexts(self._load_context(context_path), context_path)
        if ctx and ("attack_objectives" in ctx or "threat_actors" in ctx):
            # Context explicitly declares GDAF sections (even if empty lists) — use as-is.
            self.context = ctx
        else:
            # Context file exists but has no GDAF sections (only system metadata),
            # OR no context file at all — generate objectives/actors automatically.
            auto = self._auto_context(threat_model)
            if ctx:
                # Merge non-GDAF metadata from ctx into the auto-generated context
                # so that extra keys (project description, custom fields) are preserved.
                merged = dict(auto)
                for k, v in ctx.items():
                    if k not in ("attack_objectives", "threat_actors", "risk_criteria"):
                        merged[k] = v
                self.context = merged
            else:
                self.context = auto
        # `profile: artex` entries (config/threat_actor_profiles.yaml) become full actors.
        if any(isinstance(a, dict) and a.get("profile") for a in self.context.get("threat_actors") or []):
            from threat_analysis.core.actor_profiles import expand_actors
            self.context = dict(self.context)
            self.context["threat_actors"] = expand_actors(
                self.context.get("threat_actors"),
                [o.get("id") for o in self.context.get("attack_objectives") or [] if isinstance(o, dict)],
            )
        # Apply DSL ## Context overrides on top of context YAML risk_criteria.
        # This lets users declare gdaf_min_technique_score directly in the model
        # file without maintaining a separate YAML.
        dsl_cfg = getattr(threat_model, "context_config", {})
        dsl_min_score = dsl_cfg.get("gdaf_min_technique_score")
        if dsl_min_score is not None:
            rc = dict(self.context.get("risk_criteria") or {})
            rc["gdaf_min_technique_score"] = float(dsl_min_score)
            self.context = dict(self.context)
            self.context["risk_criteria"] = rc
            logger.debug(
                "GDAF: gdaf_min_technique_score overridden by DSL ## Context: %s",
                dsl_min_score,
            )

        self.mapper = AssetTechniqueMapper()
        self._bom = BOMLoader(bom_directory)
        # Project mode: each sub-model keeps its BOM next to its own file
        # (sub/BOM/*.yaml). Load it so the CVEs and detection level of the inner
        # components count, not only those of the main model.
        self._bom_by_model: Dict[int, BOMLoader] = {}
        for model in self._all_models[1:]:
            sub_dir = self._model_bom_directory(model)
            if sub_dir and sub_dir != bom_directory:
                loader = BOMLoader(sub_dir)
                if loader:
                    self._bom_by_model[id(model)] = loader
        self._graph: Optional[Dict] = None  # built lazily

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(self, graph: Optional[Dict] = None) -> List[AttackScenario]:
        """Run the engine and return all discovered attack scenarios.

        ``graph`` replaces the graph built from the model (the remediation plan
        re-runs the search on a copy with controls added, core/remediation.py).
        """
        objectives = self.context.get("attack_objectives", [])
        actors = self.context.get("threat_actors", [])
        risk_criteria = self.context.get("risk_criteria", {})

        if not objectives or not actors:
            logger.info("GDAF: no attack_objectives or threat_actors in context — skipping")
            return []

        if graph is None:
            graph = self._build_graph()
        self.infeasible_paths = 0
        # risk_criteria comes from the context YAML (model-controlled): bound it so a
        # crafted `max_hops: 100000` cannot turn the path search into an exhaustive one.
        max_hops = max(1, min(int(risk_criteria.get("max_hops", self._gdaf_defaults["max_hops"])), _MAX_HOPS_LIMIT))
        max_paths = max(1, min(int(risk_criteria.get("max_paths_per_objective", self._gdaf_defaults["max_paths_per_objective"])), _MAX_PATHS_LIMIT))
        acceptable_risk = risk_criteria.get("acceptable_risk_score", self._gdaf_defaults["acceptable_risk_score"])
        self._min_technique_score = float(risk_criteria.get("gdaf_min_technique_score", self._gdaf_defaults["gdaf_min_technique_score"]))

        scenarios: List[AttackScenario] = []

        for objective in objectives:
            target_names = set(n.lower() for n in objective.get("target_asset_names", []))
            # "_" and "-" are equivalent in type names ("app_server" == "app-server")
            target_types = set(
                str(t).lower().replace("_", "-") for t in objective.get("target_types", [])
            )

            # Identify target assets: match the declared type or its registry key
            target_nodes = [
                name for name, node in graph.items()
                if not node.get("submodel_box")
                and (name.lower() in target_names
                     or str(node.get("attrs", {}).get("name", "")).lower() in target_names
                or str(node.get("type", "")).lower().replace("_", "-") in target_types
                     or self.mapper._normalize_type(node.get("type", "")).replace("_", "-") in target_types)
            ]
            if not target_nodes:
                logger.debug("GDAF: no target nodes for objective %s", objective["id"])
                continue

            for actor in actors:
                if objective["id"] not in actor.get("objectives", []):
                    continue

                entry_nodes = self._find_entry_points(graph, actor)
                if not entry_nodes:
                    logger.debug("GDAF: no entry points for actor %s", actor["id"])
                    continue

                for target in target_nodes:
                    actor_scenarios = []
                    cap = max_paths * len(entry_nodes)
                    for entry in entry_nodes:
                        if entry == target:
                            continue
                        # Collect enough raw paths across all entry points
                        paths = self._bfs_paths(graph, entry, target, max_hops)
                        for path in paths:
                            chain = self._is_credential_chain(path, graph)
                            if len(actor_scenarios) >= cap:
                                # Enough paths: BFS gives the short "log in with valid
                                # accounts" routes first. Keep looking only for one that
                                # steals the credentials on the way (point 5 of the
                                # 2026-12-14 retrospective).
                                if any(s.credential_chain for s in actor_scenarios):
                                    break
                                if not chain:
                                    continue
                            scenario = self._build_scenario(
                                path, objective, actor, graph, acceptable_risk
                            )
                            # A route on which some hop cannot get its lead
                            # technique's preconditions is not an attack path.
                            if scenario and not scenario.feasible:
                                self.infeasible_paths += 1
                                continue
                            if scenario:
                                scenario.credential_chain = chain
                                actor_scenarios.append(scenario)

                    # Keep top max_paths by score for this (actor, target), plus the best
                    # path that steals its credentials when none of them does: shorter
                    # routes that assume valid accounts always score higher, and the real
                    # preparation (phishing, keylogger, then the VPN) would never show.
                    actor_scenarios.sort(key=lambda s: s.path_score, reverse=True)
                    kept = actor_scenarios[:max_paths]
                    if not any(s.credential_chain for s in kept):
                        kept += [s for s in actor_scenarios[max_paths:] if s.credential_chain][:1]
                    scenarios.extend(kept)

        # Several actors often walk the same route to the same objective: keep the most
        # severe scenario per (objective, route) — Satellite gave 91 scenarios for 21 routes.
        best_by_route: Dict[Tuple[str, Tuple[str, ...]], AttackScenario] = {}
        for scenario in scenarios:
            key = (scenario.objective_id, (scenario.entry_point,) + tuple(h.asset_name for h in scenario.hops))
            kept = best_by_route.get(key)
            if kept is None or scenario.path_score > kept.path_score:
                best_by_route[key] = scenario
        scenarios = [sc for sc in scenarios if best_by_route.get(
            (sc.objective_id, (sc.entry_point,) + tuple(h.asset_name for h in sc.hops))) is sc]

        cap_risk_levels_by_rank(scenarios)

        # Space systems: SPARTA techniques for the ground hops and the space-specific
        # steps, added after scoring so path choice and scores stay the same.
        from threat_analysis.core.sparta_crosswalk import annotate_scenarios
        annotate_scenarios(scenarios, graph, self.mapper, self._HOP_TECHNIQUES)

        if self.infeasible_paths:
            logger.info("GDAF: %d route(s) dropped: a precondition could not be met", self.infeasible_paths)
        logger.info("GDAF: produced %d attack scenarios", len(scenarios))
        return scenarios

    # ------------------------------------------------------------------
    # Graph construction
    # ------------------------------------------------------------------

    def _build_graph(self) -> Dict:
        if self._graph is not None:
            return self._graph

        graph: Dict[str, Dict] = {}
        # (model id, element name) -> graph key. Two sub-models may each declare a
        # "LoadBalancer": they are different hosts, so the second one gets a key
        # qualified by its model ("LoadBalancer (api_gateway)") instead of being merged
        # into the first one, which made GDAF walk from one to the other's peers.
        node_key: Dict[Tuple[int, str], str] = {}
        self._node_key = node_key

        # Iterate over all models (main + sub-models in project mode)
        for model in self._all_models:
            # Add actors as nodes (skip duplicates — first definition wins: an actor
            # repeated in a sub-model is the same person, e.g. an inherited copy)
            for actor_props in model.actors:
                name = actor_props.get("name", "")
                if not name:
                    continue
                node_key[(id(model), name)] = name
                if name in graph:
                    continue
                boundary_obj = actor_props.get("boundary")
                boundary_trusted = True
                if boundary_obj:
                    b_info = self._boundary_info_for_model(model, boundary_obj)
                    boundary_trusted = b_info.get("isTrusted", True)
                graph[name] = {
                    "_model_id": id(model),
                    "kind": "actor",
                    "type": "actor",
                    "boundary_trusted": boundary_trusted,
                    "is_trusted": actor_props.get("isTrusted", boundary_trusted),
                    "attrs": actor_props,
                    "edges": [],
                    "services": set(),
                    "detection_coverage": 0.0,
                    "credentials_stored": False,
                    "internet_facing": False,
                }

            # Add servers as nodes (skip duplicates)
            for server_props in model.servers:
                name = server_props.get("name", "")
                if not name or (id(model), name) in node_key:
                    continue
                key = name
                if key in graph:
                    key = f"{name} ({self._model_label(model)})"
                    logger.info("GDAF: '%s' is declared by several models; this one is '%s'", name, key)
                node_key[(id(model), name)] = key
                boundary_obj = server_props.get("boundary")
                boundary_trusted = True
                traversal_difficulty = "low"
                if boundary_obj:
                    b_info = self._boundary_info_for_model(model, boundary_obj)
                    boundary_trusted = b_info.get("isTrusted", True)
                    traversal_difficulty = b_info.get("traversal_difficulty", "low")
                internet_facing = bool(server_props.get("internet_facing", False))
                credentials_stored = bool(server_props.get("credentials_stored", False))
                graph[key] = {
                    "_model_id": id(model),
                    "kind": "server",
                    "type": server_props.get("type", "default"),
                    "boundary_trusted": boundary_trusted,
                    "is_trusted": boundary_trusted,
                    "confidentiality": server_props.get("confidentiality", "low"),
                    "integrity": server_props.get("integrity", "low"),
                    "availability": server_props.get("availability", "low"),
                    "mfa_enabled": server_props.get("mfa_enabled", False),
                    "encryption": server_props.get("encryption", ""),
                    "tags": server_props.get("tags", []),
                    "attrs": server_props,
                    "edges": [],
                    "services": set(),
                    "internet_facing": internet_facing,
                    "credentials_stored": credentials_stored,
                    "traversal_difficulty": traversal_difficulty,
                    "detection_coverage": 0.0,
                }

            # Add directed edges from dataflows
            for df in model.dataflows:
                if getattr(df, "inherited_from", None):
                    # Copy of a parent actor's flow into a sub-model: the bridging
                    # below already routes the parent server to the entry
                    # components, and this shortcut would skip the parent hops.
                    continue
                src_obj = getattr(df, "source", None)
                snk_obj = getattr(df, "sink", None)
                if src_obj is None or snk_obj is None:
                    continue
                src_name = src_obj.name if hasattr(src_obj, "name") else str(src_obj)
                snk_name = snk_obj.name if hasattr(snk_obj, "name") else str(snk_obj)
                src_name = node_key.get((id(model), src_name), src_name)
                snk_name = node_key.get((id(model), snk_name), snk_name)
                if src_name not in graph or snk_name not in graph:
                    continue

                # Compute data_value from Data objects on the flow
                data_value = 0.0
                df_data = getattr(df, "data", None)
                if df_data:
                    data_items = df_data if isinstance(df_data, (list, tuple)) else [df_data]
                    for d in data_items:
                        cls_str = str(getattr(d, "classification", "unknown")).lower().replace(" ", "_")
                        cls_val = self._classification_scores.get(
                            cls_str, self._classification_scores.get("unknown", 0.1)
                        )
                        if cls_val > data_value:
                            data_value = cls_val

                # Traversal difficulty from sink node's boundary
                snk_traversal = graph[snk_name].get("traversal_difficulty", "low")

                protocol = (getattr(df, "protocol", "") or "").lower()
                bidirectional = bool(getattr(df, "bidirectional", False))
                edge = {
                    "target": snk_name,
                    "dataflow_name": getattr(df, "name", ""),
                    "protocol": protocol,
                    "is_encrypted": bool(getattr(df, "is_encrypted", False)),
                    "is_authenticated": bool(getattr(df, "is_authenticated", False)),
                    "authentication": getattr(df, "authentication", "none") or "none",
                    "data_value": data_value,
                    "traversal_difficulty": snk_traversal,
                    "bidirectional": bidirectional,
                    # Component of a sub-model the flow reaches / leaves from (bridging below)
                    "to_component": _component_path(df, "to"),
                    "from_component": _component_path(df, "from"),
                }
                graph[src_name]["edges"].append(edge)

                # Add protocol to services set for both src and snk nodes
                if protocol:
                    graph[src_name]["services"].add(protocol)
                    graph[snk_name]["services"].add(protocol)

                # Add reverse edge for bidirectional dataflows
                if bidirectional:
                    src_traversal = graph[src_name].get("traversal_difficulty", "low")
                    reverse_edge = {
                        "target": src_name,
                        "dataflow_name": getattr(df, "name", "") + " (reverse)",
                        "protocol": protocol,
                        "is_encrypted": bool(getattr(df, "is_encrypted", False)),
                        "is_authenticated": bool(getattr(df, "is_authenticated", False)),
                        "authentication": getattr(df, "authentication", "none") or "none",
                        "data_value": data_value,
                        "traversal_difficulty": src_traversal,
                        "bidirectional": True,
                        "bidirectional_reverse": True,
                        "to_component": _component_path(df, "from"),
                        "from_component": _component_path(df, "to"),
                    }
                    graph[snk_name]["edges"].append(reverse_edge)

        # Merge BOM data into each node: the BOM of the model that declares the node
        # first, then the main model's.
        node_model = {name: node.pop("_model_id", None) for name, node in graph.items()}
        if self._bom or self._bom_by_model:
            for node_name, node in graph.items():
                own = self._bom_by_model.get(node_model.get(node_name))
                real_name = node.get("attrs", {}).get("name") or node_name
                bom = (own.get(real_name) if own else {}) or self._bom.get(real_name)
                if not bom:
                    continue
                # credentials_stored: BOM overrides DSL value
                if "credentials_stored" in bom:
                    node["credentials_stored"] = bool(bom["credentials_stored"])
                # detection_level → detection_coverage
                if "detection_level" in bom:
                    node["detection_coverage"] = self._detection_coverage_map.get(
                        str(bom["detection_level"]).lower(), 0.0
                    )
                # running_services → additional protocols in services set
                if "running_services" in bom:
                    for svc in (bom["running_services"] or []):
                        node["services"].add(str(svc).lower())
                # CVE exposure signal — used by hop_weight below
                known_cves = bom.get("known_cves") or bom.get("active_cves") or []
                node["cve_count"] = len(known_cves)
                # Real-world exploitation evidence (CISA KEV, FIRST EPSS)
                node["exploit_prior"], node["kev_cves"] = node_prior(known_cves)
                # Techniques MITRE CTID mapped these CVEs to: they rank first on this hop.
                node["cve_techniques"] = sorted({
                    tech
                    for cve in known_cves
                    for techs in ctid_attack_mapping().get(str(cve).upper(), {}).values()
                    for tech in techs
                })
                # Store BOM metadata for reference
                node["bom"] = bom

        self._add_credential_reuse_edges(graph)
        self._add_phishing_edges(graph)
        self._collapse_submodel_boxes(graph)

        self._graph = graph
        logger.debug("GDAF: graph built with %d nodes from %d model(s)", len(graph), len(self._all_models))
        return graph

    def _is_user_endpoint(self, node: Dict) -> bool:
        if node.get("kind") != "server":
            return False
        node_type = str(node.get("type", "")).lower().replace("_", "-")
        return node_type in _USER_ENDPOINT_TYPES or \
            self.mapper._normalize_type(node_type).replace("_", "-") in _USER_ENDPOINT_TYPES

    def _add_credential_reuse_edges(self, graph: Dict) -> None:
        """A user who logs in somewhere from their own device leaves those credentials on it.

        For each actor with a login flow to a server G and a flow to one of their own
        devices W (workstation, browser, phone), add the edge W → G: whoever controls W
        (phishing, malware) captures the credentials and logs in to G as that user. Without
        it a gateway such as a VPN can only be entered "with valid accounts" from outside,
        and the chain phishing → workstation → credential theft → VPN never shows as a path.
        """
        for actor_name, actor in list(graph.items()):
            if actor.get("kind") != "actor":
                continue
            servers = [e for e in actor["edges"] if graph.get(e["target"], {}).get("kind") == "server"]
            gated = [e for e in servers if needs_credentials(e)]
            devices = [e["target"] for e in servers if self._is_user_endpoint(graph[e["target"]])]
            for device in dict.fromkeys(devices):
                reachable = {e["target"] for e in graph[device]["edges"]}
                for login in gated:
                    gateway = login["target"]
                    if gateway == device or gateway in reachable:
                        continue
                    reachable.add(gateway)
                    graph[device]["edges"].append({
                        **login,
                        "dataflow_name": f"Credential reuse: {actor_name} on {device} → {gateway}",
                        "credential_reuse": True,
                        "via_actor": actor_name,
                        "source_flow": login.get("dataflow_name", ""),
                        "bidirectional": False,
                        "to_component": login.get("to_component", ""),
                        "from_component": "",
                    })

    def _add_phishing_edges(self, graph: Dict) -> None:
        """Mail and web reach every user's device, modelled or not.

        A user device that holds a way in (a login to another server, or a credential
        reuse edge) and that no external actor can reach in the model gets an edge from
        each external actor: phishing or a malicious site runs code there. Without it a
        model that does not draw the mail server (Ukraine 2016) never shows how the VPN
        credentials were stolen. When the model draws a way (mail server, web proxy),
        that way is used instead.
        """
        externals = [n for n, node in graph.items()
                     if node.get("kind") == "actor" and not node.get("is_trusted", True) and node["edges"]]
        devices = [n for n, node in graph.items() if self._is_user_endpoint(node)
                   and any(needs_credentials(e) or e.get("credential_reuse") for e in node["edges"])
                   and any(n in {e["target"] for e in a["edges"]}
                           for a in graph.values() if a.get("kind") == "actor" and a.get("is_trusted", False))]
        reached = set()
        for attacker in externals:
            reached |= self._reachable(graph, attacker)
        for attacker in externals:
            for device in devices:
                if device in reached:
                    continue
                graph[attacker]["edges"].append({
                    "target": device,
                    "dataflow_name": f"Phishing: {attacker} → {device}",
                    "protocol": "smtp",
                    "is_encrypted": False,
                    "is_authenticated": False,
                    "authentication": "none",
                    "data_value": 0.0,
                    "traversal_difficulty": graph[device].get("traversal_difficulty", "low"),
                    "bidirectional": False,
                    "phishing": True,
                    "to_component": "",
                    "from_component": "",
                })

    @staticmethod
    def _reachable(graph: Dict, start: str) -> set:
        seen, todo = {start}, [start]
        while todo:
            for e in graph.get(todo.pop(), {}).get("edges", []):
                if e["target"] not in seen:
                    seen.add(e["target"])
                    todo.append(e["target"])
        return seen

    def _is_credential_chain(self, path: List[Tuple[str, Dict]], graph: Dict) -> bool:
        """The path goes through a user's device, then logs in somewhere further on."""
        seen_device = False
        for i, (name, edge) in enumerate(path):
            if i == 0:
                continue
            if seen_device and (edge.get("credential_reuse") or needs_credentials(edge)):
                return True
            if self._is_user_endpoint(graph.get(name, {})):
                seen_device = True
        return False

    def _collapse_submodel_boxes(self, graph: Dict) -> None:
        """Replace every ``submodel=`` server by the sub-model it stands for.

        The box is not a host: an attacker reaches one of its components, and leaves
        it from one of them. So:

        - an edge into the box goes to the component it names (``to_component=``,
          ``"A/B"`` going down several levels), else to the sub-model's entry
          components, and keeps the real flow's protocol, encryption and authentication;
        - an edge out of the box leaves from the component it names
          (``from_component=``), else from the sub-model's exit components;
        - the box keeps no edge and is never an entry point or a target.

        Before this, the box stayed a hop with its own outgoing edges: GDAF went
        "DMZTier -> BackendServices" without crossing the DMZ's firewalls, and reached
        objectives on the box instead of the database inside it.
        """
        boxes: Dict[str, Dict[str, Any]] = {}
        for model in self._all_models:
            for server_props in model.servers:
                sub_tm = server_props.get("_submodel_tm") if isinstance(server_props, dict) else None
                if sub_tm is None:
                    continue
                key = self._node_key.get((id(model), server_props.get("name", "")))
                if not key or key not in graph:
                    continue
                inner = {
                    sp.get("name", ""): self._node_key.get((id(sub_tm), sp.get("name", "")))
                    for sp in sub_tm.servers if isinstance(sp, dict)
                }
                inner = {name: k for name, k in inner.items() if k in graph}
                if not inner:
                    continue
                entries = [inner[n] for n in entry_components(sub_tm) if n in inner] or list(inner.values())
                sources = set()
                for df in sub_tm.dataflows:
                    if getattr(df, "inherited_from", None):
                        continue
                    src = getattr(df, "source", None)
                    src_n = src.name if hasattr(src, "name") else str(src)
                    if src_n in inner:
                        sources.add(inner[src_n])
                exits = [k for k in inner.values() if k not in sources] or list(inner.values())
                boxes[key] = {"inner": inner, "entries": entries, "exits": exits}
        if not boxes:
            return

        def _split(path: str) -> Tuple[str, str]:
            parts = [p.strip() for p in str(path or "").split("/") if p.strip()]
            return (parts[0] if parts else ""), "/".join(parts[1:])

        # Exits first, so that a box nested in a box hands its edges down level by level.
        for key, box in boxes.items():
            for edge in graph[key]["edges"]:
                first, rest = _split(edge.get("from_component"))
                starts = [box["inner"][first]] if first in box["inner"] else box["exits"]
                for start in starts:
                    if start != edge["target"]:
                        graph[start]["edges"].append(dict(edge, from_component=rest))
            graph[key]["edges"] = []
            graph[key]["submodel_box"] = True

        # Entries: repeat while an edge still lands on a box (boxes inside boxes).
        for _ in range(len(boxes) + 1):
            changed = False
            for name, node in graph.items():
                kept: List[Dict] = []
                for edge in node["edges"]:
                    box = boxes.get(edge["target"])
                    if box is None:
                        kept.append(edge)
                        continue
                    changed = True
                    first, rest = _split(edge.get("to_component"))
                    targets = [box["inner"][first]] if first in box["inner"] else box["entries"]
                    for target in targets:
                        if target != name:
                            kept.append(dict(edge, target=target, to_component=rest))
                # Same flow redirected twice to the same component: keep one.
                seen = set()
                node["edges"] = []
                for edge in kept:
                    sig = (edge["target"], edge.get("dataflow_name", ""), edge.get("to_component", ""))
                    if sig not in seen:
                        seen.add(sig)
                        node["edges"].append(edge)
            if not changed:
                break

    @staticmethod
    def _model_label(model: Any) -> str:
        """Short name of a model, to tell apart components declared in several models."""
        name = str(getattr(getattr(model, "tm", None), "name", "") or "")
        if name and name != "model":
            return name
        path = getattr(model, "_model_file_path", None)
        return Path(path).parent.name if path else (name or "sub-model")

    def _merge_submodel_contexts(self, ctx: Dict, context_path: Optional[str]) -> Dict:
        """Add the attack objectives and threat actors that sub-models declare in their
        own context/ file (project mode). The main model's entries win on the same id."""
        from threat_analysis.utils import resolve_gdaf_context
        merged = dict(ctx or {})
        seen_paths = {str(Path(context_path).resolve())} if context_path else set()
        for model in self._all_models[1:]:
            try:
                sub_path = resolve_gdaf_context(model)
            except Exception:
                sub_path = None
            if not sub_path or str(Path(sub_path).resolve()) in seen_paths:
                continue
            seen_paths.add(str(Path(sub_path).resolve()))
            sub_ctx = self._load_context(sub_path)
            for section in ("attack_objectives", "threat_actors"):
                extra = [e for e in (sub_ctx.get(section) or []) if isinstance(e, dict)]
                if not extra:
                    continue
                current = list(merged.get(section) or [])
                ids = {e.get("id") for e in current if isinstance(e, dict)}
                for entry in extra:
                    if entry.get("id") not in ids:
                        current.append(entry)
                        ids.add(entry.get("id"))
                merged[section] = current
                logger.info("GDAF: %s from sub-model context %s merged", section, sub_path)
        return merged

    @staticmethod
    def _model_bom_directory(model: Any) -> Optional[str]:
        """BOM directory of one model (DSL bom_directory, else BOM/ next to its file)."""
        from threat_analysis.utils import resolve_bom_directory
        try:
            return resolve_bom_directory(model)
        except Exception:  # a missing BOM must never stop GDAF
            return None

    def _boundary_info_for_model(self, model: Any, boundary_obj) -> Dict:
        """Look up boundary properties by matching the object within a specific model."""
        for _key, binfo in model.boundaries.items():
            if binfo.get("boundary") is boundary_obj:
                return binfo
        return {}

    # ------------------------------------------------------------------
    # Entry point detection
    # ------------------------------------------------------------------

    def _find_entry_points(self, graph: Dict, actor: Dict) -> List[str]:
        entry_pref = actor.get("entry_preference", "internet-facing")
        entries = []

        if entry_pref == "insider":
            # Insider: any actor with isTrusted=True that has edges
            for name, node in graph.items():
                if node["kind"] == "actor" and node.get("is_trusted", False):
                    if node["edges"]:
                        entries.append(name)
        elif entry_pref == "internal":
            # Foothold already inside (a compromised workstation or host): anything that
            # sits in a trusted boundary, actor or server (no boundary: not inside)
            for name, node in graph.items():
                in_boundary = node.get("attrs", {}).get("boundary") is not None
                if in_boundary and node.get("boundary_trusted", False) and node["edges"]:
                    entries.append(name)
        elif entry_pref == "supply-chain" and any(
            self._is_supply_chain_node(node) and node["edges"] for node in graph.values()
        ):
            # Compromised build or distribution component (CI/CD, repository, registry)
            for name, node in graph.items():
                if self._is_supply_chain_node(node) and node["edges"]:
                    entries.append(name)
        else:
            # External: actors in untrusted boundaries, or first reachable servers
            for name, node in graph.items():
                if node["kind"] == "actor" and not node.get("is_trusted", True):
                    if node["edges"]:
                        entries.append(name)
            if not entries:
                # Fallback: untrusted servers (VPN gateway, edge router etc.)
                for name, node in graph.items():
                    if node["kind"] == "server" and not node.get("boundary_trusted", True):
                        if node["edges"]:
                            entries.append(name)
                # Also add internet-facing servers regardless of boundary trust
                for name, node in graph.items():
                    if node["kind"] == "server" and node.get("internet_facing", False):
                        if node["edges"] and name not in entries:
                            entries.append(name)

        return entries

    @staticmethod
    def _is_supply_chain_node(node: Dict) -> bool:
        node_type = str(node.get("type", "")).lower().replace("_", "-")
        return node["kind"] == "server" and any(m in node_type for m in _SUPPLY_CHAIN_TYPE_MARKERS)

    # ------------------------------------------------------------------
    # BFS path finding
    # ------------------------------------------------------------------

    def _bfs_paths(
        self, graph: Dict, start: str, end: str, max_hops: int
    ) -> List[List[Tuple[str, Dict]]]:
        """
        BFS from start to end. Returns list of paths.
        Each path = list of (node_name, edge_dict) tuples, ending with (end, {}).
        """
        # Each queue item: (current_node, path_so_far)
        # path_so_far = list of (node_name, edge_used_to_reach_this_node)
        queue = deque()
        queue.append((start, [(start, {})]))
        paths = []
        expansions = 0

        while queue:
            expansions += 1
            if expansions > _MAX_BFS_EXPANSIONS:
                # Dense graph: enumerating every simple path is exponential. BFS
                # yields shortest paths first, so what was collected is the useful part.
                logger.warning("GDAF: path search budget (%d) exhausted %s -> %s", _MAX_BFS_EXPANSIONS, start, end)
                break
            current, path = queue.popleft()
            if len(path) > max_hops + 1:
                continue
            if current == end:
                paths.append(path)
                if len(paths) >= 20:  # collect at most 20 raw paths
                    break
                continue
            visited_in_path = {n for n, _ in path}
            for edge in graph.get(current, {}).get("edges", []):
                neighbor = edge["target"]
                if neighbor in visited_in_path:
                    continue
                new_path = path + [(neighbor, edge)]
                queue.append((neighbor, new_path))

        return paths

    # ------------------------------------------------------------------
    # Scenario construction
    # ------------------------------------------------------------------

    def _build_scenario(
        self,
        path: List[Tuple[str, Dict]],
        objective: Dict,
        actor: Dict,
        graph: Dict,
        acceptable_risk: float,
    ) -> Optional[AttackScenario]:
        if len(path) < 2:
            return None

        known_ttps = actor.get("known_ttps", [])
        capable_tactics = actor.get("capable_tactics", None)
        hops: List[AttackHop] = []
        hop_detection_coverages: List[float] = []
        # What the attacker holds so far, and the lead techniques already used:
        # each hop's lead is chosen with its preconditions in mind (see
        # _pick_lead) instead of independently of the previous hops.
        state = technique_states.start_state(actor.get("entry_preference"))
        used_leads: set = set()
        path_techniques: List[str] = []  # leads and enablers so far, in order

        for i, (node_name, edge) in enumerate(path):
            # Skip the very first entry (that's the attacker actor, not a hop target)
            if i == 0:
                continue

            node = graph.get(node_name, {})
            asset_type = node.get("type", "default")

            # Determine hop position
            if i == 1:
                hop_pos = "entry"
            elif i == len(path) - 1:
                hop_pos = "target"
            else:
                hop_pos = "intermediate"

            # Build asset attrs for the mapper (combining node info + edge info)
            asset_attrs = {
                "type": asset_type,
                "is_authenticated": edge.get("is_authenticated", False),
                "authentication": edge.get("authentication", "none"),
                "is_encrypted": edge.get("is_encrypted", False),
                "mfa_enabled": node.get("mfa_enabled", False),
                "encryption": node.get("encryption", ""),
                "tags": node.get("tags", []),
            }

            node_services = node.get("services", set())
            node_credentials = node.get("credentials_stored", False)

            techniques = self.mapper.get_techniques(
                asset_type=asset_type,
                asset_attrs=asset_attrs,
                hop_position=hop_pos,
                actor_known_ttps=known_ttps,
                actor_capable_tactics=capable_tactics,
                top_k=self._LEAD_POOL,
                services=node_services,
                credentials_stored=node_credentials,
                cve_techniques=node.get("cve_techniques"),
                threat_techniques=(
                    self._threat_techniques().get(node_name, set())
                    | self._threat_techniques().get(edge.get("dataflow_name", ""), set())
                ),
            )
            # Credentials captured on the user's device just before: the keylogger
            # step shows in the Attack Flow and the login needs no other enabler.
            captured: List[str] = []
            if edge.get("credential_reuse") and not state.has("credentials", node_name):
                state.held.add("credentials")
                captured = [_CREDENTIAL_CAPTURE]
            techniques, enablers, unmet = self._pick_lead(
                techniques, node_name, state, used_leads, is_entry=(hop_pos == "entry"),
                path_techniques=path_techniques,
                controls=self.hop_controls(edge, node),
            )
            enablers = captured + enablers
            path_techniques += enablers + ([techniques[0].id] if techniques else [])
            hop_grants: List[str] = ["credentials"] if captured else []
            for e in enablers[len(captured):]:
                hop_grants += state.gain(e, node_name)
            if techniques:
                used_leads.add(techniques[0].id)
                hop_grants += state.gain(techniques[0].id, node_name)

            # Compute hop risk weight from vulnerability signals
            hop_weight = 1.0
            if not edge.get("is_authenticated", False):
                hop_weight += self._hop_weights["no_auth"]
            if not edge.get("is_encrypted", False):
                hop_weight += self._hop_weights["no_encryption"]
            if not node.get("mfa_enabled", False):
                hop_weight += self._hop_weights["no_mfa"]
            cia_score = self._cia_score(node)
            hop_weight += cia_score * self._hop_weights["cia_contribution"]

            # Data value bonus: high-classification data makes this edge more attractive
            hop_weight += edge.get("data_value", 0.0) * self._hop_weights["data_value_factor"]

            # Traversal difficulty bonus: easier segments are higher risk for the attacker
            hop_weight += self._traversal_bonus_map.get(edge.get("traversal_difficulty", "low"), 0.1)

            # CVE exposure bonus: unpatched CVEs on this node make it a more attractive target
            cve_count = node.get("cve_count", 0)
            if cve_count > 0:
                hop_weight += min(cve_count * self._hop_weights["cve_per_cve"], self._hop_weights["cve_cap"])

            # Track detection coverage for scenario-level average
            hop_detection_coverages.append(node.get("detection_coverage", 0.0))

            # Use average technique score (not sum) to avoid score inflation with top_k
            avg_tech_score = (sum(t.score for t in techniques) / len(techniques)) if techniques else 0.5
            hop_score = avg_tech_score * hop_weight
            success_p = self._hop_probability(techniques, edge, node, len(enablers))
            hops.append(AttackHop(
                asset_name=node_name,
                asset_type=asset_type,
                techniques=techniques,
                dataflow_name=edge.get("dataflow_name", ""),
                protocol=edge.get("protocol", ""),
                is_encrypted=edge.get("is_encrypted", False),
                is_authenticated=edge.get("is_authenticated", False),
                hop_score=round(hop_score, 2),
                hop_position=hop_pos,
                enablers=enablers,
                grants=hop_grants,
                unmet=unmet,
                success_probability=success_p,
                kev_cves=list(node.get("kev_cves", []) or []),
                credential_reuse=bool(edge.get("credential_reuse", False)),
            ))

        if not hops:
            return None

        path_probability = 1.0
        for h in hops:
            path_probability *= h.success_probability
        # Risk = exposure × likelihood: the hops' average score (how exposed and
        # valuable the route is) scaled by the path's success probability, so a
        # long chain of uncertain steps no longer ties with a short, easy one.
        avg_hop_score = sum(h.hop_score for h in hops) / max(len(hops), 1)
        path_score = round(avg_hop_score * (self._LIKELIHOOD_FLOOR + path_probability), 2)

        # Add a CIA bonus from the target asset's criticality.
        # Additive to keep independent from the path difficulty score.
        target_node = graph.get(path[-1][0], {})
        target_cia = self._cia_score(target_node)
        path_score = round(path_score + target_cia * self._target_cia_bonus, 2)

        # Compute scenario-level detection coverage (average of all hop nodes)
        avg_detection = (
            sum(hop_detection_coverages) / len(hop_detection_coverages)
            if hop_detection_coverages else 0.0
        )

        # Thresholds calibrated for avg_tech_score × hop_weight scoring:
        # hop_weight ~ 1.0–2.0, avg_tech_score ~ 1.0–2.5 → hop_score ~ 1.0–5.0
        # path_score (average) ~ 1.0–5.0 + CIA bonus 0–0.5
        risk_level = compute_risk_level(path_score, self._risk_thresholds)

        target_name = path[-1][0]

        # Deterministic id from the path signature — same model in, same ids out,
        # so two GDAF runs (and the debate ablation baseline) are diffable.
        _sig = "|".join([
            str(objective.get("id", "")),
            str(actor.get("id", "")),
            ">".join(n for n, _ in path),
        ])
        _sid = hashlib.sha1(_sig.encode("utf-8")).hexdigest()[:8].upper()

        return AttackScenario(
            scenario_id=f"GDAF-{_sid}",
            objective_id=objective["id"],
            objective_name=objective["name"],
            objective_description=objective.get("description", ""),
            objective_business_impact=objective.get("business_impact", ""),
            objective_mitre_final_tactic=objective.get("mitre_final_tactic", ""),
            actor_id=actor["id"],
            actor_name=actor["name"],
            actor_sophistication=actor.get("sophistication", "medium"),
            entry_point=path[0][0],  # the attacker actor
            target_asset=target_name,
            hops=hops,
            path_score=path_score,
            risk_level=risk_level,
            detection_coverage=round(avg_detection, 2),
            unacceptable_risk=path_score >= acceptable_risk,
            min_technique_score=getattr(self, "_min_technique_score", 0.8),
            actor_entry_preference=str(actor.get("entry_preference", "") or ""),
            path_probability=round(path_probability, 4),
        )

    # Candidates the lead technique is chosen from, techniques kept per hop, and the
    # score cost of each enabler step and of repeating a lead already on the path.
    _LEAD_POOL = 6
    _HOP_TECHNIQUES = 3
    _ENABLER_COST = 0.2
    _REPEAT_COST = 0.5
    # Bonus for a candidate that real intrusions combine with the path so far
    # (CTID TIE co-occurrence, core/technique_cooccurrence.py): up to this much.
    _COOCCURRENCE_WEIGHT = 0.3
    _OVERUSE_STEP = 0.03
    _OVERUSE_CAP = 0.3

    def _pick_lead(
        self,
        techniques: List[ScoredTechnique],
        node_name: str,
        state: "technique_states.AttackerState",
        used_leads: set,
        is_entry: bool,
        path_techniques: Optional[List[str]] = None,
        controls: Optional[Dict[str, bool]] = None,
    ) -> Tuple[List[ScoredTechnique], List[str], List[str]]:
        """Choose the hop's lead technique given what the attacker already holds.

        Effective score = mapper score − cost per enabler step needed − cost if the
        technique already led an earlier hop + a co-occurrence bonus when real
        intrusions combine it with the techniques already on the path. The lead goes first, followed by the
        next best techniques (OR branches in the .afb). Returns (techniques,
        enablers for the lead, preconditions still unmet).

        ``controls`` (see hop_controls) takes away the techniques a control on
        this hop blocks, as leads and as enablers. When all are blocked, the best
        one is kept with ``blocked:<control>`` in the unmet list.
        """
        if not techniques:
            return [], [], []
        if controls:
            allowed = [t for t in techniques if not technique_states.blocked_by(t.id, controls)]
            if not allowed:
                lead = techniques[0]
                blocked = ["blocked:" + c for c in technique_states.blocked_by(lead.id, controls)]
                return techniques[: self._HOP_TECHNIQUES], [], blocked
            techniques = allowed
        pool_ids = [t.id for t in techniques]
        used_families = {u.split(".")[0] for u in used_leads}
        # Model-wide lead usage: a family that already leads many hops in other
        # scenarios costs a little more, so the report is not 40 × the same two.
        usage = getattr(self, "_lead_usage", None)
        if usage is None:
            usage = self._lead_usage = {}
        best = None
        for t in techniques:
            enablers, unmet = technique_states.plan_enablers(
                t.id, node_name, state, is_entry, preferred=pool_ids, controls=controls,
            )
            eff = (t.score - self._ENABLER_COST * len(enablers)
                   - (self._REPEAT_COST if t.id.split(".")[0] in used_families else 0.0)
                   - min(self._OVERUSE_STEP * usage.get(t.id.split(".")[0], 0), self._OVERUSE_CAP)
                   + self._COOCCURRENCE_WEIGHT * affinity(t.id, path_techniques or [])
                   - (1.0 if unmet else 0.0))
            if best is None or eff > best[0]:
                best = (eff, t, enablers, unmet)
        _, lead, enablers, unmet = best
        fam = lead.id.split(".")[0]
        usage[fam] = usage.get(fam, 0) + 1
        rest = [t for t in techniques if t is not lead and t.id not in enablers]
        # OR branches should be real alternatives: techniques of another family
        # come before sub-techniques of the lead (T1078 → T1133, not T1078.001).
        rest.sort(key=lambda t: t.id.split(".")[0] == fam)
        return [lead] + rest[: self._HOP_TECHNIQUES - 1], enablers, unmet

    @staticmethod
    def hop_controls(edge: Dict, node: Dict) -> Dict[str, bool]:
        """Controls present on a hop, as config ``control_gates`` names them."""
        return {
            "encryption": bool(edge.get("is_encrypted", False)),
            "mfa": bool(node.get("mfa_enabled", False)),
        }

    def _threat_techniques(self) -> Dict[str, set]:
        """ATT&CK IDs of the threats already found per element name (all models).

        Rule and chained threats come from ``threats_raw``; AI threats sit on the
        pytm elements (``element.threats``, source "AI") once enrichment ran.
        """
        cached = getattr(self, "_threat_tech_cache", None)
        if cached is not None:
            return cached
        out: Dict[str, set] = {}

        def add(element: Any, threat: Any) -> None:
            ids = getattr(threat, "attack_ids", None)
            if ids is None and isinstance(threat, dict):
                ids = threat.get("attack_ids")
            name = getattr(element, "name", None)
            if ids and name:
                out.setdefault(str(name), set()).update(str(i) for i in ids if i)

        for model in self._all_models:
            for item in getattr(model, "threats_raw", None) or []:
                if isinstance(item, tuple) and len(item) == 2:
                    add(item[1], item[0])
            elements = (
                [a.get("object") for a in getattr(model, "actors", []) or [] if isinstance(a, dict)]
                + [s.get("object") for s in getattr(model, "servers", []) or [] if isinstance(s, dict)]
                + list(getattr(model, "dataflows", []) or [])
            )
            for el in elements:
                for t in getattr(el, "threats", None) or []:
                    if getattr(t, "source", "") == "AI":
                        add(el, t)
        self._threat_tech_cache = out
        return out

    # Hop success probability (attack-graph style: a path's likelihood is the product
    # of its steps, so long or hard chains rank lower than an average would show).
    _P_SIGNALS = {"no_auth": 0.15, "no_encryption": 0.05, "no_mfa": 0.10}
    _P_TRAVERSAL = {"low": 0.05, "medium": 0.0, "high": -0.15}
    _P_ENABLER = 0.8  # each enabler step must succeed too
    # path_score = average hop score × (floor + path_probability): 0.5–1.4 × the
    # average, so the existing risk thresholds keep their scale.
    _LIKELIHOOD_FLOOR = 0.5
    _P_MIN, _P_MAX = 0.05, 0.9

    def _hop_probability(self, techniques, edge: Dict, node: Dict, n_enablers: int) -> float:
        """Probability that the attacker completes this hop.

        Lead technique fit (mapper score s → s/(s+1)), raised by missing controls on
        the dataflow and the node, lowered by detection coverage and hard traversal;
        combined with the best real-world exploitation prior of the node's CVEs
        (KEV / EPSS, core/exploit_priors.py) as an independent route in
        (1 − (1 − p)(1 − prior)); multiplied by 0.8 per enabler step.
        """
        lead = techniques[0].score if techniques else 0.5
        p = lead / (lead + 1.0)
        if not edge.get("is_authenticated", False):
            p += self._P_SIGNALS["no_auth"]
        if not edge.get("is_encrypted", False):
            p += self._P_SIGNALS["no_encryption"]
        if not node.get("mfa_enabled", False):
            p += self._P_SIGNALS["no_mfa"]
        p += self._P_TRAVERSAL.get(str(edge.get("traversal_difficulty", "low")).lower(), 0.0)
        p *= 1.0 - 0.3 * float(node.get("detection_coverage", 0.0) or 0.0)
        p = min(max(p, self._P_MIN), self._P_MAX)
        prior = float(node.get("exploit_prior", 0.0) or 0.0)
        if prior:
            p = 1.0 - (1.0 - p) * (1.0 - prior)
        p *= self._P_ENABLER ** n_enablers
        return round(min(max(p, self._P_MIN), self._P_MAX), 3)

    def _cia_score(self, node: Dict) -> float:
        """Compute normalized CIA score 0.0–1.0 from node attributes."""
        LEVEL = {"critical": 3, "high": 2, "medium": 1, "low": 0}
        c = LEVEL.get(str(node.get("confidentiality", "low")).lower(), 0)
        i = LEVEL.get(str(node.get("integrity", "low")).lower(), 0)
        a = LEVEL.get(str(node.get("availability", "low")).lower(), 0)
        return min((c * 3 + i * 2 + a) / 18.0, 1.0)  # max = 18 → 1.0

    # ------------------------------------------------------------------
    # Context loading
    # ------------------------------------------------------------------

    @staticmethod
    def _load_context(context_path: Optional[str]) -> Dict:
        if not context_path:
            return {}
        p = Path(context_path)
        if not p.exists():
            logger.warning("GDAF: context file not found: %s", context_path)
            return {}
        try:
            with open(p, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as exc:
            logger.error("GDAF: failed to load context %s: %s", context_path, exc)
            return {}

    @staticmethod
    def _auto_context(threat_model: Any) -> Dict:
        """Generate a minimal GDAF context from the ThreatModel when no YAML is provided.

        Targets the servers with the highest combined CIA score; uses a single generic
        adversary so that attack paths are always evaluated even without a hand-crafted
        context file.
        """
        logger.info("GDAF: no context file — auto-generating minimal context from ThreatModel")

        # Score servers by CIA values to identify crown-jewel targets
        _LEVEL = {"critical": 3, "high": 2, "medium": 1, "low": 0}
        scored = []
        for s in threat_model.servers:
            props = s if isinstance(s, dict) else vars(s) if hasattr(s, "__dict__") else {}
            name = props.get("name") or getattr(s, "name", "")
            if not name:
                continue
            c = _LEVEL.get(str(props.get("confidentiality", "low")).lower(), 0)
            i = _LEVEL.get(str(props.get("integrity", "low")).lower(), 0)
            a = _LEVEL.get(str(props.get("availability", "low")).lower(), 0)
            scored.append((c + i + a, name))

        scored.sort(reverse=True)
        top_targets = [name for _, name in scored[:3]] or ["*"]

        objectives = [
            {
                "id": "OBJ-AUTO-001",
                "name": "Compromise high-value assets",
                "description": "Auto-generated objective: reach the highest-CIA servers",
                "target_asset_names": top_targets,
                "target_types": ["database", "server"],
                "mitre_final_tactic": "impact",
                "business_impact": "Data breach / service disruption",
            }
        ]
        actors = [
            {
                "id": "ACT-AUTO-001",
                "name": "Generic External Adversary",
                "sophistication": "medium",
                "objectives": ["OBJ-AUTO-001"],
                "initial_access": "internet",
                "assumed_breach": False,
            }
        ]
        # These values intentionally mirror gdaf.defaults in scoring_config.yaml.
        # _auto_context() is @staticmethod and cannot access _gdaf_defaults; the
        # hardcoded values here take precedence over YAML defaults when auto-context
        # is active (run() reads risk_criteria first, then falls back to _gdaf_defaults).
        risk_criteria = {"max_hops": 7, "max_paths_per_objective": 3, "acceptable_risk_score": 5.0}
        return {
            "attack_objectives": objectives,
            "threat_actors": actors,
            "risk_criteria": risk_criteria,
        }
