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
AttackFlowBuilder — generates Attack Flow (.afb) files from GDAF AttackScenario objects.

Each scenario produces one AFB file in output_dir/gdaf/<objective_id>/<actor_id>_<scenario_id>.afb
Also produces a summary_matrix.json for the HTML report.

Files follow the Attack Flow Builder v4 format (see generation/afb_format.py)
and carry MITRE D3FEND countermeasure blocks under each action.
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from threat_analysis.core.asset_technique_mapper import ScoredTechnique
from threat_analysis.core.d3fend_mapping import countermeasures_for
from threat_analysis.core.gdaf_engine import AttackScenario, AttackHop
from threat_analysis.generation import afb_format

logger = logging.getLogger(__name__)

DARK_THEME = afb_format.THEME


class AttackFlowBuilder:
    """Builds AFB files from GDAF AttackScenario objects."""

    def __init__(self, scenarios: List[AttackScenario], model_name: str = "Threat Model",
                 countermeasures_per_action: int = 2):
        self.scenarios = scenarios
        self.model_name = model_name
        # MITRE D3FEND countermeasure blocks linked to each action (0 disables them).
        self.countermeasures_per_action = countermeasures_per_action

    def generate_and_save(self, output_dir: str) -> Dict[str, Any]:
        """
        Generate AFB files for all scenarios.
        Returns summary dict: {objective_id: {actor_id: [file_paths]}}
        """
        out = Path(output_dir) / "gdaf"
        out.mkdir(parents=True, exist_ok=True)

        summary = {}
        generated = []

        for scenario in self.scenarios:
            obj_dir = out / scenario.objective_id
            obj_dir.mkdir(exist_ok=True)

            filename = f"{scenario.actor_id}_{scenario.scenario_id}.afb"
            file_path = obj_dir / filename

            flow_data = self._build_afb(scenario)
            try:
                with open(file_path, "w", encoding="utf-8") as f:
                    json.dump(flow_data, f, indent=2)
                generated.append(str(file_path))
                logger.info("GDAF: wrote %s", file_path)
            except Exception as exc:
                logger.error("GDAF: failed to write %s: %s", file_path, exc)
                continue

            key = f"{scenario.objective_id}/{scenario.actor_id}"
            summary.setdefault(key, []).append(filename)

        # Write summary matrix JSON
        self._write_summary(out, summary)
        logger.info("GDAF AttackFlowBuilder: generated %d scenario files", len(generated))
        return summary

    # ------------------------------------------------------------------
    # AFB construction
    # ------------------------------------------------------------------

    def _build_afb(self, scenario: AttackScenario) -> Dict:
        all_objects = []
        layout = {}

        # previous_nodes: last node(s) before the current hop.
        # For OR branches this is the list of action nodes; otherwise a single-element list.
        previous_nodes: List[Dict] = []
        min_score = getattr(scenario, "min_technique_score", 0.8)

        x_pos = 0
        y_increment = 220  # vertical spacing between OR-branch action nodes

        # Entry point node
        entry_node = self._make_asset_node(
            f"Entry: {scenario.entry_point}",
            f"Attacker entry point — {scenario.actor_name} ({scenario.actor_sophistication})"
        )
        all_objects.extend(self._flatten(entry_node))
        previous_nodes = [entry_node["node"]]
        layout[entry_node["node"]["instance"]] = [x_pos, 0]
        x_pos += 360

        for hop in scenario.hops:
            # Enabler steps (core/technique_states.py): techniques that obtain the
            # lead technique's preconditions, chained in sequence before the hop.
            for enabler_id in getattr(hop, "enablers", []) or []:
                enabler_node = self._make_action_node(self._enabler_technique(enabler_id, hop))
                all_objects.extend(self._flatten(enabler_node))
                layout[enabler_node["node"]["instance"]] = [x_pos, 0]
                self._add_countermeasures([(enabler_node["node"], enabler_id)], x_pos, 0, all_objects, layout)
                x_pos += 360
                for prev in previous_nodes:
                    all_objects.extend(self._make_connection(prev, enabler_node["node"]))
                previous_nodes = [enabler_node["node"]]

            # Filter techniques above the score threshold (always keep at least the best one)
            eligible = [t for t in hop.techniques if t.score >= min_score]
            if not eligible and hop.techniques:
                eligible = [hop.techniques[0]]  # fallback: always show the best

            # Build OR-branch action nodes (one per eligible technique)
            action_nodes: List[Dict] = []
            n = len(eligible)
            lowest_y = 0
            # Spread action nodes vertically around y=0
            for idx, tech in enumerate(eligible):
                y_offset = int((idx - (n - 1) / 2) * y_increment)
                lowest_y = max(lowest_y, y_offset)
                action_node = self._make_action_node(tech)
                all_objects.extend(self._flatten(action_node))
                action_nodes.append(action_node["node"])
                layout[action_node["node"]["instance"]] = [x_pos, y_offset]
            self._add_countermeasures(
                list(zip(action_nodes, [t.id for t in eligible])), x_pos, lowest_y, all_objects, layout
            )
            x_pos += 360

            # Asset node for this hop (convergence point of all OR branches)
            vuln_notes = []
            if not hop.is_authenticated:
                vuln_notes.append("no authentication")
            if not hop.is_encrypted:
                vuln_notes.append("cleartext")
            vuln_str = " | ".join(vuln_notes) if vuln_notes else "authenticated + encrypted"
            best_tech = eligible[0] if eligible else None
            asset_desc = (
                f"[{hop.asset_type}] {hop.protocol} — {vuln_str}"
                + (f" — {best_tech.rationale}" if best_tech else "")
            )
            asset_node = self._make_asset_node(hop.asset_name, asset_desc)
            all_objects.extend(self._flatten(asset_node))
            layout[asset_node["node"]["instance"]] = [x_pos, 0]
            x_pos += 360

            # Connect: each previous node → each action node (OR fan-out from previous asset)
            for prev in previous_nodes:
                for act in action_nodes:
                    all_objects.extend(self._make_connection(prev, act))

            # Connect: each action node → current asset node (OR fan-in to asset)
            for act in action_nodes:
                all_objects.extend(self._make_connection(act, asset_node["node"]))

            previous_nodes = [asset_node["node"]]

            # Condition node: what the attacker holds after this hop, which the
            # next hop's techniques may require (Attack Flow "condition"; the
            # flow continues on its True branch).
            if getattr(hop, "grants", None):
                cond_node = self._make_condition_node(
                    f"Attacker gains {', '.join(hop.grants)} ({hop.asset_name})"
                )
                all_objects.extend(self._flatten(cond_node))
                layout[cond_node["node"]["instance"]] = [x_pos, 0]
                x_pos += 360
                all_objects.extend(self._make_connection(asset_node["node"], cond_node["node"]))
                previous_nodes = [cond_node["node"]]

        # Objective node (final goal)
        obj_desc = (
            f"Objective: {scenario.objective_name}\n"
            f"Impact: {scenario.objective_business_impact}\n"
            f"Risk: {scenario.risk_level} (score {scenario.path_score})"
        )
        obj_node = self._make_objective_node(scenario.objective_name, obj_desc)
        all_objects.extend(self._flatten(obj_node))
        layout[obj_node["node"]["instance"]] = [x_pos, 0]

        # Connect last asset(s) → objective
        for prev in previous_nodes:
            all_objects.extend(self._make_connection(prev, obj_node["node"]))

        flow_name = (
            f"{self.model_name} | {scenario.objective_name} | {scenario.actor_name}"
        )
        flow_description = " → ".join(
            [scenario.entry_point] + [h.asset_name for h in scenario.hops] + [scenario.objective_name]
        )
        afb = afb_format.flow_file(
            flow_name, flow_description, all_objects, layout,
            author="SecOpsTM GDAF", scope="attack-tree",
        )
        afb["_gdaf_meta"] = {
            "scenario_id": scenario.scenario_id,
            "objective_id": scenario.objective_id,
            "actor_id": scenario.actor_id,
            "path_score": scenario.path_score,
            "risk_level": scenario.risk_level,
            "unacceptable_risk": scenario.unacceptable_risk,
            "hop_count": len(scenario.hops),
        }
        return afb

    def _add_countermeasures(self, actions, x_pos: int, lowest_y: int,
                             all_objects: List[Dict], layout: Dict) -> None:
        """D3FEND countermeasure blocks under a column of action blocks.

        ``actions`` is a list of (action block, ATT&CK technique ID). Each action
        links to its top ``countermeasures_per_action`` countermeasures; one block
        per countermeasure per column, shared by the actions it counters.
        """
        if self.countermeasures_per_action <= 0:
            return
        blocks: Dict[str, Dict] = {}
        for action, tech_id in actions:
            if afb_format.is_sparta(tech_id):
                continue
            for cm in countermeasures_for(tech_id, limit=self.countermeasures_per_action):
                block = blocks.get(cm["id"])
                if block is None:
                    block = afb_format.countermeasure_block(cm)
                    blocks[cm["id"]] = block
                    all_objects.extend(afb_format.flatten(block))
                    layout[block["instance"]] = [x_pos, lowest_y + 200 + 130 * (len(blocks) - 1)]
                all_objects.extend(afb_format.connect(action, block, "270", "90"))

    # ------------------------------------------------------------------
    # Node factories
    # ------------------------------------------------------------------

    @staticmethod
    def _wrap(block: Dict) -> Dict:
        return {"node": block, "anchors": block["_anchors_list"]}

    def _make_anchors(self) -> tuple:
        """Anchors of a standard Attack Flow block (12 positions, every 30°)."""
        block = afb_format.make_block("asset", {})
        return block["anchors"], block["_anchors_list"]

    def _make_action_node(self, tech) -> Dict:
        """Create an AFB action node from a ScoredTechnique.

        The ttp tactic is the ATT&CK tactic ID (TA0001) the Builder expects;
        SPARTA techniques (IA-0006) keep their ST00xx tactic code.
        """
        tactic = tech.tactics[0] if tech.tactics else None
        if tactic is None and afb_format.is_sparta(tech.id):
            tactic = "ST0000"
        block = afb_format.action_block(
            tech.name, tech.id, tactic, f"{tech.name} ({tech.id}) — {tech.rationale}"
        )
        return self._wrap(block)

    @staticmethod
    def _enabler_technique(tech_id: str, hop: AttackHop) -> ScoredTechnique:
        from threat_analysis.core.attack_candidates import technique_names, technique_tactics
        return ScoredTechnique(
            id=tech_id,
            name=technique_names().get(tech_id, tech_id),
            tactics=technique_tactics(tech_id),
            score=0.0,
            rationale=f"precondition for the technique used on {hop.asset_name}",
        )

    def _make_condition_node(self, description: str) -> Dict:
        return self._wrap(afb_format.make_block("condition", {"description": description}))

    def _make_asset_node(self, name: str, description: str) -> Dict:
        return self._wrap(afb_format.make_block("asset", {"name": name, "description": description}))

    def _make_objective_node(self, name: str, description: str) -> Dict:
        # Attack Flow has no "objective" block: the objective is an asset with a prefix.
        return self._make_asset_node(f"[Objective] {name}", description)

    def _flatten(self, node_dict: Dict) -> List[Dict]:
        """Return flat list: [node, ...anchor_objs]"""
        return [node_dict["node"]] + node_dict["anchors"]

    def _make_connection(self, source_node: Dict, target_node: Dict,
                         src_angle=None, tgt_angle: int = 180) -> List[Dict]:
        """Wire a forward connection between two blocks.

        Leaves a condition on its True branch, any other block on its east (0°)
        anchor, and enters the target on its west (180°) anchor.
        """
        if src_angle is None:
            src_angle = afb_format.outgoing_anchor(source_node) if "id" in source_node else "0"
        return afb_format.connect(source_node, target_node, str(src_angle), str(tgt_angle))

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def _write_summary(self, gdaf_dir: Path, summary: Dict) -> None:
        rows = []
        for scenario in self.scenarios:
            rows.append({
                "scenario_id": scenario.scenario_id,
                "objective": scenario.objective_name,
                "actor": scenario.actor_name,
                "entry_point": scenario.entry_point,
                "target": scenario.target_asset,
                "hops": len(scenario.hops),
                "path_score": scenario.path_score,
                "risk_level": scenario.risk_level,
                "unacceptable_risk": scenario.unacceptable_risk,
                "techniques": [
                    {"hop": h.asset_name, "tech_id": h.techniques[0].id, "tech_name": h.techniques[0].name}
                    for h in scenario.hops if h.techniques
                ],
            })
        summary_data = {"model": "GDAF Summary", "scenarios": rows, "files": summary}
        summary_path = gdaf_dir / "gdaf_summary.json"
        try:
            with open(summary_path, "w", encoding="utf-8") as f:
                json.dump(summary_data, f, indent=2)
        except Exception as exc:
            logger.error("GDAF: cannot write summary: %s", exc)
