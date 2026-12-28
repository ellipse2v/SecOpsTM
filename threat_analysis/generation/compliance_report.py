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

"""Write the compliance deliverables: EBIOS RM (HTML, XLSX, JSON) and SPARTA (HTML, JSON).

Both are built on the GDAF paths, so they need a GDAF context YAML next to the model
(``context/*.yaml`` or ``gdaf_context`` in ``## Context``). Files go to
``<output>/compliance/``.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import textwrap
from pathlib import Path
from typing import Any, Dict, List

from jinja2 import Environment, FileSystemLoader, select_autoescape

from threat_analysis.core.ebios_rm import PHASES, build_ebios_rm
from threat_analysis.core.sparta_report import build_sparta_report, is_space_model

logger = logging.getLogger(__name__)

_TEMPLATES = Path(__file__).resolve().parent.parent / "templates"


def _env() -> Environment:
    return Environment(loader=FileSystemLoader(_TEMPLATES), autoescape=select_autoescape(["html", "xml"]))


def gdaf_inputs(threat_model: Any) -> tuple[List[Any], Dict[str, Any]]:
    """GDAF paths and context of a model, running GDAF if the report did not."""
    scenarios = getattr(threat_model, "gdaf_scenarios", None)
    context = getattr(threat_model, "gdaf_context", None)
    if scenarios is None or context is None:
        from threat_analysis.utils import run_gdaf_engine
        scenarios = run_gdaf_engine(threat_model) or []
        context = getattr(threat_model, "gdaf_context", None) or {}
    return list(scenarios or []), dict(context or {})


def _dot_id(text: str) -> str:
    escaped = str(text).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return '"' + escaped + '"'


def _render_svg(dot: str) -> str:
    """SVG from DOT with Graphviz; empty string when dot is missing or fails."""
    exe = shutil.which("dot")
    if not exe:
        return ""
    try:
        proc = subprocess.run([exe, "-Tsvg"], input=dot.encode("utf-8"), capture_output=True,
                              timeout=30, check=True)
    except (subprocess.SubprocessError, OSError) as exc:
        logger.warning("EBIOS RM: scenario graph not drawn: %s", exc)
        return ""
    svg = proc.stdout.decode("utf-8", "replace")
    return svg[svg.find("<svg"):] if "<svg" in svg else ""


_GRAPH_HEAD = ('digraph G { rankdir=LR; bgcolor="transparent"; '
               'node [fontname="Helvetica", fontsize=10, style="filled,rounded", shape=box, fillcolor="#eef1f5"]; '
               'edge [fontname="Helvetica", fontsize=8, color="#5b6675"]; ')


def scenario_graphs(data: Dict[str, Any]) -> Dict[str, str]:
    """One SVG per strategic scenario (its operational routes) and one overview ("all")."""
    w3, w4 = data["workshop3"], data["workshop4"]
    fe_names = {fe["id"]: fe["name"] for fe in data["workshop1"]["feared_events"]}
    stakeholder_elems = {e for st in w3["stakeholders"] for e in st["elements"]}
    ops_by_ss: Dict[str, List[Dict[str, Any]]] = {}
    for so in w4["operational_scenarios"]:
        ops_by_ss.setdefault(so["strategic"], []).append(so)

    def node(key: str, label: str, kind: str) -> str:
        style = {"ro": 'fillcolor="#f8d7da", shape=box',
                 "fe": 'fillcolor="#1f3a5f", fontcolor="white", shape=octagon',
                 "stake": 'fillcolor="#ffe0b2"', "asset": 'fillcolor="#eef1f5"'}[kind]
        return f"{_dot_id(key)} [label={_dot_id(label)}, {style}]; "

    def edges_text(edges: Dict[tuple, List[str]]) -> str:
        return "".join(f"{_dot_id(a)} -> {_dot_id(b)} [label={_dot_id(', '.join(lbl))}]; "
                       for (a, b), lbl in edges.items())

    graphs: Dict[str, str] = {}
    overview_nodes: Dict[str, str] = {}
    overview_edges: Dict[tuple, List[str]] = {}
    for ss in w3["strategic_scenarios"]:
        nodes: Dict[str, str] = {}
        edges: Dict[tuple, List[str]] = {}
        ro, fe = "ro:" + ss["risk_origin"], "fe:" + ss["feared_event"]
        nodes[ro] = node(ro, ss["risk_origin"], "ro")
        fe_label = textwrap.fill(fe_names.get(ss["feared_event"], ""), 32)
        nodes[fe] = node(fe, f"{ss['feared_event']}\n{fe_label}", "fe")
        for so in ops_by_ss.get(ss["id"], []):
            chain = [ro] + ["a:" + a for a in so["route"]] + [fe]
            for name in so["route"]:
                nodes["a:" + name] = node("a:" + name, name, "stake" if name in stakeholder_elems else "asset")
            for a, b in zip(chain, chain[1:]):
                edges.setdefault((a, b), []).append(so["id"])
        for (a, b), lbl in edges.items():  # keep labels short
            if len(lbl) > 3:
                edges[(a, b)] = lbl[:2] + [f"+{len(lbl) - 2}"]
        graphs[ss["id"]] = _render_svg(_GRAPH_HEAD + "".join(nodes.values()) + edges_text(edges) + "}")
        # overview: risk origin -> strategic scenario -> feared event, readable at any size
        sid = "ss:" + ss["id"]
        overview_nodes.update({ro: nodes[ro], fe: nodes[fe]})
        overview_nodes[sid] = (f"{_dot_id(sid)} [label={_dot_id(ss['id'] + chr(10) + ss['target_objective'])}, "
                               f"fillcolor=\"#eef1f5\"]; ")
        overview_edges.setdefault((ro, sid), []).append(f"V{ss['likelihood']}")
        overview_edges.setdefault((sid, fe), []).append(f"G{ss['severity']}")
    for key, lbl in overview_edges.items():
        overview_edges[key] = sorted(set(lbl))
    if w3["strategic_scenarios"]:
        graphs["all"] = _render_svg(_GRAPH_HEAD + "".join(overview_nodes.values()) + edges_text(overview_edges) + "}")
    return {k: v for k, v in graphs.items() if v}


def _write_json(path: Path, data: Dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def write_ebios_rm_xlsx(data: Dict[str, Any], path: Path) -> Path:
    """One sheet per workshop table, for analysts who finish the study in a spreadsheet."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    fr = data.get("lang") == "fr"
    t = (lambda f, e: f if fr else e)
    w1, w2, w3, w4, w5 = (data[f"workshop{i}"] for i in range(1, 6))
    labels = data["labels"]
    phase_names = labels["phase"]

    sheets = [
        (t("A1 Valeurs métier", "W1 Business values"),
         [t("Id", "Id"), t("Valeur métier", "Business value"), t("Nature", "Nature"),
          t("Description", "Description"), t("Biens supports", "Supporting assets")],
         [[v["id"], v["name"], labels["nature"][v["nature"]] + ("" if v["nature_source"] == "declared"
                                                                else f" ({labels['source']['estimated']})"),
           v["description"], ", ".join(v["supporting_assets"])] for v in w1["business_values"]]),
        (t("A1 Biens supports", "W1 Supporting assets"),
         [t("Bien support", "Supporting asset"), t("Nature", "Kind"), t("Type", "Type"),
          t("Périmètre", "Boundary"), t("De confiance", "Trusted"), t("Menaces du rapport", "Report threats"),
          t("Sévérité max", "Max severity")],
         [[a["name"], a["kind"], a["type"], a["boundary"], "" if a["trusted"] is None else str(a["trusted"]),
           a.get("threats", 0), a.get("threats_max_level", "")]
          for a in w1["supporting_assets"]]),
        (t("A1 Événements redoutés", "W1 Feared events"),
         [t("Id", "Id"), t("Événement redouté", "Feared event"), t("Valeur métier", "Business value"),
          t("Impacts", "Impacts"), t("Critères DICT", "DICT criteria"), t("Gravité", "Severity"),
          t("Source gravité", "Severity source"), t("Objectifs GDAF", "GDAF objectives")],
         [[e["id"], e["name"], e["business_value"], "; ".join(e["impacts"]),
           e["criteria_label"] + ("" if e["criteria_source"] == "declared" else f" ({labels['source']['estimated']})"),
           e["severity_label"], labels["source"][e["source"]], ", ".join(e["objectives"])]
          for e in w1["feared_events"]]),
        (t("A1 Socle de sécurité", "W1 Security baseline"),
         [t("Référentiel", "Reference"), t("État", "Status")],
         [[b["reference"], b["status"]] for b in w1["security_baseline"]]),
        (t("A2 Couples SR-OV", "W2 RO-TO pairs"),
         [t("Source de risque", "Risk origin"), t("Sophistication", "Sophistication"),
          t("Objectif visé", "Target objective"), t("Événement redouté", "Feared event"),
          t("Pertinence", "Pertinence"), t("Chemins trouvés", "Paths found"), t("Retenu", "Retained")],
         [[ro["name"], ro["sophistication"], p["objective_name"], p["feared_event"], p["pertinence_label"],
           p["paths"], t("oui", "yes") if p["retained"] else t("non", "no")]
          for ro in w2["risk_origins"] for p in ro["target_objectives"]]),
        (t("A3 Parties prenantes", "W3 Stakeholders"),
         [t("Partie prenante", "Stakeholder"), t("Catégorie", "Category"), t("Éléments", "Elements"),
          t("Dépendance", "Dependency"), t("Pénétration", "Penetration"), t("Exposition", "Exposure"),
          t("Maturité", "Maturity"), t("Confiance", "Trust"), t("Fiabilité cyber", "Cyber reliability"),
          t("Niveau de menace", "Threat level"), t("Zone", "Zone"), t("Chemins", "Paths"), t("Source", "Source")],
         [[s["name"], s["category"], ", ".join(s["elements"])]
          + ([s["calc"][k] for k in ("dependency", "penetration", "exposure", "maturity", "trust", "reliability",
                                     "threat_level")] if s["calc"] else [""] * 7)
          + [labels["zone"].get(s["zone"], ""), s["scenarios"], labels["source"][s["source"]]]
          for s in w3["stakeholders"]]),
        (t("A3 Scénarios stratégiques", "W3 Strategic scenarios"),
         [t("Id", "Id"), t("Source de risque", "Risk origin"), t("Objectif visé", "Target objective"),
          t("Points d'entrée", "Entry points"), t("Parties prenantes", "Stakeholders"),
          t("Biens visés", "Targeted assets"), t("Événement redouté", "Feared event"),
          t("Gravité", "Severity"), t("Vraisemblance", "Likelihood"), t("Scénarios opérationnels", "Operational scenarios"),
          t("Description", "Description")],
         [[s["id"], s["risk_origin"], s["target_objective"], ", ".join(s["entry_points"]),
           ", ".join(s["stakeholders"]), ", ".join(s["targets"]), s["feared_event"], f"G{s['severity']}",
           s["likelihood_label"], ", ".join(s["operational"]), s["narrative"]] for s in w3["strategic_scenarios"]]),
        (t("A4 Scénarios opérationnels", "W4 Operational scenarios"),
         [t("Id", "Id"), t("Scénario stratégique", "Strategic scenario"), t("Chemin", "Route")]
         + [phase_names[p] for p in PHASES]
         + [t("Vraisemblance", "Likelihood"), t("Niveau GDAF", "GDAF level"), t("Id GDAF", "GDAF id"),
            t("Déroulé", "Write-up"), t("Menaces du rapport", "Report threats")],
         [[o["id"], o["strategic"], " → ".join(o["route"])]
          + ["; ".join(f"{x['id']} {x['name']} ({x['asset']})" for x in o["phases"][p]) for p in PHASES]
          + [o["likelihood_label"], o["gdaf_risk_level"], o["gdaf_id"],
             "\n".join(f"{i}. {line}" for i, line in enumerate(o["writeup"], 1)),
             "\n".join(f"{st['asset']}: {', '.join(st.get('threats', []))}" for st in o["steps"] if st.get("threats"))]
          for o in w4["operational_scenarios"]]),
        (t("A5 Risques", "W5 Risks"),
         [t("Id", "Id"), t("Risque", "Risk"), t("Gravité", "Severity"), t("Vraisemblance", "Likelihood"),
          t("Niveau", "Level"), t("Chemins coupés", "Paths cut"), t("Vraisemblance résiduelle", "Residual likelihood"),
          t("Niveau résiduel", "Residual level"), t("Contre-mesures D3FEND", "D3FEND countermeasures"),
          t("Menaces du rapport", "Report threats"), t("Sévérité max des menaces", "Max threat severity"),
          t("Cohérence", "Consistency")],
         [[r["id"], r["label"], f"G{r['severity']}", f"V{r['likelihood']}", r["level_label"],
           f"{r['paths_cut']}/{r['paths']}", f"V{r['residual_likelihood']}", r["residual_level_label"],
           ", ".join(f"{c['id']} {c['name']}" for c in r["countermeasures"]),
           ", ".join(r.get("threats", [])), (r.get("threat_summary") or {}).get("max_level", ""),
           labels.get("consistency", {}).get(r.get("consistency", ""), "")] for r in w5["risks"]]),
        (t("A5 Plan de traitement", "W5 Treatment plan"),
         [t("Priorité", "Priority"), t("Mesure", "Measure"), t("Source", "Source"),
          t("Catégorie D3FEND", "D3FEND tactic"), t("Menaces du rapport", "Report threats"),
          t("Sur l'élément", "On element"), t("Difficulté", "Effort"), t("Chemins coupés", "Paths cut"),
          t("Part des chemins", "Share of paths")],
         [[a["priority_label"],
           a["name"] if a.get("source") == "threat" else f"{a['id']} {a['name']}",
           a.get("source_label", ""), a["tactic"], ", ".join(a.get("threats") or []), a["element"],
           a["effort_label"] + ("*" if a.get("effort_estimated") else ""),
           "" if a["priority"] == "recover" else a["scenarios_cut"],
           "" if a["priority"] == "recover" else f"{round(a['gain_share'] * 100)} %"]
          for a in w5["action_plan"]]),
        (t("Échelles", "Scales"),
         [t("Échelle", "Scale"), t("Niveau", "Level"), t("Définition", "Definition")],
         [[t("Gravité", "Severity"), f"G{g} {labels['severity'][str(g)]}", labels["severity_def"][str(g)]]
          for g in range(4, 0, -1)]
         + [[t("Vraisemblance", "Likelihood"), f"V{v} {labels['likelihood'][str(v)]}", labels["likelihood_def"][str(v)]]
            for v in range(4, 0, -1)]
         + [[t("Difficulté", "Effort"), labels["effort"][e], labels["effort_def"][e]] for e in ("low", "medium", "high")]
         + [[t("Critère DICT", "DICT criterion"), c, labels["criteria"][c]] for c in "DICT"]),
    ]

    wb = Workbook()
    wb.remove(wb.active)
    header_fill = PatternFill("solid", fgColor="1F3A5F")
    for title, header, rows in sheets:
        ws = wb.create_sheet(title[:31])
        ws.append(header)
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = header_fill
        for row in rows:
            ws.append(row)
        for col in ws.columns:
            width = max((len(str(c.value or "")) for c in col), default=10)
            ws.column_dimensions[col[0].column_letter].width = min(max(width + 2, 10), 60)
            for c in col[1:]:
                c.alignment = Alignment(wrap_text=True, vertical="top")
        ws.freeze_panes = "A2"
    wb.save(path)
    return path


def report_threats(threat_model: Any) -> List[Dict[str, Any]]:
    """Threats of the main report (with their T-0001 ids), or [] before it was generated."""
    threats = getattr(threat_model, "_report_all_detailed_threats", None)
    return [t for t in threats if isinstance(t, dict)] if isinstance(threats, list) else []


def main_report_href(output_dir: Path) -> str:
    """Link from compliance/ to the newest main HTML report of the run, or ''."""
    reports = sorted(Path(output_dir).glob("stride_mitre_report*.html"), key=lambda p: p.stat().st_mtime)
    return f"../{reports[-1].name}" if reports else ""


def write_ebios_rm(threat_model: Any, output_dir: Path, lang: str = "en") -> Dict[str, str]:
    """Write ebios_rm.{html,xlsx,json}; return their paths (empty when GDAF has no context)."""
    scenarios, context = gdaf_inputs(threat_model)
    if not context.get("attack_objectives"):
        logger.warning("EBIOS RM: no GDAF context with attack_objectives for this model, skipped")
        return {}
    data = build_ebios_rm(threat_model, scenarios, context, lang=lang, threats=report_threats(threat_model))
    data["threat_report"] = main_report_href(output_dir) if data["threats_linked"] else ""
    out = Path(output_dir) / "compliance"
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "ebios_rm.json", "html": out / "ebios_rm.html", "xlsx": out / "ebios_rm.xlsx"}
    _write_json(paths["json"], data)
    graphs = scenario_graphs(data)
    paths["html"].write_text(_env().get_template("ebios_rm_report.html").render(d=data, phases=PHASES,
                                                                               graphs=graphs),
                             encoding="utf-8")
    write_ebios_rm_xlsx(data, paths["xlsx"])
    logger.info("EBIOS RM deliverable written to %s", out)
    return {k: str(v) for k, v in paths.items()}


def write_sparta(threat_model: Any, output_dir: Path) -> Dict[str, str]:
    """Write sparta_report.{html,json}; return their paths (empty for a non-space model)."""
    if not is_space_model(threat_model):
        logger.warning("SPARTA: the model has no space segment element, skipped")
        return {}
    scenarios, _context = gdaf_inputs(threat_model)
    data = build_sparta_report(threat_model, scenarios)
    out = Path(output_dir) / "compliance"
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "sparta_report.json", "html": out / "sparta_report.html"}
    _write_json(paths["json"], data)
    paths["html"].write_text(_env().get_template("sparta_report.html").render(d=data), encoding="utf-8")
    logger.info("SPARTA deliverable written to %s", out)
    return {k: str(v) for k, v in paths.items()}


def write_compliance(threat_model: Any, output_dir: Path, frameworks: List[str],
                     lang: str = "en") -> Dict[str, Dict[str, str]]:
    """Write each requested deliverable ('ebios-rm', 'sparta'); never raise."""
    written: Dict[str, Dict[str, str]] = {}
    for name in frameworks:
        try:
            if name == "ebios-rm":
                written[name] = write_ebios_rm(threat_model, output_dir, lang)
            elif name == "sparta":
                written[name] = write_sparta(threat_model, output_dir)
        except Exception as exc:  # a deliverable must never break the analysis run
            logger.error("%s deliverable failed: %s", name, exc, exc_info=True)
            written[name] = {}
    return written
