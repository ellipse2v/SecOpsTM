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


def _write_json(path: Path, data: Dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def write_ebios_rm_xlsx(data: Dict[str, Any], path: Path) -> Path:
    """One sheet per workshop table, for analysts who finish the study in a spreadsheet."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    fr = data.get("lang") == "fr"
    t = (lambda f, e: f if fr else e)
    w1, w2, w3, w4, w5 = (data[f"workshop{i}"] for i in range(1, 6))
    phase_names = data["labels"]["phase"]

    sheets = [
        (t("A1 Valeurs métier", "W1 Business values"),
         [t("Id", "Id"), t("Valeur métier", "Business value"), t("Événements redoutés", "Feared events"),
          t("Biens supports", "Supporting assets")],
         [[v["id"], v["name"], ", ".join(v["feared_events"]), ", ".join(v["supporting_assets"])]
          for v in w1["business_values"]]),
        (t("A1 Biens supports", "W1 Supporting assets"),
         [t("Bien support", "Supporting asset"), t("Nature", "Kind"), t("Type", "Type"),
          t("Périmètre", "Boundary"), t("De confiance", "Trusted")],
         [[a["name"], a["kind"], a["type"], a["boundary"], "" if a["trusted"] is None else str(a["trusted"])]
          for a in w1["supporting_assets"]]),
        (t("A1 Événements redoutés", "W1 Feared events"),
         [t("Id", "Id"), t("Événement redouté", "Feared event"), t("Valeur métier", "Business value"),
          t("Impacts", "Impacts"), t("Gravité", "Severity"), t("Source", "Source"), t("Objectifs GDAF", "GDAF objectives")],
         [[e["id"], e["name"], e["business_value"], "; ".join(e["impacts"]), e["severity_label"],
           data["labels"]["source"][e["source"]], ", ".join(e["objectives"])] for e in w1["feared_events"]]),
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
          t("Niveau de menace", "Threat level"), t("Chemins", "Paths"), t("Source", "Source")],
         [[s["name"], s["category"], ", ".join(s["elements"]),
           "" if s["threat_level"] is None else s["threat_level"], s["scenarios"],
           data["labels"]["source"][s["source"]]] for s in w3["stakeholders"]]),
        (t("A3 Scénarios stratégiques", "W3 Strategic scenarios"),
         [t("Id", "Id"), t("Source de risque", "Risk origin"), t("Objectif visé", "Target objective"),
          t("Points d'entrée", "Entry points"), t("Parties prenantes", "Stakeholders"),
          t("Biens visés", "Targeted assets"), t("Événement redouté", "Feared event"),
          t("Gravité", "Severity"), t("Vraisemblance", "Likelihood"), t("Scénarios opérationnels", "Operational scenarios")],
         [[s["id"], s["risk_origin"], s["target_objective"], ", ".join(s["entry_points"]),
           ", ".join(s["stakeholders"]), ", ".join(s["targets"]), s["feared_event"], f"G{s['severity']}",
           s["likelihood_label"], ", ".join(s["operational"])] for s in w3["strategic_scenarios"]]),
        (t("A4 Scénarios opérationnels", "W4 Operational scenarios"),
         [t("Id", "Id"), t("Scénario stratégique", "Strategic scenario"), t("Chemin", "Route")]
         + [phase_names[p] for p in PHASES]
         + [t("Vraisemblance", "Likelihood"), t("Niveau GDAF", "GDAF level"), t("Id GDAF", "GDAF id")],
         [[o["id"], o["strategic"], " → ".join(o["route"])]
          + ["; ".join(f"{x['id']} {x['name']} ({x['asset']})" for x in o["phases"][p]) for p in PHASES]
          + [o["likelihood_label"], o["gdaf_risk_level"], o["gdaf_id"]] for o in w4["operational_scenarios"]]),
        (t("A5 Risques", "W5 Risks"),
         [t("Id", "Id"), t("Risque", "Risk"), t("Gravité", "Severity"), t("Vraisemblance", "Likelihood"),
          t("Niveau", "Level"), t("Chemins coupés", "Paths cut"), t("Vraisemblance résiduelle", "Residual likelihood"),
          t("Niveau résiduel", "Residual level"), t("Contre-mesures D3FEND", "D3FEND countermeasures")],
         [[r["id"], r["label"], f"G{r['severity']}", f"V{r['likelihood']}", r["level_label"],
           f"{r['paths_cut']}/{r['paths']}", f"V{r['residual_likelihood']}", r["residual_level_label"],
           ", ".join(f"{c['id']} {c['name']}" for c in r["countermeasures"])] for r in w5["risks"]]),
        (t("A5 Mesures", "W5 Measures"),
         [t("Élément", "Element"), t("Nature", "Kind"), t("Chemins coupés", "Paths cut"),
          t("Part cumulée", "Cumulative share"), t("Contre-mesures D3FEND", "D3FEND countermeasures")],
         [[m["name"], m["kind"], m["scenarios_cut"], f"{round(m['cumulative_share'] * 100)} %",
           ", ".join(f"{c['id']} {c['name']}" for c in m["countermeasures"])] for m in w5["measures"]]),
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


def write_ebios_rm(threat_model: Any, output_dir: Path, lang: str = "fr") -> Dict[str, str]:
    """Write ebios_rm.{html,xlsx,json}; return their paths (empty when GDAF has no context)."""
    scenarios, context = gdaf_inputs(threat_model)
    if not context.get("attack_objectives"):
        logger.warning("EBIOS RM: no GDAF context with attack_objectives for this model, skipped")
        return {}
    data = build_ebios_rm(threat_model, scenarios, context, lang=lang)
    out = Path(output_dir) / "compliance"
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "ebios_rm.json", "html": out / "ebios_rm.html", "xlsx": out / "ebios_rm.xlsx"}
    _write_json(paths["json"], data)
    paths["html"].write_text(_env().get_template("ebios_rm_report.html").render(d=data, phases=PHASES),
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
                     lang: str = "fr") -> Dict[str, Dict[str, str]]:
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
