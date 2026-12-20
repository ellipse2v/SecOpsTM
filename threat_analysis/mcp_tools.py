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


"""Tools of the SecOpsTM MCP server (``secopstm mcp``), as plain functions.

``mcp_server.py`` registers these functions with the MCP SDK; keeping them free
of any MCP import lets the tests call them directly. Every tool returns a JSON-
serialisable dict and raises ``ToolError`` with a message an agent can act on.

The analysis runs in a child ``python -m threat_analysis`` process: the stdio
transport owns this process's stdout, and the analysis prints to stdout and keeps
module-level state (pytm's element registry, the run timestamp) that a second
analysis in the same process would inherit.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from threat_analysis.core import model_diff

PACKAGE_DIR = Path(__file__).resolve().parent
EXAMPLE_MODEL = PACKAGE_DIR / "demo_models" / "advanced-cloud-webapp" / "model.md"
ANALYSIS_TIMEOUT_S = int(os.environ.get("SECOPSTM_MCP_TIMEOUT", "900"))
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


class ToolError(Exception):
    """A tool failure reported back to the agent as an error result."""


# ── Model inputs ────────────────────────────────────────────────────────────


def _model_file(model_path: str) -> Path:
    """model.md (or main.md) from a file or directory path."""
    path = Path(model_path).expanduser().resolve()
    if path.is_dir():
        for name in ("model.md", "main.md"):
            if (path / name).is_file():
                return path / name
        raise ToolError(f"No model.md or main.md in {path}")
    if not path.is_file():
        raise ToolError(f"Model file not found: {path}")
    return path


@contextlib.contextmanager
def _model_input(model_path: Optional[str], model_markdown: Optional[str]):
    """Yield a model file path from either a path or inline Markdown."""
    if bool(model_path) == bool(model_markdown):
        raise ToolError("Give exactly one of model_path or model_markdown.")
    if model_path:
        yield _model_file(model_path)
        return
    with tempfile.TemporaryDirectory(prefix="secopstm_mcp_model_") as tmp:
        path = Path(tmp) / "model.md"
        path.write_text(model_markdown or "", encoding="utf-8")
        yield path


# ── Analysis ────────────────────────────────────────────────────────────────


def run_analysis(model_file: Path, use_ai: bool = False) -> Dict[str, Any]:
    """Analyse one model in a child process and return its v1 JSON report."""
    cmd = [sys.executable, "-m", "threat_analysis", "--model-file", str(model_file), "--stdout"]
    if not use_ai:
        cmd.append("--no-ai")
    # The child runs from a temporary directory: make this very package importable
    # there even when it is a source checkout on sys.path rather than installed.
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(PACKAGE_DIR.parent), env.get("PYTHONPATH", "")) if p)
    with tempfile.TemporaryDirectory(prefix="secopstm_mcp_run_") as workdir:
        # Reports land in <cwd>/output/<timestamp>/: keep them out of the user's tree.
        try:
            proc = subprocess.run(
                cmd, cwd=workdir, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=ANALYSIS_TIMEOUT_S, stdin=subprocess.DEVNULL, env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolError(f"Analysis timed out after {ANALYSIS_TIMEOUT_S}s") from exc
    out = proc.stdout.strip()
    start = out.find("{")
    if proc.returncode != 0 or start < 0:
        tail = "\n".join(proc.stderr.strip().splitlines()[-15:])
        raise ToolError(f"Analysis failed (exit {proc.returncode}). Last log lines:\n{tail}")
    try:
        return json.loads(out[start:])
    except ValueError as exc:
        raise ToolError(f"Analysis produced no readable JSON report: {exc}") from exc


def _threat_summary(t: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": t.get("id"),
        "severity": (t.get("severity") or {}).get("level"),
        "score": (t.get("severity") or {}).get("score"),
        "stride": t.get("stride_category"),
        "target": t.get("target"),
        "description": (t.get("description") or "")[:300],
        "source": t.get("source"),
        "techniques": [m.get("id") for m in t.get("mitre_techniques") or [] if isinstance(m, dict)][:5],
        "capecs": [c.get("capec_id") for c in t.get("capecs") or [] if isinstance(c, dict)][:3],
    }


def summarize_report(report: Dict[str, Any], min_severity: str = "LOW", max_threats: int = 25) -> Dict[str, Any]:
    """Compact view of a report: what an agent needs, not the 1 MB export."""
    min_severity = (min_severity or "LOW").upper()
    if min_severity not in SEVERITIES:
        raise ToolError(f"min_severity must be one of {', '.join(SEVERITIES)}")
    floor = model_diff.SEVERITY_ORDER[min_severity]
    threats = [
        t for t in report.get("threats") or []
        if model_diff.SEVERITY_ORDER.get(((t.get("severity") or {}).get("level") or "").upper(), 0) >= floor
    ]
    threats.sort(key=lambda t: -float((t.get("severity") or {}).get("score") or 0))
    model = report.get("model") or {}
    components = model.get("components") or {}
    choke = report.get("gdaf_choke_points") or {}
    paths = report.get("gdaf_attack_paths") or []
    return {
        "model": model.get("name"),
        "components": {k: len(v or []) for k, v in components.items()},
        "statistics": report.get("statistics"),
        "threats_shown": min(len(threats), max_threats),
        "threats_matching": len(threats),
        "threats": [_threat_summary(t) for t in threats[:max(0, max_threats)]],
        "attack_paths": sorted(paths, key=lambda p: -(p.get("score") or 0))[:10],
        "attack_paths_total": len(paths),
        "top_fixes": choke.get("fixes") or [],
    }


def analyze_model(
    model_path: Optional[str] = None,
    model_markdown: Optional[str] = None,
    min_severity: str = "LOW",
    max_threats: int = 25,
    use_ai: bool = False,
) -> Dict[str, Any]:
    with _model_input(model_path, model_markdown) as model_file:
        report = run_analysis(model_file, use_ai=use_ai)
    return summarize_report(report, min_severity=min_severity, max_threats=max_threats)


# ── Validation ──────────────────────────────────────────────────────────────


def validate_model(model_path: Optional[str] = None, model_markdown: Optional[str] = None) -> Dict[str, Any]:
    from threat_analysis.validate import ThreatModelValidator

    with _model_input(model_path, model_markdown) as model_file:
        validator = ThreatModelValidator(str(model_file.parent))
        # The validator prints its checks; stdout belongs to the MCP transport.
        with contextlib.redirect_stdout(io.StringIO()):
            failures, _ = validator.run()
    # BOM files (per-server versions, CVEs) enrich the analysis but are optional:
    # `secopstm validate` fails on them for the bundled templates, an agent writing
    # a first model should not be blocked by them.
    failed = [r for r in validator.results if not r.passed]
    bom = [r for r in failed if r.section == "BOM" or r.message.startswith("BOM directory not found")]
    errors = [r.message for r in failed if r not in bom]
    return {
        "valid": not errors,
        "model_file": str(model_file) if model_path else "(inline markdown)",
        "failures": errors,
        "warnings": [f"{r.message} (optional: BOM files add versions and CVEs)" for r in bom],
        "checks_passed": [r.message for r in validator.results if r.passed],
    }


# ── Diff ────────────────────────────────────────────────────────────────────


def _git_show(model_file: Path, ref: str) -> Optional[str]:
    """Content of model_file at a git ref, or None when the file did not exist there."""
    if ref.startswith("-"):
        raise ToolError("base_ref must be a git ref, not an option")
    cwd = model_file.parent
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"], cwd=cwd, capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ToolError(f"{model_file} is not in a git repository") from exc
    rel = model_file.resolve().relative_to(Path(top).resolve()).as_posix()
    proc = subprocess.run(
        ["git", "show", f"{ref}:{rel}"], cwd=cwd, capture_output=True, text=True, encoding="utf-8",
    )
    if proc.returncode != 0:
        if "exists on disk, but not in" in proc.stderr or "does not exist in" in proc.stderr:
            return None
        raise ToolError(f"git show {ref}:{rel} failed: {proc.stderr.strip()}")
    return proc.stdout


def _empty_report() -> Dict[str, Any]:
    return {"schema_version": "1.0", "model": {"components": {}}, "threats": [], "statistics": {"total": 0}}


def diff_models(
    model_path: Optional[str] = None,
    base_ref: Optional[str] = None,
    base_model_path: Optional[str] = None,
    base_markdown: Optional[str] = None,
    head_markdown: Optional[str] = None,
    use_ai: bool = False,
) -> Dict[str, Any]:
    """Diff the threat model between a base version and the current one."""
    if not (model_path or head_markdown):
        raise ToolError("Give model_path (the current model) or head_markdown.")
    if sum(bool(x) for x in (base_ref, base_model_path, base_markdown)) != 1:
        raise ToolError("Give exactly one base: base_ref, base_model_path or base_markdown.")

    with _model_input(model_path, head_markdown) as head_file:
        new_report = run_analysis(head_file, use_ai=use_ai)
        if base_model_path:
            old_report = run_analysis(_model_file(base_model_path), use_ai=use_ai)
        else:
            content = base_markdown if base_markdown else _git_show(head_file, base_ref or "")
            if content is None:
                old_report = _empty_report()
            else:
                # Next to the current model, so relative BOM/context paths still resolve.
                base_file = head_file.parent / f".secopstm_base_{uuid.uuid4().hex[:8]}.md"
                base_file.write_text(content, encoding="utf-8")
                try:
                    old_report = run_analysis(base_file, use_ai=use_ai)
                finally:
                    base_file.unlink(missing_ok=True)
    diff = model_diff.diff_reports(old_report, new_report)
    return {
        "headline": model_diff.headline(diff),
        "summary": diff["summary"],
        "markdown": model_diff.render_markdown(diff),
        "objectives": diff["objectives"],
        "attack_paths_opened": diff["attack_paths"]["opened"][:10],
        "attack_paths_closed": diff["attack_paths"]["closed"][:10],
        "threats_added": [_threat_summary(t) for t in diff["threats"]["added"][:25]],
        "threats_resolved": [_threat_summary(t) for t in diff["threats"]["resolved"][:25]],
        "components": diff["components"],
    }


# ── Knowledge lookup ────────────────────────────────────────────────────────


_ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.I)
_CAPEC_RE = re.compile(r"^(CAPEC-)?(\d+)$", re.I)
_SPARTA_RE = re.compile(r"^[A-Z]{2,3}-\d{4}(\.\d{2})?$", re.I)


def _attack_entry(tid: str) -> Optional[Dict[str, Any]]:
    from threat_analysis.core.data_loader import load_attack_techniques, load_capec_to_mitre_mapping
    from threat_analysis.core import d3fend_mapping

    tech = load_attack_techniques().get(tid)
    if not tech:
        return None
    capecs = []
    for capec_id, techniques in (load_capec_to_mitre_mapping() or {}).items():
        if any(isinstance(t, dict) and str(t.get("id", "")).split(".")[0] == tid.split(".")[0] for t in techniques):
            capecs.append(capec_id)
    return {
        "framework": "MITRE ATT&CK" + (" for ICS" if tech.get("matrix") == "ics" else ""),
        "id": tid,
        "name": tech.get("name"),
        "tactics": tech.get("tactics", []),
        "url": tech.get("url"),
        "description": (tech.get("description") or "")[:1500],
        "d3fend_countermeasures": [
            {"id": c["id"], "name": c["name"], "tactic": c["tactic"], "url": c["url"]}
            for c in d3fend_mapping.countermeasures_for(tid, limit=6)
        ],
        "related_capec": sorted(capecs, key=lambda c: int(re.sub(r"\D", "", c) or 0))[:10],
    }


def _capec_entry(number: str) -> Optional[Dict[str, Any]]:
    data_file = PACKAGE_DIR / "external_data" / "capec_to_mitre_structured_mapping.json"
    with open(data_file, encoding="utf-8") as f:
        entries = json.load(f)
    for e in entries:
        if e.get("capec_id") == f"CAPEC-{number}":
            return {
                "framework": "CAPEC",
                "id": e["capec_id"],
                "name": e.get("name"),
                "url": e.get("url"),
                "attack_techniques": [
                    {"id": t.get("id"), "name": t.get("name")} for t in e.get("techniques") or []
                ],
            }
    # Not in the ATT&CK-related view: fall back to the STRIDE->CAPEC mapping
    # (the broadest bundled CAPEC source, which the rule engine draws from).
    from threat_analysis.core.data_loader import load_stride_to_capec_map

    capec_id = f"CAPEC-{number}"
    name, stride = None, []
    for category, cat_entries in (load_stride_to_capec_map() or {}).items():
        for e in cat_entries:
            if e.get("capec_id") == capec_id:
                name = name or e.get("description")
                stride.append(category)
    if name:
        return {
            "framework": "CAPEC",
            "id": capec_id,
            "name": name,
            "url": f"https://capec.mitre.org/data/definitions/{number}.html",
            "stride_categories": sorted(set(stride)),
            "attack_techniques": [],
        }
    return None


def _sparta_entry(sid: str) -> Optional[Dict[str, Any]]:
    from threat_analysis.core.data_loader import load_sparta_techniques

    obj = load_sparta_techniques().get(sid)
    if not obj:
        return None
    ref = next((r for r in obj.get("external_references", []) if r.get("source_name") == "sparta"), {})
    return {
        "framework": "SPARTA (space systems)",
        "id": sid,
        "name": obj.get("name"),
        "tactics": [p.get("phase_name") for p in obj.get("kill_chain_phases", [])],
        "url": ref.get("url"),
        "description": (obj.get("description") or "")[:1500],
    }


def _search(query: str, limit: int = 10) -> List[Dict[str, str]]:
    from threat_analysis.core.data_loader import load_attack_techniques, load_sparta_techniques

    q = query.lower()
    hits = [
        {"id": tid, "name": t.get("name", ""), "framework": "ATT&CK"}
        for tid, t in load_attack_techniques().items() if q in str(t.get("name", "")).lower()
    ]
    hits += [
        {"id": sid, "name": o.get("name", ""), "framework": "SPARTA"}
        for sid, o in load_sparta_techniques().items() if q in str(o.get("name", "")).lower()
    ]
    return sorted(hits, key=lambda h: (len(h["name"]), h["id"]))[:limit]


def explain_technique(technique: str) -> Dict[str, Any]:
    """Explain an ATT&CK, ICS, SPARTA or CAPEC id, or search technique names."""
    key = (technique or "").strip()
    if not key:
        raise ToolError("Give a technique id (T1190, T0855, CAPEC-115, EX-0012.03) or a name to search.")
    entry = None
    if _ATTACK_RE.match(key):
        entry = _attack_entry(key.upper())
    elif _CAPEC_RE.match(key):
        number = _CAPEC_RE.match(key).group(2)
        entry = _capec_entry(number)
        if not entry:
            raise ToolError(
                f"CAPEC-{number} is not in the CAPEC subset bundled with SecOpsTM "
                "(patterns related to ATT&CK or mapped to STRIDE). "
                f"See https://capec.mitre.org/data/definitions/{number}.html"
            )
    elif _SPARTA_RE.match(key):
        entry = _sparta_entry(key.upper())
    if entry:
        return entry
    matches = _search(key)
    if not matches:
        raise ToolError(f"No ATT&CK, SPARTA or CAPEC entry matches {key!r}.")
    return {"query": key, "matches": matches}


# ── Writing a model ─────────────────────────────────────────────────────────


DSL_GUIDE = """\
# SecOpsTM Markdown DSL (model.md)

A model is one Markdown file. Sections are `## <Name>`; each element is a bullet
`- **Element Name**: key=value, key="value with spaces", ...`. Names are unique and
references (boundary=, from=, to=) must match an element name exactly.

## Description        free text
## Context            gdaf_context = context/<file>.yaml, bom_directory = BOM (both optional, relative to model.md)
## Boundaries         trust zones: type, isTrusted, traversal_difficulty (low|medium|high)
## Actors             people / external systems: boundary, authenticity, isTrusted
## Servers            assets: boundary, type, machine, classification, internet_facing, mfa_enabled, encryption,
                      confidentiality|integrity|availability (low|medium|high|critical), auth_protocol
## Data               data objects: classification, isPII, isPassword, credentialsLife
## Dataflows          from, to, protocol (HTTPS, SSH, SQL, Modbus...), is_encrypted, authentication,
                      authorization, vpn, ip_filtered, data (a ## Data name), bidirectional
## Protocol Styles    diagram style per protocol: color, line_style
## Severity Multipliers  `- **Server Name**: 2.0` (0.0 to 5.0) to weigh critical assets

Rules: a dataflow connects actors/servers, never a boundary. Every boundary is used.
Attack paths (GDAF) need a context YAML with attacker objectives and actors; without
it you still get STRIDE threats mapped to ATT&CK/CAPEC/D3FEND.
Workflow: write model.md, call validate_model, fix failures, then analyze_model.
Full reference: https://github.com/ellipse2v/SecOpsTM/blob/main/docs/dsl-syntax.md
"""


def get_dsl_reference() -> Dict[str, Any]:
    from threat_analysis.core.dsl_constants import DSL_ENUMS

    return {
        "guide": DSL_GUIDE,
        "accepted_values": {k: v for k, v in DSL_ENUMS.items()},
        "example_model": EXAMPLE_MODEL.read_text(encoding="utf-8") if EXAMPLE_MODEL.is_file() else "",
    }
