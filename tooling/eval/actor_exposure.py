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

"""Which attack paths of each template a threat actor profile can walk.

Runs GDAF on every template with its own attack objectives, but with the
threat actors replaced by one bundled profile (config/threat_actor_profiles.yaml,
default ``artex``), then reports per template: the paths found, how many of
their hops run on the profile's techniques, the most used ones, and the
corrections that cut the most paths (core/remediation.py). No LLM.

    python -m tooling.eval.actor_exposure --profile artex \\
        --out tooling/eval/results/artex-exposure-$(date +%F).json
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_ROOT = REPO_ROOT / "threatModel_Template"


def _build_model(template: str) -> Any:
    from threat_analysis.core.cve_service import CVEService
    from threat_analysis.core.model_factory import create_threat_model, pytm_build_lock

    model_md = TEMPLATE_ROOT / template / "model.md"
    cve_service = CVEService(REPO_ROOT, REPO_ROOT / "cve_definitions.yml")
    with pytm_build_lock():
        tm = create_threat_model(model_md.read_text(encoding="utf-8"), template, "eval",
                                 cve_service, validate=False, model_file_path=str(model_md))
        if tm is not None:
            tm.process_threats()
    return tm


def run_profile(template: str, profile: str) -> Dict[str, Any]:
    """GDAF on ``template`` with only the ``profile`` actor, and its exposure."""
    from threat_analysis.core import actor_profiles
    from threat_analysis.core.gdaf_engine import GDAFEngine
    from threat_analysis.core.remediation import plan as remediation_plan
    from threat_analysis.utils import resolve_bom_directory, resolve_gdaf_context

    tm = _build_model(template)
    if tm is None:
        return {"error": "model did not build"}
    ctx_path = resolve_gdaf_context(tm)
    ctx: Dict[str, Any] = {}
    if ctx_path:
        ctx = yaml.safe_load(Path(ctx_path).read_text(encoding="utf-8")) or {}
    objectives = ctx.get("attack_objectives") or GDAFEngine._auto_context(tm)["attack_objectives"]
    test_ctx = {k: v for k, v in ctx.items() if k not in ("threat_actors", "attack_objectives")}
    test_ctx["attack_objectives"] = objectives
    test_ctx["threat_actors"] = [{"profile": profile}]

    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
        yaml.safe_dump(test_ctx, fh, sort_keys=False)
        tmp = fh.name
    try:
        engine = GDAFEngine(tm, tmp, extra_models=getattr(tm, "sub_models", []),
                            bom_directory=resolve_bom_directory(tm))
        scenarios = engine.run()
        fixes = remediation_plan(engine, scenarios) if scenarios else {}
    finally:
        Path(tmp).unlink(missing_ok=True)

    ttps = (actor_profiles.get(profile) or {}).get("known_ttps", [])
    result = actor_profiles.exposure(scenarios, ttps)
    result["scenarios"] = len(scenarios)
    result["infeasible_paths"] = engine.infeasible_paths
    result["objectives"] = len(objectives)
    result["entry_points"] = sorted({s.entry_point for s in scenarios})
    result["targets"] = sorted({s.target_asset for s in scenarios})
    result["risk_levels"] = {lvl: sum(1 for s in scenarios if s.risk_level == lvl)
                             for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    result["remediation"] = [
        {"fix": f["label"], "paths_cut": f["paths_cut"]} for f in (fixes or {}).get("fixes", [])
    ]
    result["remediation_verified"] = (fixes or {}).get("verified", {})
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", default="artex")
    parser.add_argument("--templates", nargs="*")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.ERROR)
    sys.argv = [sys.argv[0]]  # pytm's TM() parses sys.argv on construction
    names = args.templates or sorted(
        p.name for p in TEMPLATE_ROOT.iterdir() if p.is_dir() and (p / "model.md").is_file()
    )
    results: Dict[str, Any] = {}
    print("| Template | Paths | CRIT/HIGH | Hops on profile TTPs | Fully exposed paths | Top techniques |")
    print("|---|---|---|---|---|---|")
    for name in names:
        try:
            r = run_profile(name, args.profile)
        except Exception as exc:  # one broken template must not stop the survey
            r = {"error": str(exc)}
        results[name] = r
        if "error" in r:
            print(f"| {name} | error: {r['error'][:60]} | | | | |")
            continue
        top = ", ".join(f"{t} ({n})" for t, n in list(r["techniques_used"].items())[:4])
        crit_high = r["risk_levels"]["CRITICAL"] + r["risk_levels"]["HIGH"]
        print(f"| {name} | {r['scenarios']} | {crit_high} | {r['hops_exposed']}/{r['hops_total']} | "
              f"{r['fully_exposed_paths']} | {top} |", flush=True)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
