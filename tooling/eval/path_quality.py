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

"""Attack path (GDAF) quality, per template, without an LLM.

Counts what the 2026-11-08 evaluation measured by hand
(docs/evaluations/2026-11-08-threat-quality-no-llm.md):

- **scenarios / routes**   scenarios, and distinct node sequences (duplicates);
- **one-hop share**        scenarios with a single hop, which are not a path;
- **techniques**           distinct lead techniques (the first of each hop), and
                           the share of the two most used: low diversity shows as a
                           small count and a high share;
- **unmet preconditions**  share of hops whose lead technique needs something the
                           attacker does not hold yet (an account, a foothold, ...),
                           replayed through core/technique_states.py;
- **chain coherence**      mean co-occurrence affinity (0..1, CTID TIE data) of each
                           lead technique with the techniques before it on the path;
- **threat-backed leads**  share of lead techniques that a threat found on the
                           same element (or its dataflow) names.

    python -m tooling.eval.path_quality --out tooling/eval/results/path-quality-$(date +%F).json
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_ROOT = REPO_ROOT / "threatModel_Template"


def scenarios_for(template: str) -> List[Any]:
    from threat_analysis.core.cve_service import CVEService
    from threat_analysis.core.model_factory import create_threat_model, pytm_build_lock
    from threat_analysis.utils import run_gdaf_engine

    model_md = TEMPLATE_ROOT / template / "model.md"
    cve_service = CVEService(REPO_ROOT, REPO_ROOT / "cve_definitions.yml")
    with pytm_build_lock():
        tm = create_threat_model(model_md.read_text(encoding="utf-8"), template, "eval",
                                 cve_service, validate=False, model_file_path=str(model_md))
        if tm is None:
            return []
        tm.process_threats()
    return run_gdaf_engine(tm) or []


def _coherence(scenarios: List[Any]) -> float:
    from threat_analysis.core.technique_cooccurrence import affinity
    values = []
    for s in scenarios:
        before: List[str] = []
        for h in s.hops:
            if not h.techniques:
                continue
            if before:
                values.append(affinity(h.techniques[0].id, before))
            before += list(getattr(h, "enablers", []) or []) + [h.techniques[0].id]
    return round(sum(values) / len(values), 3) if values else 0.0


def path_metrics(scenarios: List[Any]) -> Dict[str, Any]:
    n = len(scenarios)
    routes = {tuple(h.asset_name for h in s.hops) for s in scenarios}
    leads = [h.techniques[0].id for s in scenarios for h in s.hops if h.techniques]
    usage = Counter(leads)
    top2 = sum(c for _, c in usage.most_common(2))
    hops = sum(len(s.hops) for s in scenarios)
    levels = Counter(s.risk_level for s in scenarios)
    from threat_analysis.core.technique_states import replay_unmet
    unmet = [replay_unmet(s.hops, getattr(s, "actor_entry_preference", "")) for s in scenarios]
    unmet_total = sum(t for _, t in unmet)
    return {
        "scenarios": n,
        "routes": len(routes),
        "one_hop_share": round(sum(1 for s in scenarios if len(s.hops) == 1) / n, 3) if n else 0.0,
        "lead_techniques": len(usage),
        "top2_lead_share": round(top2 / len(leads), 3) if leads else 0.0,
        "hops": hops,
        "unmet_precondition_rate": round(sum(b for b, _ in unmet) / unmet_total, 3) if unmet_total else 0.0,
        "chain_coherence": _coherence(scenarios),
        "threat_backed_leads": round(
            sum(1 for s in scenarios for h in s.hops if h.techniques
                and "threat on element" in (h.techniques[0].rationale or "")) / len(leads), 3
        ) if leads else 0.0,
        "enabler_steps": sum(len(getattr(h, "enablers", []) or []) for s in scenarios for h in s.hops),
        "risk_levels": dict(sorted(levels.items())),
        "top_leads": usage.most_common(5),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--templates", nargs="*")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    sys.argv = [sys.argv[0]]  # pytm's TM() parses sys.argv on construction
    names = args.templates or sorted(
        p.name for p in TEMPLATE_ROOT.iterdir() if p.is_dir() and (p / "context").is_dir()
    )
    results = {name: path_metrics(scenarios_for(name)) for name in names}
    print("| Template | Scenarios | Routes | 1-hop | Lead techniques | Top-2 share | Unmet | Enablers | Threat-backed | Coherence |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for name, r in results.items():
        print(f"| {name} | {r['scenarios']} | {r['routes']} | {r['one_hop_share']} | "
              f"{r['lead_techniques']} | {r['top2_lead_share']} | "
              f"{r['unmet_precondition_rate']} | {r['enabler_steps']} | {r['threat_backed_leads']} | {r['chain_coherence']} |")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
