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

"""Replay the SpaceSec 2026 benchmark that compares SecOpsTM with an MS-TMT SPARTA template.

Park et al., "Towards automated threat modeling for space systems via SPARTA matrix",
SpaceSec 2026 (NDSS), https://www.ndss-symposium.org/wp-content/uploads/spacesec26-67.pdf,
scores tools by the share of an incident's ATT&CK techniques they find (recall only).
This harness runs SecOpsTM on the cases whose ground truth the paper publishes and
reports recall **and** precision. Each case is a ground truth file in
tooling/eval/fixtures/spacesec26/<case>/ground_truth.yaml whose ``model`` key points to a
bundled template (threatModel_Template/Satellite_Broadband_Network for Viasat,
threatModel_Template/Spacecraft_Flight_Software for DEF CON 30):

Two more cases are held out (``held_out: true``): ROSAT 1998 (Ear et al., arXiv 2512.02414,
ATT&CK + SPARTA) and the OPS-SAT CYSAT 2023 hack (Aerospace Corporation SPARTA analysis).
Their models (threatModel_Template/ROSAT_Ground_Intrusion, OPS_SAT_Hosted_Payload) were
written from the architecture only and their ground truth frozen before the first run; no
rule may be written while looking at them. They measure whether the rules generalize.

- ATT&CK: techniques of the STRIDE threats (what ``--stdout`` prints) plus the techniques
  of the GDAF attack paths. Sub-techniques count for their parent (T1542.003 -> T1542).
- SPARTA: SPARTA techniques of the GDAF attack paths, against the paper's Tables I and II.
  Deprecated SPARTA v4 ids in the ground truth (IMP-0001..0006) count as found when any
  current impact technique is found.

Precision is a lower bound: a predicted technique missing from the incident's ground
truth may still be a valid threat for the architecture.

Run from the repo root, without an LLM by default:

    python -m tooling.eval.spacesec_benchmark
    python -m tooling.eval.spacesec_benchmark --out tooling/eval/results/spacesec26-baseline.json
    python -m tooling.eval.spacesec_benchmark --ai     # STRIDE threats with the configured LLM
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "spacesec26"

ATTACK_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
SPARTA_ID = re.compile(r"^(?:REC|RD|IA|EX|EXF|PER|DE|LM|IMP)-\d{4}(?:\.\d{2})?$")
DEPRECATED_SPARTA = {f"IMP-000{n}" for n in range(1, 7)}

logger = logging.getLogger("spacesec_benchmark")


@dataclass
class Score:
    expected: int
    predicted: int
    found: List[str]
    missed: List[str]
    recall: Optional[float]
    precision: Optional[float]


@dataclass
class CaseResult:
    case: str
    title: str
    threats: int
    attack_paths: int
    attack: Optional[Score]
    attack_from_threats_only: Optional[Score]
    sparta: Optional[Score]
    paper_scores: Dict[str, float] = field(default_factory=dict)


def base_attack_id(technique_id: str) -> str:
    return technique_id.split(".")[0]


def score(expected: Set[str], predicted: Set[str], impact_ids: Optional[Set[str]] = None) -> Optional[Score]:
    """Recall and precision of ``predicted`` against ``expected``.

    ``impact_ids`` (SPARTA only) is the set of predicted current impact techniques that a
    deprecated ground-truth id (IMP-0001..0006) may match.
    """
    if not expected:
        return None
    found = set()
    for exp in expected:
        if exp in predicted or (impact_ids and exp in DEPRECATED_SPARTA):
            found.add(exp)
    matched_predictions = predicted & expected
    if impact_ids and found & DEPRECATED_SPARTA:
        matched_predictions |= impact_ids
    return Score(
        expected=len(expected),
        predicted=len(predicted),
        found=sorted(found),
        missed=sorted(expected - found),
        recall=round(len(found) / len(expected), 3),
        precision=round(len(matched_predictions) / len(predicted), 3) if predicted else None,
    )


def load_ground_truth(case_dir: Path) -> dict:
    return yaml.safe_load((case_dir / "ground_truth.yaml").read_text(encoding="utf-8"))


def stride_threats(model_md: Path, use_ai: bool, use_rag: bool = False) -> List[dict]:
    """Run the CLI with --stdout, as a user would, and return its threat list.

    ``use_rag`` keeps the system-level RAG pass (needs ``use_ai`` and a built vector
    store); without it the run passes --no-rag, so AI runs stay comparable.
    """
    cmd = [sys.executable, "-m", "threat_analysis", "--model-file", str(model_md), "--stdout",
           "--output-format", "json"]
    if not (use_ai and use_rag):
        cmd.append("--no-rag")
    if not use_ai:
        cmd.append("--no-ai")
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"{model_md}: secopstm exited {proc.returncode}\n{proc.stderr[-2000:]}")
    return json.loads(proc.stdout).get("threats", [])


def gdaf_techniques(model_md: Path) -> tuple[int, Set[str]]:
    """Run GDAF in-process and return (scenario count, technique ids on the paths)."""
    from threat_analysis.core.cve_service import CVEService
    from threat_analysis.core.model_factory import create_threat_model, pytm_build_lock
    from threat_analysis.utils import run_gdaf_engine

    cve_service = CVEService(REPO_ROOT, REPO_ROOT / "cve_definitions.yml")
    with pytm_build_lock():
        tm = create_threat_model(model_md.read_text(encoding="utf-8"), model_md.parent.name, "eval",
                                 cve_service, validate=False, model_file_path=str(model_md))
        if tm is None:
            raise RuntimeError(f"{model_md}: the model could not be built")
        tm.process_threats()
    scenarios = run_gdaf_engine(tm) or []
    ids = {t.id for s in scenarios for h in s.hops for t in h.techniques}
    return len(scenarios), ids


def run_case(case_dir: Path, use_ai: bool, use_rag: bool = False) -> CaseResult:
    truth = load_ground_truth(case_dir)
    model_md = REPO_ROOT / truth["model"]
    threats = stride_threats(model_md, use_ai, use_rag)
    threat_attack = {base_attack_id(t) for t in ATTACK_ID.findall(json.dumps(threats))}
    path_count, path_ids = gdaf_techniques(model_md)
    path_attack = {base_attack_id(i) for i in path_ids if ATTACK_ID.fullmatch(i)}
    path_sparta = {i for i in path_ids if SPARTA_ID.match(i)}
    impact_ids = {i for i in path_sparta if i.startswith("IMP-") and i not in DEPRECATED_SPARTA}

    expected_attack = set(truth.get("attack") or [])
    expected_sparta = set(truth.get("sparta") or [])
    return CaseResult(
        case=truth["case"],
        title=truth["title"],
        threats=len(threats),
        attack_paths=path_count,
        attack=score(expected_attack, threat_attack | path_attack),
        attack_from_threats_only=score(expected_attack, threat_attack),
        sparta=score(expected_sparta, path_sparta, impact_ids),
        paper_scores=truth.get("paper_scores", {}),
    )


def _pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def print_report(results: List[CaseResult]) -> None:
    for r in results:
        print(f"\n== {r.title} ({r.case}) — {r.threats} threats, {r.attack_paths} attack paths")
        if r.paper_scores:
            print(f"   paper: SecOpsTM {_pct(r.paper_scores.get('secopstm_attack_recall'))}, "
                  f"their tool {_pct(r.paper_scores.get('paper_tool_attack_recall'))} (ATT&CK recall)")
        for label, s in (("ATT&CK (threats + paths)", r.attack),
                         ("ATT&CK (threats only)", r.attack_from_threats_only),
                         ("SPARTA (paths)", r.sparta)):
            if s is None:
                print(f"   {label}: no ground truth published")
                continue
            print(f"   {label}: recall {len(s.found)}/{s.expected} = {_pct(s.recall)}, "
                  f"precision {_pct(s.precision)} of {s.predicted} predicted")
            if s.missed:
                print(f"      missed: {', '.join(s.missed)}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", nargs="+", help="case directories under fixtures/spacesec26 (default: all)")
    parser.add_argument("--ai", action="store_true", help="let the configured LLM add STRIDE threats")
    parser.add_argument("--rag", action="store_true",
                        help="with --ai, also run the system-level RAG pass (vector store needed)")
    parser.add_argument("--out", type=Path, help="write the results as JSON")
    args = parser.parse_args(argv)
    sys.argv = [sys.argv[0]]  # pytm's TM() parses sys.argv on construction
    logging.basicConfig(level=logging.WARNING)

    names = args.cases or sorted(p.name for p in FIXTURES.iterdir() if (p / "ground_truth.yaml").exists())
    results = [run_case(FIXTURES / n, args.ai, args.rag) for n in names]
    print_report(results)
    if args.out:
        args.out.write_text(json.dumps([asdict(r) for r in results], indent=2) + "\n", encoding="utf-8")
        print(f"\nResults written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
