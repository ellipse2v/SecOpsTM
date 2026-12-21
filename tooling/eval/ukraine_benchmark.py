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

"""Replay the three attacks on the Ukrainian power grid (2015, 2016, 2022) against SecOpsTM.

Each case pairs a bundled model built from public incident reports, without the
incident's techniques, with the techniques MITRE ATT&CK attributes to the campaign:

- ukraine_2015 (C0028): threatModel_Template/Power_Distribution_Utility
- ukraine_2016 (C0025, Industroyer) and ukraine_2022 (C0034, Industroyer2):
  threatModel_Template/Power_Transmission_Substation

Ground truth: tooling/eval/fixtures/ukraine/<case>/ground_truth.yaml, with the campaign's
ATT&CK Enterprise techniques (``attack``) and ATT&CK for ICS techniques (``ics``) taken
from the STIX bundles the repository ships (v17.1). Predicted techniques are the ids on
the STRIDE threats (``mitre_techniques``) and on the GDAF attack paths; sub-techniques
count for their parent on both sides. Recall and precision are reported per matrix.
Precision is a lower bound: a technique the campaign did not use may still be a valid
threat for the architecture.

    python -m tooling.eval.ukraine_benchmark
    python -m tooling.eval.ukraine_benchmark --out tooling/eval/results/ukraine-baseline.json
    python -m tooling.eval.ukraine_benchmark --ai     # STRIDE threats with the configured LLM
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Set

import yaml

from tooling.eval.spacesec_benchmark import REPO_ROOT, Score, base_attack_id, gdaf_techniques, score, \
    stride_threats

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ukraine"
ENTERPRISE_ID = re.compile(r"^T1\d{3}(?:\.\d{3})?$")
ICS_ID = re.compile(r"^T0\d{3}$")

logger = logging.getLogger("ukraine_benchmark")


@dataclass
class CaseResult:
    case: str
    title: str
    threats: int
    attack_paths: int
    enterprise: Optional[Score]
    ics: Optional[Score]
    enterprise_from_threats_only: Optional[Score]
    ics_from_threats_only: Optional[Score]


def load_ground_truth(case_dir: Path) -> dict:
    return yaml.safe_load((case_dir / "ground_truth.yaml").read_text(encoding="utf-8"))


def split_ids(ids: Set[str]) -> tuple[Set[str], Set[str]]:
    """(Enterprise parent ids, ICS ids) of a set of technique ids."""
    enterprise = {base_attack_id(i) for i in ids if ENTERPRISE_ID.match(i)}
    ics = {i for i in ids if ICS_ID.match(i)}
    return enterprise, ics


def threat_ids(threats: List[dict]) -> Set[str]:
    return {m.get("id", "") for t in threats for m in t.get("mitre_techniques") or []}


def run_case(case_dir: Path, use_ai: bool, use_rag: bool = False) -> CaseResult:
    truth = load_ground_truth(case_dir)
    model_md = REPO_ROOT / truth["model"]
    threats = stride_threats(model_md, use_ai, use_rag)
    path_count, path_ids = gdaf_techniques(model_md)
    t_ent, t_ics = split_ids(threat_ids(threats))
    p_ent, p_ics = split_ids(path_ids)
    expected_ent = {base_attack_id(i) for i in truth.get("attack") or []}
    expected_ics = set(truth.get("ics") or [])
    return CaseResult(
        case=truth["case"], title=truth["title"], threats=len(threats), attack_paths=path_count,
        enterprise=score(expected_ent, t_ent | p_ent),
        ics=score(expected_ics, t_ics | p_ics),
        enterprise_from_threats_only=score(expected_ent, t_ent),
        ics_from_threats_only=score(expected_ics, t_ics),
    )


def _pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def print_report(results: List[CaseResult]) -> None:
    for r in results:
        print(f"\n== {r.title} ({r.case}) — {r.threats} threats, {r.attack_paths} attack paths")
        for label, s in (("ATT&CK Enterprise (threats + paths)", r.enterprise),
                         ("ATT&CK for ICS (threats + paths)", r.ics),
                         ("ATT&CK Enterprise (threats only)", r.enterprise_from_threats_only),
                         ("ATT&CK for ICS (threats only)", r.ics_from_threats_only)):
            if s is None:
                continue
            print(f"   {label}: recall {len(s.found)}/{s.expected} = {_pct(s.recall)}, "
                  f"precision {_pct(s.precision)} of {s.predicted} predicted")
            if s.missed and "paths" in label:
                print(f"      missed: {', '.join(s.missed)}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", nargs="+", help="case directories under fixtures/ukraine (default: all)")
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
