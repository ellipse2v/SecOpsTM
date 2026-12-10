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

"""Aviation and radar benchmark: air traffic, PX4 drone, radar network and ship radar.

The expected threats come from four papers (sources at the top of each ground truth):
Habler et al. arXiv:2209.04028 (air traffic and aircraft), Kim et al. 2025 (PX4 drone),
Chen et al. Sensors 2025 (radar network) and Longo et al. arXiv:2207.05623 (ship radar).

PR 86 scored these cases with two LLM matchers (strict and lenient). This harness gives a
deterministic score without any LLM: an expected threat is found when SecOpsTM reports a
threat whose target is one of the paper's components (``component_patterns`` in the ground
truth) with one of the expected STRIDE categories. That is close to the lenient matcher: it
checks where and what kind, not the exact attack. The "useful share" is the share of
SecOpsTM threats that match at least one expected threat, a rough precision.

The air traffic case also lists ``project:``, the 3-level version of the same system
(threatModel_Template/projects/air_traffic_control), scored against the same ground truth.

Usage::

    python -m tooling.eval.aviation_benchmark            # rules only (no LLM)
    python -m tooling.eval.aviation_benchmark --ai       # with the configured LLM
    python -m tooling.eval.aviation_benchmark -v         # list the threat that covers each entry
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from tooling.eval.spacesec_benchmark import REPO_ROOT, stride_threats

FIXTURES = REPO_ROOT / "tooling" / "eval" / "fixtures" / "aviation"


@dataclass
class Coverage:
    id: str
    name: str
    covered: bool
    by: Optional[str] = None


@dataclass
class CaseResult:
    case: str
    variant: str  # "flat model" or "3-level project"
    title: str
    threats: int
    useful: int
    found: int
    expected: int
    entries: List[Coverage] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return self.found / self.expected if self.expected else 0.0

    @property
    def useful_share(self) -> float:
        return self.useful / self.threats if self.threats else 0.0


def load_ground_truth(case_dir: Path) -> dict:
    return yaml.safe_load((case_dir / "ground_truth.yaml").read_text(encoding="utf-8"))


def _patterns(truth: dict) -> Dict[str, re.Pattern]:
    return {name: re.compile(p, re.IGNORECASE) for name, p in (truth.get("component_patterns") or {}).items()}


def _target(threat: dict) -> str:
    # Threats on a sub-model element can read "Name (Box)": score on the name.
    return re.sub(r"\s*\([^)]*\)$", "", threat.get("target") or "")


def matches(entry: dict, threat: dict, patterns: Dict[str, re.Pattern]) -> bool:
    if threat.get("stride_category") not in set(entry.get("stride") or []):
        return False
    target = _target(threat)
    return any(patterns[c].search(target) for c in entry.get("components") or [] if c in patterns)


def score_case(truth: dict, threats: List[dict], variant: str = "flat model") -> CaseResult:
    patterns = _patterns(truth)
    entries: List[Coverage] = []
    for e in truth["threats"]:
        hit = next((t for t in threats if matches(e, t, patterns)), None)
        entries.append(Coverage(e["id"], e["name"], hit is not None,
                                f"{hit.get('target')} [{hit.get('stride_category')}]: "
                                f"{hit.get('description', '')[:100]}" if hit else None))
    useful = sum(any(matches(e, t, patterns) for e in truth["threats"]) for t in threats)
    return CaseResult(case=truth["case"], variant=variant, title=truth["title"], threats=len(threats),
                      useful=useful, found=sum(e.covered for e in entries), expected=len(entries),
                      entries=entries)


def project_threats(project_dir: Path, use_ai: bool) -> List[dict]:
    """Run ``--project`` as a user would and return the threats of every model of the project.

    The CLI writes the project under ``output/<timestamp>/`` of its working directory, so it
    runs in a temporary directory; each model's JSON report is read back.
    """
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [sys.executable, "-m", "threat_analysis", "--project", str(project_dir.resolve()),
               "--output-format", "json", "--no-rag"]
        if not use_ai:
            cmd.append("--no-ai")
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(REPO_ROOT), os.environ.get("PYTHONPATH")]))}
        proc = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, check=False, env=env)
        if proc.returncode != 0:
            raise RuntimeError(f"{project_dir}: secopstm exited {proc.returncode}\n{proc.stderr[-2000:]}")
        threats: List[dict] = []
        for report in sorted(Path(tmp, "output").rglob("*.json")):
            if report.name.endswith(("_stix_report.json", "_attack_navigator_layer.json")):
                continue
            data = json.loads(report.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("threats"), list):
                threats.extend(data["threats"])
        if not threats:
            raise RuntimeError(f"{project_dir}: no JSON threat report found")
        return threats


def run_case(case_dir: Path, use_ai: bool, with_project: bool = True) -> List[CaseResult]:
    truth = load_ground_truth(case_dir)
    results = [score_case(truth, stride_threats(REPO_ROOT / truth["model"], use_ai))]
    if with_project and truth.get("project"):
        results.append(score_case(truth, project_threats(REPO_ROOT / truth["project"], use_ai),
                                  "3-level project"))
    return results


def print_report(results: List[CaseResult], verbose: bool) -> None:
    for r in results:
        print(f"\n== {r.title} ({r.case}, {r.variant}) — {r.threats} threats")
        print(f"   expected threats found: {r.found}/{r.expected} = {r.recall * 100:.0f}%")
        print(f"   useful share: {r.useful}/{r.threats} = {r.useful_share * 100:.0f}% of the threats match the paper")
        for e in r.entries:
            if verbose or not e.covered:
                mark = "+" if e.covered else "-"
                print(f"   {mark} {e.id} {e.name}" + (f"  <- {e.by}" if e.covered else ""))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", nargs="+", help="case directories under fixtures/aviation (default: all)")
    parser.add_argument("--ai", action="store_true", help="let the configured LLM add threats")
    parser.add_argument("--no-project", action="store_true", help="skip the 3-level project variants")
    parser.add_argument("--out", type=Path, help="write the results as JSON")
    parser.add_argument("-v", "--verbose", action="store_true", help="also list covered entries")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)

    names = args.cases or sorted(p.name for p in FIXTURES.iterdir() if (p / "ground_truth.yaml").exists())
    results: List[CaseResult] = []
    for name in names:
        results.extend(run_case(FIXTURES / name, args.ai, not args.no_project))
    print_report(results, args.verbose)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = [{**asdict(r), "recall": r.recall, "useful_share": r.useful_share} for r in results]
        args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\nResults written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
