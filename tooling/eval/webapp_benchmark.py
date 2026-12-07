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

"""Web application benchmark: AzureGoat and VulnBank, as in Adamov et al. (arXiv 2605.23695).

The paper threat-modelled two deliberately vulnerable applications with Microsoft Threat
Modeling Tool (MTMT) and with an LLM tool (ThreMoLIA), and measured recall against their
known vulnerabilities: AzureGoat 7, VulnBank 63. An expert counted a vulnerability as covered
when a threat "semantically described the vulnerability or the condition enabling its
exploitation". This harness writes that judgment down in each ground truth entry
(components + regular expressions + CAPEC ids), so the score is reproducible.

Models: threatModel_Template/AzureGoat and threatModel_Template/VulnBank.
Ground truth: tooling/eval/fixtures/web_apps/<case>/ground_truth.yaml.

Usage::

    python -m tooling.eval.webapp_benchmark            # rules only (no LLM)
    python -m tooling.eval.webapp_benchmark --ai       # with the configured LLM
    python -m tooling.eval.webapp_benchmark -v         # list the threat that covers each entry
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

import yaml

from tooling.eval.spacesec_benchmark import REPO_ROOT, stride_threats

FIXTURES = REPO_ROOT / "tooling" / "eval" / "fixtures" / "web_apps"


@dataclass
class Coverage:
    id: str
    title: str
    category: str
    covered: bool
    by: Optional[str] = None  # "<target>: <threat description>" of the first matching threat


@dataclass
class CaseResult:
    case: str
    title: str
    threats: int
    found: int
    expected: int
    published: Dict[str, List[int]]
    per_category: Dict[str, List[int]] = field(default_factory=dict)
    entries: List[Coverage] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return self.found / self.expected if self.expected else 0.0


def load_ground_truth(case_dir: Path) -> dict:
    return yaml.safe_load((case_dir / "ground_truth.yaml").read_text(encoding="utf-8"))


def threat_text(threat: dict, element_names: Iterable[str] = ()) -> str:
    """Description and ATT&CK technique names, without the model's element names.

    CAPEC names are left out (the scraped lists are noisy). Element names are removed so that
    "AI Support Agent to PostgreSQL Database" does not read as an AI or database finding.
    """
    names = [m.get("name", "") for m in threat.get("mitre_techniques") or []]
    text = " ".join([threat.get("description", "")] + names)
    for name in sorted(element_names, key=len, reverse=True):
        text = re.sub(re.escape(name), " ", text, flags=re.IGNORECASE)
    return text


def element_names(model_md: Path) -> Set[str]:
    """Names of the actors, servers and dataflows declared in a model (``- **Name**:``).

    Data names are kept in the text: "Merchant API Keys" says what a threat is about.
    """
    names: Set[str] = set()
    section = ""
    for line in model_md.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            section = line[3:].strip().lower()
            continue
        m = re.match(r"- \*\*(.+?)\*\*:", line)
        if m and section in ("actors", "servers", "dataflows", "boundaries"):
            names.add(m.group(1))
    return names


def covering_threat(entry: dict, threats: List[dict], names: Iterable[str] = ()) -> Optional[dict]:
    components = set(entry.get("components") or [])
    patterns = [re.compile(p, re.IGNORECASE) for p in entry.get("match") or []]
    capecs = set(entry.get("capec") or [])
    for t in threats:
        if components and t.get("target") not in components:
            continue
        text = threat_text(t, names)
        if any(p.search(text) for p in patterns):
            return t
        if capecs & {c.get("capec_id") for c in t.get("capecs") or []}:
            return t
    return None


def score_case(truth: dict, threats: List[dict], names: Iterable[str] = ()) -> CaseResult:
    entries: List[Coverage] = []
    per_category: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    for v in truth["vulnerabilities"]:
        hit = covering_threat(v, threats, names)
        category = v.get("category", "")
        entries.append(Coverage(v["id"], v["title"], category, hit is not None,
                                f"{hit.get('target')}: {hit.get('description', '')[:120]}" if hit else None))
        per_category[category][1] += 1
        per_category[category][0] += hit is not None
    return CaseResult(case=truth["case"], title=truth["title"], threats=len(threats),
                      found=sum(e.covered for e in entries), expected=len(entries),
                      published=truth.get("published") or {}, per_category=dict(per_category),
                      entries=entries)


def run_case(case_dir: Path, use_ai: bool) -> CaseResult:
    truth = load_ground_truth(case_dir)
    model_md = REPO_ROOT / truth["model"]
    return score_case(truth, stride_threats(model_md, use_ai), element_names(model_md))


def print_report(results: List[CaseResult], verbose: bool) -> None:
    for r in results:
        print(f"\n== {r.title} ({r.case}) — {r.threats} threats")
        print(f"   SecOpsTM: {r.found}/{r.expected} = {r.recall * 100:.0f}%")
        for tool, (found, total) in r.published.items():
            print(f"   {tool} (paper): {found}/{total} = {found / total * 100:.0f}%")
        if len(r.per_category) > 1:
            for cat, (found, total) in r.per_category.items():
                print(f"      {cat}: {found}/{total}")
        for e in r.entries:
            if verbose or not e.covered:
                mark = "+" if e.covered else "-"
                print(f"   {mark} {e.id} {e.title}" + (f"  <- {e.by}" if e.covered else ""))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", nargs="+", help="case directories under fixtures/web_apps (default: all)")
    parser.add_argument("--ai", action="store_true", help="let the configured LLM add threats")
    parser.add_argument("--out", type=Path, help="write the results as JSON")
    parser.add_argument("-v", "--verbose", action="store_true", help="also list covered entries")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)

    names = args.cases or sorted(p.name for p in FIXTURES.iterdir() if (p / "ground_truth.yaml").exists())
    results = [run_case(FIXTURES / n, args.ai) for n in names]
    print_report(results, args.verbose)
    if args.out:
        args.out.write_text(json.dumps([asdict(r) for r in results], indent=2) + "\n", encoding="utf-8")
        print(f"\nResults written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
