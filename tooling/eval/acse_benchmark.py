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

"""Score SecOpsTM against the ACSE-Eval expert threat models (100 AWS architectures).

ACSE-Eval (Munshi et al., arXiv 2505.11565) gives, for each AWS scenario, a diagram and a
threat model written by security engineers with STRIDE categories, ATT&CK techniques,
OWASP Top 10 and a CWE per threat. ``tooling.eval.acse_eval_import`` converts each
diagram to a SecOpsTM model in threatModel_Template/ACSE_Eval/<scenario>/ and keeps the
threat model as ``ground_truth.yaml`` in tooling/eval/fixtures/acse_eval/<scenario>/. This harness runs SecOpsTM on every model
and reports, per scenario and in total:

- ATT&CK: recall and precision of the technique ids (sub-techniques count for their
  parent) found in the STRIDE threats' ``mitre_techniques`` and on the GDAF attack paths.
- STRIDE: share of expert threats that SecOpsTM covers. An expert threat lists affected
  components and STRIDE categories. A component is matched to the model elements that share the
  most words with it (at least half of its words, ignoring words like "AWS" or
  "function"; the diagrams class name counts as a word of the element); the threat is
  covered when every one of its categories appears in a SecOpsTM threat on a matched
  element or on a dataflow that touches one. Threats whose components match nothing in
  the diagram (for example "Security Groups") are reported apart, as unmappable.
- CWE: recall and precision of the expert CWE ids against the CWEs of the CAPEC patterns
  attached to SecOpsTM threats (needs fixtures/acse_eval/capec_to_cwe.json).

OWASP Top 10 is kept in the ground truth but not scored: SecOpsTM does not label threats
with OWASP categories.

The paper's scorer (acse-eval-experiments, scorer.py) is more lenient: an expected id
counts as found when it appears anywhere in the tool's raw output as a substring, with
no precision. "Paper-style" lines reproduce that rule on SecOpsTM's JSON output (which
also contains ids quoted in technique descriptions) so the numbers can be set next to
the paper's Table 3; the strict scores above are the ones to track.

    python -m tooling.eval.acse_benchmark                 # all scenarios, no LLM
    python -m tooling.eval.acse_benchmark --limit 10      # first 10 scenarios
    python -m tooling.eval.acse_benchmark --cases app-runner efs-filesystem --out results.json
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

import yaml

from tooling.eval.spacesec_benchmark import REPO_ROOT, Score, base_attack_id, gdaf_techniques, score, \
    stride_threats

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "acse_eval"
ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
STOPWORDS = {"aws", "amazon", "the", "and", "of", "for", "a", "an", "to", "function", "functions",
             "service", "services", "s", "layer", "component", "components", "resource", "resources"}
ELEMENT_LINE = re.compile(r'^- \*\*(?P<name>.+?)\*\*:(?P<attrs>.*)$')
ATTR = re.compile(r'(\w+)="([^"]*)"')

# Scenarios (alphabetical) used to work on the rules. The others are held out: do not read them
# or tune on them, and run --split holdout only to check a finished change.
DEV_SCENARIOS = 30

logger = logging.getLogger("acse_benchmark")


@dataclass
class StrideCoverage:
    expert_threats: int
    covered: int
    unmappable: int
    recall: Optional[float]
    recall_mappable: Optional[float]
    missed: List[str] = field(default_factory=list)


@dataclass
class CaseResult:
    case: str
    threats: int
    attack_paths: int
    attack: Optional[Score]
    cwe: Optional[Score]
    stride: StrideCoverage
    paper_style: Dict[str, Optional[float]] = field(default_factory=dict)


def paper_style_recall(expected: Iterable[str], output_text: str) -> Optional[float]:
    """Recall as the ACSE-Eval scorer computes it: an expected id counts as found when it
    is a substring of the tool's whole output, lower-cased (so T1078 is found in
    T1078.004 and CWE-79 in CWE-798). Ids are not reduced to their parent technique."""
    wanted = {e.lower() for e in expected if e}
    if not wanted:
        return None
    text = output_text.lower()
    return round(sum(1 for e in wanted if e in text) / len(wanted), 3)


def words(text: str) -> Set[str]:
    split = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    return {w for w in re.split(r"[^a-z0-9]+", split.lower()) if w and w not in STOPWORDS}


def read_model(model_md: Path) -> Dict[str, dict]:
    """Elements of a converted model: name -> {"words", "flow": (from, to) or None}."""
    elements: Dict[str, dict] = {}
    section = ""
    for line in model_md.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            section = line[3:].strip().lower()
            continue
        m = ELEMENT_LINE.match(line)
        if not m or section not in ("actors", "servers", "dataflows"):
            continue
        attrs = dict(ATTR.findall(m.group("attrs")))
        name = m.group("name")
        if section == "dataflows":
            elements[name] = {"words": set(), "flow": (attrs.get("from"), attrs.get("to"))}
        else:
            elements[name] = {"words": words(name) | words(attrs.get("description", "")), "flow": None}
    return elements


def match_component(component: str, elements: Dict[str, dict]) -> Set[str]:
    wanted = words(component)
    if not wanted:
        return set()
    overlap = {name: len(wanted & el["words"]) for name, el in elements.items() if el["flow"] is None}
    best = max(overlap.values(), default=0)
    if best == 0 or best * 2 < len(wanted):
        return set()
    return {name for name, n in overlap.items() if n == best}


def categories_by_element(threats: List[dict], elements: Dict[str, dict]) -> Dict[str, Set[str]]:
    """STRIDE categories SecOpsTM raised on each node; a dataflow threat counts for both ends."""
    out: Dict[str, Set[str]] = {}
    for t in threats:
        target, cat = t.get("target") or "", t.get("stride_category") or ""
        el = elements.get(target)
        names: Iterable[str] = [target]
        if el and el["flow"]:
            names = [n for n in el["flow"] if n]
        for n in names:
            out.setdefault(n, set()).add(cat)
    return out


def stride_coverage(truth: dict, threats: List[dict], elements: Dict[str, dict]) -> StrideCoverage:
    raised = categories_by_element(threats, elements)
    covered = unmappable = 0
    missed = []
    for gt in truth.get("threats", []):
        matched = set().union(*(match_component(c, elements) for c in gt["components"])) if gt["components"] else set()
        if not matched:
            unmappable += 1
            missed.append(f"{gt['id']} (unmappable)")
            continue
        have = set().union(*(raised.get(n, set()) for n in matched))
        if set(gt["stride"]) <= have:
            covered += 1
        else:
            missed.append(f"{gt['id']} ({', '.join(sorted(set(gt['stride']) - have))})")
    total = len(truth.get("threats", []))
    mappable = total - unmappable
    return StrideCoverage(
        expert_threats=total, covered=covered, unmappable=unmappable,
        recall=round(covered / total, 3) if total else None,
        recall_mappable=round(covered / mappable, 3) if mappable else None,
        missed=missed,
    )


def predicted_attack(threats: List[dict], path_ids: Set[str]) -> Set[str]:
    ids = {m.get("id", "") for t in threats for m in t.get("mitre_techniques") or []}
    ids |= path_ids
    return {base_attack_id(i) for i in ids if ATTACK_ID.match(i)}


def predicted_cwe(threats: List[dict], capec_cwe: Dict[str, List[str]]) -> Set[str]:
    out: Set[str] = set()
    for t in threats:
        for c in t.get("capecs") or []:
            out.update(capec_cwe.get(c.get("capec_id", ""), []))
    return out


def load_capec_cwe() -> Dict[str, List[str]]:
    path = FIXTURES / "capec_to_cwe.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def run_case(case_dir: Path, use_ai: bool, capec_cwe: Dict[str, List[str]], with_paths: bool = True) -> CaseResult:
    truth = yaml.safe_load((case_dir / "ground_truth.yaml").read_text(encoding="utf-8"))
    model_md = REPO_ROOT / truth["model"]
    threats = stride_threats(model_md, use_ai)
    path_count, path_ids = gdaf_techniques(model_md) if with_paths else (0, set())
    elements = read_model(model_md)
    output_text = json.dumps(threats) + " " + " ".join(sorted(path_ids))
    gt_threats = truth.get("threats", [])
    paper = {
        "attack": paper_style_recall({a for t in gt_threats for a in t.get("attack", [])}, output_text),
        "cwe": paper_style_recall({c for t in gt_threats for c in t.get("cwe", [])},
                                  output_text + " " + " ".join(sorted(predicted_cwe(threats, capec_cwe)))),
        "stride": paper_style_recall({c for t in gt_threats for c in t.get("stride", [])}, output_text),
    }
    return CaseResult(
        case=truth["case"],
        threats=len(threats),
        attack_paths=path_count,
        attack=score(set(truth.get("attack") or []), predicted_attack(threats, path_ids)),
        cwe=score(set(truth.get("cwe") or []), predicted_cwe(threats, capec_cwe)) if capec_cwe else None,
        stride=stride_coverage(truth, threats, elements),
        paper_style=paper,
    )


def _pct(v: Optional[float]) -> str:
    return "n/a" if v is None else f"{v * 100:.0f}%"


def summarize(results: List[CaseResult]) -> dict:
    def micro(attr: str) -> dict:
        scores = [getattr(r, attr) for r in results if getattr(r, attr) is not None]
        if not scores:
            return {}
        found = sum(len(s.found) for s in scores)
        expected = sum(s.expected for s in scores)
        predicted = sum(s.predicted for s in scores)
        matched = found  # predicted ids that are expected = expected ids that were found
        return {"cases": len(scores), "recall": round(found / expected, 3) if expected else None,
                "precision": round(matched / predicted, 3) if predicted else None,
                "macro_recall": round(sum(s.recall for s in scores) / len(scores), 3)}

    def paper_mean(key: str) -> Optional[float]:
        vals = [r.paper_style.get(key) for r in results if r.paper_style.get(key) is not None]
        return round(sum(vals) / len(vals), 3) if vals else None

    total = sum(r.stride.expert_threats for r in results)
    covered = sum(r.stride.covered for r in results)
    unmappable = sum(r.stride.unmappable for r in results)
    return {
        "cases": len(results),
        "attack": micro("attack"),
        "cwe": micro("cwe"),
        "stride": {"expert_threats": total, "covered": covered, "unmappable": unmappable,
                   "recall": round(covered / total, 3) if total else None,
                   "recall_mappable": round(covered / (total - unmappable), 3) if total > unmappable else None},
        "paper_style": {k: paper_mean(k) for k in ("attack", "cwe", "stride")},
    }


def print_report(results: List[CaseResult], summary: dict, verbose: bool) -> None:
    if verbose:
        for r in results:
            a, c, s = r.attack, r.cwe, r.stride
            print(f"{r.case:45s} threats {r.threats:4d}  ATT&CK {_pct(a.recall if a else None):>4s}"
                  f"  CWE {_pct(c.recall if c else None):>4s}  STRIDE {s.covered}/{s.expert_threats}"
                  f" ({s.unmappable} unmappable)")
    a, c, s = summary["attack"], summary["cwe"], summary["stride"]
    print(f"\n== ACSE-Eval, {summary['cases']} scenarios")
    if a:
        print(f"   ATT&CK: recall {_pct(a['recall'])} (macro {_pct(a['macro_recall'])}), precision {_pct(a['precision'])}")
    if c:
        print(f"   CWE:    recall {_pct(c['recall'])} (macro {_pct(c['macro_recall'])}), precision {_pct(c['precision'])}")
    print(f"   STRIDE: {s['covered']}/{s['expert_threats']} expert threats covered = {_pct(s['recall'])}; "
          f"{s['unmappable']} unmappable; {_pct(s['recall_mappable'])} of the mappable ones")
    p = summary.get("paper_style") or {}
    print(f"   Paper-style (substring in output, mean over scenarios): ATT&CK {_pct(p.get('attack'))}, "
          f"CWE {_pct(p.get('cwe'))}, STRIDE {_pct(p.get('stride'))}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", nargs="+", help="scenario names (default: the whole split)")
    parser.add_argument("--split", choices=["dev", "holdout", "all"], default="dev",
                        help="dev: the first 30 scenarios (default); holdout: the 70 kept unseen")
    parser.add_argument("--limit", type=int, help="only the first N scenarios of the split")
    parser.add_argument("--ai", action="store_true", help="let the configured LLM add STRIDE threats")
    parser.add_argument("--no-paths", action="store_true", help="skip GDAF attack paths (faster)")
    parser.add_argument("--out", type=Path, help="write per-scenario results and the summary as JSON")
    parser.add_argument("-v", "--verbose", action="store_true", help="one line per scenario")
    args = parser.parse_args(argv)
    sys.argv = [sys.argv[0]]  # pytm's TM() parses sys.argv on construction
    logging.basicConfig(level=logging.WARNING)

    names = args.cases or sorted(p.name for p in FIXTURES.iterdir() if (p / "ground_truth.yaml").exists())
    if not args.cases and args.split != "all":
        names = names[:DEV_SCENARIOS] if args.split == "dev" else names[DEV_SCENARIOS:]
    if args.limit:
        names = names[: args.limit]
    capec_cwe = load_capec_cwe()
    results = []
    for n in names:
        try:
            results.append(run_case(FIXTURES / n, args.ai, capec_cwe, with_paths=not args.no_paths))
        except Exception as exc:  # one broken conversion must not stop the run
            logger.warning("%s: skipped (%s)", n, str(exc).splitlines()[0][:200])
    summary = summarize(results)
    print_report(results, summary, args.verbose)
    if args.out:
        args.out.write_text(json.dumps({"summary": summary, "cases": [asdict(r) for r in results]}, indent=2)
                            + "\n", encoding="utf-8")
        print(f"\nResults written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
