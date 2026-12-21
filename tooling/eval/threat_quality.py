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

"""Threat quality against a reviewed reference set (tooling/eval/gold/threats.yaml).

Measures, per template:

- **recall**              share of the expected threats found in the report;
- **technique accuracy**  share of the found threats that carry an expected ATT&CK ID;
- **bogus hits**          threats the reference marks as false positives;
- **invalid rate**        threats with a non-STRIDE category or an unknown ATT&CK ID
                          (Pourhanifeh et al. penalise F1 by this "invalid output
                          rate", https://arxiv.org/abs/2605.10808);
- **generic share**       threats whose text, target name removed, repeats on 3+
                          targets (a checklist, not a threat model);
- **technique spread**    distinct techniques, and the share of the two most used.

The realistic/bogus protocol follows Mbaka & Tuma (ESEM 2024,
https://arxiv.org/abs/2408.07537). With an LLM in the loop, run several times
(--runs) and compare means: the CIRCL study shows single runs on a small set
move by several points for no reason (Bonhomme & Dulaunoy 2026,
https://arxiv.org/abs/2607.25572).

    # rules only, no LLM
    python -m tooling.eval.threat_quality --out tooling/eval/results/threat-quality-$(date +%F).json

    # score reports produced elsewhere (e.g. with AI on another machine)
    python -m tooling.eval.threat_quality --report Three_Tier_Architecture=report.json

    # AI on, 3 runs per template (needs a provider in config/ai_config.yaml)
    python -m tooling.eval.threat_quality --ai --runs 3

Run from the repo root.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import statistics
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_ROOT = REPO_ROOT / "threatModel_Template"
GOLD_PATH = Path(__file__).resolve().parent / "gold" / "threats.yaml"

STRIDE = frozenset({
    "Spoofing", "Tampering", "Repudiation", "Information Disclosure",
    "Denial of Service", "Elevation of Privilege",
})
_GENERIC_MIN_TARGETS = 3


def load_gold(path: Path = GOLD_PATH) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _technique_ids(threat: Dict[str, Any]) -> List[str]:
    return [str(t.get("id")) for t in threat.get("mitre_techniques") or [] if t.get("id")]


def _norm(name: Any) -> str:
    return str(name or "").strip().lower()


def matches_expected(threat: Dict[str, Any], entry: Dict[str, Any]) -> bool:
    """True when ``threat`` is the report's version of the reference ``entry``."""
    if _norm(threat.get("target")) not in {_norm(t) for t in entry.get("targets", [])}:
        return False
    if threat.get("stride_category") not in set(entry.get("categories", [])):
        return False
    if set(_technique_ids(threat)) & set(entry.get("attack_ids", [])):
        return True
    pattern = entry.get("pattern")
    return bool(pattern and re.search(pattern, str(threat.get("description", "")), re.IGNORECASE))


def hits_bogus(threat: Dict[str, Any], entry: Dict[str, Any]) -> bool:
    """True when ``threat`` is a false positive the reference ``entry`` describes."""
    if not re.search(entry.get("target", ".*"), str(threat.get("target", "")), re.IGNORECASE):
        return False
    pattern = entry.get("pattern")
    if pattern and not re.search(pattern, str(threat.get("description", "")), re.IGNORECASE):
        return False
    attack_id = entry.get("attack_id")
    if attack_id and attack_id not in _technique_ids(threat):
        return False
    return bool(pattern or attack_id)


def _generic_key(threat: Dict[str, Any]) -> str:
    text = str(threat.get("description", ""))
    target = str(threat.get("target", ""))
    if target:
        text = text.replace(target, "<target>")
    return re.sub(r"\s+", " ", text).strip().lower()


def global_metrics(threats: List[Dict[str, Any]], known_ids: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Metrics that need no reference set."""
    n = len(threats)
    known = set(known_ids) if known_ids is not None else None
    invalid = 0
    for t in threats:
        bad_category = t.get("stride_category") not in STRIDE
        bad_id = known is not None and any(i not in known for i in _technique_ids(t))
        invalid += bad_category or bad_id
    targets_per_text: Dict[str, set] = {}
    for t in threats:
        targets_per_text.setdefault(_generic_key(t), set()).add(_norm(t.get("target")))
    generic = sum(
        1 for t in threats if len(targets_per_text[_generic_key(t)]) >= _GENERIC_MIN_TARGETS
    )
    usage = Counter(i for t in threats for i in _technique_ids(t))
    total_uses = sum(usage.values())
    top2 = sum(c for _, c in usage.most_common(2))
    return {
        "threats": n,
        "invalid_rate": round(invalid / n, 3) if n else 0.0,
        "generic_share": round(generic / n, 3) if n else 0.0,
        "distinct_techniques": len(usage),
        "top2_technique_share": round(top2 / total_uses, 3) if total_uses else 0.0,
        "by_category": dict(sorted(Counter(t.get("stride_category") for t in threats).items())),
    }


def score_threats(
    threats: List[Dict[str, Any]],
    gold: Dict[str, List[Dict[str, Any]]],
    known_ids: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Scores one report's threat list against one template's reference entries."""
    expected = gold.get("expected", [])
    found, missed, accurate = [], [], 0
    for entry in expected:
        matching = [t for t in threats if matches_expected(t, entry)]
        if not matching:
            missed.append(entry["id"])
            continue
        found.append(entry["id"])
        if any(set(_technique_ids(t)) & set(entry.get("attack_ids", [])) for t in matching):
            accurate += 1
    bogus_hits = []
    for entry in gold.get("bogus", []):
        for t in threats:
            if hits_bogus(t, entry):
                bogus_hits.append({"id": entry["id"], "target": t.get("target"),
                                   "description": str(t.get("description", ""))[:160]})
    return {
        "recall": round(len(found) / len(expected), 3) if expected else None,
        "technique_accuracy": round(accurate / len(found), 3) if found else None,
        "found": found,
        "missed": missed,
        "bogus_hits": bogus_hits,
        **global_metrics(threats, known_ids),
    }


def known_attack_ids() -> set:
    """Every technique ID of the local ATT&CK corpus (revoked ones included)."""
    from threat_analysis.core.attack_id_validator import AttackIdValidator

    # Read the corpus afresh: the class-level cache may hold a stub set by a test.
    cached, AttackIdValidator._index = AttackIdValidator._index, None
    try:
        index = AttackIdValidator._load_index()
    finally:
        AttackIdValidator._index = cached
    return set(index[0]) if isinstance(index, tuple) else set(index)


def run_template(template: str, ai: bool = False, timeout: int = 900) -> List[Dict[str, Any]]:
    """Runs the CLI on one bundled template and returns the report's threat list."""
    model = TEMPLATE_ROOT / template / "model.md"
    cmd = [sys.executable, "-m", "threat_analysis", "--model-file", str(model), "--stdout"]
    if not ai:
        cmd.append("--no-ai")
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"{template}: exit {proc.returncode}\n{proc.stderr[-2000:]}")
    threats = json.loads(proc.stdout).get("threats", [])
    # The CLI falls back to rules when the provider is unreachable or refuses the
    # key, and still exits 0: scoring that output as an AI run would be misleading.
    if ai and not any(t.get("source") == "AI" for t in threats):
        tail = "\n".join(proc.stderr.strip().splitlines()[-15:])
        raise RuntimeError(f"{template}: --ai run returned no AI threat (provider "
                           f"unreachable or disabled?)\n{tail}")
    return threats


def _aggregate(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    if len(runs) == 1:
        return runs[0]
    out: Dict[str, Any] = {"runs": runs}
    for key in ("recall", "technique_accuracy", "invalid_rate", "generic_share",
                "distinct_techniques", "threats"):
        values = [r[key] for r in runs if r.get(key) is not None]
        if values:
            out[key] = round(statistics.mean(values), 3)
            out[f"{key}_min"], out[f"{key}_max"] = min(values), max(values)
    out["bogus_hits"] = [h for r in runs for h in r["bogus_hits"]]
    return out


def markdown_table(results: Dict[str, Dict[str, Any]]) -> str:
    lines = [
        "| Template | Threats | Recall | Technique acc. | Bogus | Invalid | Generic | Techniques | Top-2 share |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, r in results.items():
        lines.append(
            f"| {name} | {r['threats']} | {r['recall']} | {r['technique_accuracy']} | "
            f"{len(r['bogus_hits'])} | {r['invalid_rate']} | {r['generic_share']} | "
            f"{r['distinct_techniques']} | {r.get('top2_technique_share', '')} |"
        )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gold", type=Path, default=GOLD_PATH)
    parser.add_argument("--templates", nargs="*", help="Default: every template in the reference set.")
    parser.add_argument("--report", action="append", default=[], metavar="TEMPLATE=PATH",
                        help="Score an existing JSON report instead of running the CLI.")
    parser.add_argument("--ai", action="store_true", help="Run with AI enrichment (default: --no-ai).")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    gold = load_gold(args.gold)
    reports = dict(r.split("=", 1) for r in args.report)
    templates = args.templates or (list(reports) if reports else list(gold))
    known = known_attack_ids()

    results: Dict[str, Dict[str, Any]] = {}
    for template in templates:
        if template not in gold:
            print(f"skip {template}: not in the reference set", file=sys.stderr)
            continue
        if template in reports:
            with open(reports[template], encoding="utf-8") as fh:
                runs = [score_threats(json.load(fh).get("threats", []), gold[template], known)]
        else:
            runs = [score_threats(run_template(template, ai=args.ai), gold[template], known)
                    for _ in range(max(1, args.runs))]
        results[template] = _aggregate(runs)

    print(markdown_table(results))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"date": _dt.date.today().isoformat(), "ai": args.ai, "runs": args.runs,
                   "results": results}
        args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
