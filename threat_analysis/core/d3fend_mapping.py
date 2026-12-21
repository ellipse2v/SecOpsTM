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

"""MITRE D3FEND countermeasures for ATT&CK techniques.

external_data/d3fend_attack_mapping.json is built by
tooling/build_d3fend_attack_mapping.py from the official D3FEND ATT&CK links
(the same data the CTID Attack Flow Builder v4 uses for its countermeasure
recommendations). A technique typically links to a dozen countermeasures, many
of them generic (network traffic filtering applies to hundreds of techniques),
so ``countermeasures_for`` ranks them:

1. agreement: a countermeasure that D3FEND links both directly (ATT&CK
   extractor) and through one of the technique's ATT&CK mitigations comes first;
2. specificity: countermeasures linked to fewer techniques come next (IDF);
3. tactic diversity: with a limit, pick round-robin across Harden, Isolate,
   Detect, Evict, Restore, Deceive, Model so a short list mixes prevention and
   detection instead of five detections.

Sub-techniques without their own entry fall back to their parent technique.
"""

from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, Optional

_PATH = Path(__file__).resolve().parent.parent / "external_data" / "d3fend_attack_mapping.json"

TACTIC_ORDER = ("Harden", "Isolate", "Detect", "Evict", "Restore", "Deceive", "Model")
D3FEND_URL = "https://d3fend.mitre.org/technique/d3f:{}/"


@lru_cache(maxsize=1)
def _data() -> Dict:
    try:
        return json.loads(_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"countermeasures": {}, "attack_to_d3fend": {}}


@lru_cache(maxsize=1)
def _idf() -> Dict[str, float]:
    data = _data()
    tables = (data.get("attack_to_d3fend", {}), data.get("attack_to_d3fend_via_mitigations", {}))
    techniques = set(tables[0]) | set(tables[1])
    n = max(len(techniques), 1)
    df: Dict[str, int] = {}
    for tid in techniques:
        for d3f in set(tables[0].get(tid, [])) | set(tables[1].get(tid, [])):
            df[d3f] = df.get(d3f, 0) + 1
    return {d3f: math.log(n / count) for d3f, count in df.items()}


def known_countermeasure_ids() -> FrozenSet[str]:
    """Every D3FEND ID of the mapping file, which is newer than d3fend.csv."""
    return frozenset(_data().get("countermeasures", {}))


def countermeasure(d3f_id: str) -> Optional[Dict[str, str]]:
    """Details of one D3FEND countermeasure, or None if the ID is unknown."""
    entry = _data().get("countermeasures", {}).get(d3f_id)
    if entry is None:
        return None
    name = entry.get("name", d3f_id)
    url_name = name.replace(" ", "")
    return {
        "id": d3f_id,
        "name": name,
        "tactic": entry.get("tactic", ""),
        "url_friendly_name": url_name,
        "url": D3FEND_URL.format(url_name),
    }


def _lookup(table: Dict[str, List[str]], technique_id: str) -> List[str]:
    tid = (technique_id or "").strip().upper()
    if tid in table:
        return list(table[tid])
    if "." in tid:
        return list(table.get(tid.split(".", 1)[0], []))
    return []


def _sources(technique_id: str) -> Dict[str, int]:
    """D3FEND ID -> number of D3FEND sources (direct, via mitigation) linking it."""
    data = _data()
    votes: Dict[str, int] = {}
    for key in ("attack_to_d3fend", "attack_to_d3fend_via_mitigations"):
        for d3f in set(_lookup(data.get(key, {}), technique_id)):
            votes[d3f] = votes.get(d3f, 0) + 1
    return votes


def _linked_ids(technique_id: str) -> List[str]:
    return list(_sources(technique_id))


def _ranked_for(technique_id: str) -> List[str]:
    idf = _idf()
    votes = _sources(technique_id)
    return sorted(votes, key=lambda d3f: (-votes[d3f], -idf.get(d3f, 0.0), d3f))


def _diversify(ranked: List[str], limit: int) -> List[str]:
    by_tactic: Dict[str, List[str]] = {}
    for d3f in ranked:
        tactic = (countermeasure(d3f) or {}).get("tactic", "")
        by_tactic.setdefault(tactic, []).append(d3f)
    order = [t for t in TACTIC_ORDER if t in by_tactic] + [t for t in by_tactic if t not in TACTIC_ORDER]
    picked: List[str] = []
    while len(picked) < limit and any(by_tactic.values()):
        for tactic in order:
            if by_tactic.get(tactic) and len(picked) < limit:
                picked.append(by_tactic[tactic].pop(0))
    return picked


def countermeasures_for(technique_id: str, limit: Optional[int] = None) -> List[Dict[str, str]]:
    """D3FEND countermeasures linked to an ATT&CK technique, most specific first.

    With ``limit``, the list is cut to that size while mixing D3FEND tactics.
    """
    ranked = _ranked_for(technique_id)
    if limit is not None:
        ranked = _diversify(ranked, max(limit, 0))
    return [c for c in (countermeasure(d3f) for d3f in ranked) if c]


def countermeasures_for_many(technique_ids: Iterable[str], limit: Optional[int] = None) -> List[Dict[str, str]]:
    """Countermeasures covering several techniques, ranked by how many of them each covers.

    Ties break on specificity. Useful for a path: a countermeasure that breaks three
    of its hops is worth more than one that breaks a single hop.
    """
    idf = _idf()
    hits: Dict[str, int] = {}
    for tid in dict.fromkeys(t for t in technique_ids if t):
        for d3f in set(_linked_ids(tid)):
            hits[d3f] = hits.get(d3f, 0) + 1
    ranked = sorted(hits, key=lambda d3f: (-hits[d3f], -idf.get(d3f, 0.0), d3f))
    if limit is not None:
        ranked = ranked[:max(limit, 0)]
    result = []
    for d3f in ranked:
        c = countermeasure(d3f)
        if c:
            c["covers"] = hits[d3f]
            result.append(c)
    return result


def has_mapping(technique_id: str) -> bool:
    return bool(_linked_ids(technique_id))


def rank_for_paths(paths: Iterable[Iterable[str]], limit: int = 5) -> List[Dict]:
    """Countermeasures that counter a step of the most attack paths.

    ``paths`` holds, per path, the ATT&CK technique IDs of its steps. Each result
    carries ``paths``: how many paths contain at least one step it counters.
    """
    idf = _idf()
    hits: Dict[str, int] = {}
    total = 0
    for techniques in paths:
        total += 1
        covered = set()
        for tid in dict.fromkeys(t for t in techniques if t):
            covered.update(_linked_ids(tid))
        for d3f in covered:
            hits[d3f] = hits.get(d3f, 0) + 1
    ranked = sorted(hits, key=lambda d3f: (-hits[d3f], -idf.get(d3f, 0.0), d3f))
    result = []
    for d3f in ranked[:max(limit, 0)]:
        c = countermeasure(d3f)
        if c:
            c["paths"] = hits[d3f]
            c["total_paths"] = total
            result.append(c)
    return result
