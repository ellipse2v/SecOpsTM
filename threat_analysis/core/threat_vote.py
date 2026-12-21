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

"""Keep only AI threats that come back across several generations (self-consistency).

With ``threat_generation.vote_runs: N`` (N > 1) each component is asked N times; the
threats of all runs are grouped by similarity (same STRIDE category, and either the
same ATT&CK family or overlapping wording), and a group is kept only if it appears in
at least ``vote_min_agreement`` runs (default: a majority). The kept threat is the
group's best-grounded member, tagged ``vote: "k/N"``.

Why: one LLM generation mixes stable findings with one-off ones. Auspex (JPMC) found
about a third of LLM threat-model findings to be false positives on review
(Crossman et al. 2025, https://arxiv.org/pdf/2503.09586); sampling several answers
and keeping the consistent ones is the standard remedy (Wang et al.,
"Self-Consistency Improves Chain of Thought Reasoning", ICLR 2023,
https://arxiv.org/abs/2203.11171), and CIRCL recommends multi-run evaluation on
small threat sets (Bonhomme & Dulaunoy 2026, https://arxiv.org/pdf/2607.25572).
Costs N times the LLM calls, so it is off by default.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

_WORD = re.compile(r"[a-z0-9]{3,}")
_STOP = frozenset("""the and for with from that this into via can could may might allow
allows allowing attacker attackers attack data access component service server lead
leading leads through their which when where without using used use""".split())
SIMILARITY = 0.35


def _tokens(t: Dict[str, Any]) -> Set[str]:
    text = f"{t.get('title', '')} {t.get('description', '')}".lower()
    return {w for w in _WORD.findall(text) if w not in _STOP}


def _families(t: Dict[str, Any]) -> Set[str]:
    return {str(i).split(".", 1)[0].upper() for i in (t.get("attack_ids") or []) if i}


def _category(t: Dict[str, Any]) -> str:
    return str(t.get("category") or t.get("stride_category") or "").strip().lower()


def similar(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    if _category(a) != _category(b):
        return False
    if _families(a) & _families(b):
        return True
    ta, tb = _tokens(a), _tokens(b)
    return bool(ta and tb) and len(ta & tb) / len(ta | tb) >= SIMILARITY


def vote(runs: List[List[Dict[str, Any]]], min_agreement: Optional[int] = None) -> List[Dict[str, Any]]:
    """Threats present in at least ``min_agreement`` of ``runs`` (default majority)."""
    runs = [[t for t in (r or []) if isinstance(t, dict)] for r in runs]
    n = len(runs)
    if n <= 1:
        return runs[0] if runs else []
    need = min_agreement or (n // 2 + 1)  # strict majority
    groups: List[Dict[str, Any]] = []  # {"members": [(run, threat)], "runs": set}
    for r, threats in enumerate(runs):
        for t in threats:
            for g in groups:
                if r not in g["runs"] and any(similar(t, m) for _, m in g["members"]):
                    g["members"].append((r, t))
                    g["runs"].add(r)
                    break
            else:
                groups.append({"members": [(r, t)], "runs": {r}})
    kept = []
    for g in groups:
        if len(g["runs"]) < need:
            continue
        best = max(g["members"], key=lambda m: float(m[1].get("confidence") or 0.0))[1]
        best = dict(best)
        best["vote"] = f"{len(g['runs'])}/{n}"
        kept.append(best)
    return kept
