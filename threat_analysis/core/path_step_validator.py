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

"""Validate attack steps an LLM proposes before they enter a GDAF path.

"Propose, the engine validates": the LLM (the Red persona of the debate) may suggest
an extra technique on a hop of a scenario. It enters the path only if

1. the hop exists in the scenario (names an asset on the route);
2. the ID is a current ATT&CK technique of the local corpus (not revoked or
   deprecated);
3. the technique is plausible for that asset: in the closed candidate list built
   for its type (core/attack_candidates.py, family level), or named by a threat
   already found on it;
4. its preconditions hold at that hop, replaying the attacker state along the path
   (core/technique_states.py): a "Valid Accounts" step needs an earlier step that
   obtained credentials.

Rejected proposals are kept with their reason, which is itself useful review signal.

Why: when an LLM builds attack paths on its own they are plausible but rarely exact
(48 % path-level accuracy in Elshazly et al., "LLM-Guided Cyber-Physical Attack
Path Identification in Smart Grids", 2026, https://arxiv.org/pdf/2611.24765v1),
while neuro-symbolic pipelines keep the LLM's coverage and let a symbolic engine
decide what is derivable (Stevanovic & Wachter 2026,
https://arxiv.org/pdf/2609.15523; state kept outside the LLM in PentestGPT v2,
Deng et al. 2026, https://arxiv.org/abs/2602.17622).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from threat_analysis.core import technique_states as ts

_TECH_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass
class StepVerdict:
    hop: str
    technique: str
    accepted: bool
    reason: str
    why: str = ""


def _family(tid: str) -> str:
    return tid.split(".", 1)[0]


def _default_valid_ids() -> Tuple[Set[str], Set[str]]:
    from threat_analysis.core.attack_id_validator import AttackIdValidator
    valid, revoked, deprecated = AttackIdValidator._load_index()
    return set(valid), set(revoked) | set(deprecated)


def _default_candidates(hop: Any) -> Set[str]:
    from threat_analysis.core.attack_candidates import candidate_techniques
    attrs = {"is_authenticated": getattr(hop, "is_authenticated", False),
             "is_encrypted": getattr(hop, "is_encrypted", False)}
    services = {getattr(hop, "protocol", "")} - {""}
    return {tid for tid, _ in candidate_techniques(
        getattr(hop, "asset_type", "default") or "default",
        asset_attrs=attrs, services=services, limit=30)}


def validate_steps(
    scenario: Any,
    proposals: Iterable[Any],
    *,
    threat_techniques: Optional[Dict[str, Set[str]]] = None,
    valid_ids: Optional[Tuple[Set[str], Set[str]]] = None,
    candidates_for: Optional[Callable[[Any], Set[str]]] = None,
) -> List[StepVerdict]:
    """Check each proposed ``{"hop": name, "technique": id, "why": text}``."""
    hops = list(getattr(scenario, "hops", []) or [])
    index = {h.asset_name.strip().lower(): i for i, h in enumerate(hops)}
    known, retired = valid_ids or _default_valid_ids()
    candidates_for = candidates_for or _default_candidates
    threat_techniques = threat_techniques or {}
    cand_cache: Dict[int, Set[str]] = {}
    verdicts: List[StepVerdict] = []
    seen: Set[Tuple[int, str]] = set()

    for p in proposals or []:
        if not isinstance(p, dict):
            continue
        hop_name = str(p.get("hop", "")).strip()
        tid = str(p.get("technique", "")).strip().upper()
        why = str(p.get("why", "")).strip()[:300]

        def verdict(ok: bool, reason: str) -> None:
            verdicts.append(StepVerdict(hop_name, tid, ok, reason, why))

        i = index.get(hop_name.lower())
        if i is None:
            verdict(False, "hop not on this path")
            continue
        if tid in retired:
            verdict(False, "revoked or deprecated technique")
            continue
        if not _TECH_ID.match(tid) or (known and tid not in known):
            verdict(False, "not an ATT&CK technique ID")
            continue
        if (i, tid) in seen or tid in {t.id for t in hops[i].techniques}:
            verdict(False, "already on this hop")
            continue
        if i not in cand_cache:
            cand_cache[i] = {_family(c) for c in candidates_for(hops[i])}
        on_element = {_family(t) for t in threat_techniques.get(hops[i].asset_name, set())}
        if _family(tid) not in cand_cache[i] | on_element:
            verdict(False, f"not plausible for a {hops[i].asset_type or 'component'}")
            continue
        missing = _missing_at(hops, i, tid, getattr(scenario, "actor_entry_preference", ""))
        if missing:
            verdict(False, "needs " + ", ".join(missing) + " not obtained earlier on the path")
            continue
        seen.add((i, tid))
        verdict(True, "valid")
    return verdicts


def _missing_at(hops: List[Any], i: int, tid: str, entry_pref: str) -> List[str]:
    state = ts.start_state(entry_pref)
    for h in hops[:i]:
        for e in getattr(h, "enablers", []) or []:
            state.gain(e, h.asset_name)
        if h.techniques:
            state.gain(h.techniques[0].id, h.asset_name)
    hop = hops[i]
    for e in getattr(hop, "enablers", []) or []:
        state.gain(e, hop.asset_name)
    if hop.techniques:
        state.gain(hop.techniques[0].id, hop.asset_name)
    return state.missing(tid, hop.asset_name)


def apply_accepted(scenario: Any, verdicts: List[StepVerdict]) -> int:
    """Add accepted steps to their hop as extra (OR-branch) techniques."""
    from threat_analysis.core.asset_technique_mapper import ScoredTechnique
    from threat_analysis.core.attack_candidates import technique_names, technique_tactics
    by_name = {h.asset_name.strip().lower(): h for h in getattr(scenario, "hops", []) or []}
    added = 0
    for v in verdicts:
        if not v.accepted:
            continue
        hop = by_name.get(v.hop.strip().lower())
        if hop is None:
            continue
        floor = min((t.score for t in hop.techniques), default=1.0)
        hop.techniques.append(ScoredTechnique(
            id=v.technique,
            name=technique_names().get(v.technique, v.technique),
            tactics=technique_tactics(v.technique),
            score=round(floor, 2),
            rationale="proposed by the Red review, validated by the engine"
                      + (f": {v.why}" if v.why else ""),
        ))
        added += 1
    return added
