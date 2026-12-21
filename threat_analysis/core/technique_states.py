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

"""Attacker state for attack paths: what a technique needs and what it gives.

A GDAF path is a chain of hops. Before this module each hop picked its best
technique on its own, so a path could "use Valid Accounts" with no step that ever
obtained an account. Here the attacker carries a small state (credentials, an
interception position, collected data, and per-node foothold/admin). A hop's lead
technique is checked against that state; a missing precondition is first obtained
by an *enabler* technique, which the Attack Flow shows before the hop.

Same idea as the facts-and-rules attack graphs (MulVAL, Ou et al., USENIX Security
2005), the MAL attack simulator (Nyberg et al. 2026, https://arxiv.org/abs/2609.16563)
and the state kept outside the LLM by PentestGPT v2 (Deng et al. 2026,
https://arxiv.org/abs/2602.17622). The vocabulary and the technique table live in
config/technique_states.yaml.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

import yaml

_CONFIG = Path(__file__).resolve().parent.parent / "config" / "technique_states.yaml"

# Initial-access techniques that only make sense from outside, on the first hop.
_ENTRY_ONLY = frozenset({"T1190", "T1566", "T1189", "T1133", "T1195", "T1091"})

# What an actor already holds when its path starts, by GDAF entry_preference.
# insider / internal: an account on the network. supply-chain: the build or
# distribution system holds deployment secrets.
_START_STATES = {
    "insider": {"credentials"},
    "internal": {"credentials"},
    "supply-chain": {"credentials"},
}


@lru_cache(maxsize=1)
def _table() -> Tuple[Dict[str, Dict[str, List[str]]], Dict[str, List[str]], frozenset]:
    with open(_CONFIG, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    techniques = {
        str(k): {"requires": list(v.get("requires") or []), "grants": list(v.get("grants") or [])}
        for k, v in (raw.get("techniques") or {}).items()
    }
    enablers = {str(k): [str(t) for t in v or []] for k, v in (raw.get("enablers") or {}).items()}
    return techniques, enablers, frozenset(raw.get("node_scoped") or [])


@lru_cache(maxsize=1)
def _gates() -> Dict[str, Tuple[str, ...]]:
    with open(_CONFIG, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return {str(k): tuple(str(c) for c in v or []) for k, v in (raw.get("control_gates") or {}).items()}


def gated_by(tech_id: str) -> Tuple[str, ...]:
    """Controls whose presence takes ``tech_id`` away (exact ID, then its family)."""
    gates = _gates()
    if tech_id in gates:
        return gates[tech_id]
    return gates.get(tech_id.split(".")[0], ())


def blocked_by(tech_id: str, controls: Optional[Dict[str, bool]]) -> List[str]:
    """Controls present on the hop (``controls[name]`` true) that block ``tech_id``."""
    if not controls:
        return []
    return [c for c in gated_by(tech_id) if controls.get(c)]


def effects(tech_id: str) -> Tuple[List[str], List[str]]:
    """(requires, grants) of a technique; a sub-technique falls back to its family."""
    techniques, _, _ = _table()
    entry = techniques.get(tech_id) or techniques.get(tech_id.split(".")[0])
    if not entry:
        return [], []
    return list(entry["requires"]), list(entry["grants"])


def requires(tech_id: str) -> List[str]:
    return effects(tech_id)[0]


def grants(tech_id: str) -> List[str]:
    return effects(tech_id)[1]


@dataclass
class AttackerState:
    """What the attacker holds. Global states carry over hops; node states don't."""

    held: Set[str] = field(default_factory=set)
    nodes: Dict[str, Set[str]] = field(default_factory=dict)

    def has(self, state: str, node: str) -> bool:
        if state in _table()[2]:
            return state in self.nodes.get(node, set())
        return state in self.held

    def missing(self, tech_id: str, node: str) -> List[str]:
        return [s for s in requires(tech_id) if not self.has(s, node)]

    def gain(self, tech_id: str, node: str) -> List[str]:
        """Apply a technique's grants; return the states it added."""
        added = []
        for s in grants(tech_id):
            if s in _table()[2]:
                bucket = self.nodes.setdefault(node, set())
            else:
                bucket = self.held
            if s not in bucket:
                bucket.add(s)
                added.append(s)
        return added


def start_state(entry_preference: Optional[str]) -> AttackerState:
    return AttackerState(held=set(_START_STATES.get(entry_preference or "", set())))


def plan_enablers(
    tech_id: str,
    node: str,
    state: AttackerState,
    is_entry: bool,
    preferred: Iterable[str] = (),
    depth: int = 2,
    controls: Optional[Dict[str, bool]] = None,
) -> Tuple[List[str], List[str]]:
    """Techniques to run first so ``tech_id`` has its preconditions on ``node``.

    Returns (enablers in order, states still unmet). Does not change ``state``.
    ``preferred`` (e.g. the hop's own candidate techniques) are tried before the
    generic enabler list, so a hop that already scores T1110 uses it.
    ``controls`` (``{"encryption": True, "mfa": False}``) removes the enablers
    those controls block (config ``control_gates``): no AiTM on an encrypted flow.
    """
    _, enabler_table, _ = _table()
    trial = AttackerState(set(state.held), {k: set(v) for k, v in state.nodes.items()})
    chain: List[str] = []
    unmet: List[str] = []
    preferred = list(preferred)

    def obtain(needed: str, level: int) -> bool:
        if trial.has(needed, node):
            return True
        if level <= 0:
            return False
        options = [t for t in preferred if needed in grants(t)]
        options += [t for t in enabler_table.get(needed, []) if t not in options]
        options = [t for t in options if t != tech_id and (is_entry or t not in _ENTRY_ONLY)
                   and not blocked_by(t, controls)]
        # Cheapest first: an option whose own preconditions already hold.
        options.sort(key=lambda t: len(trial.missing(t, node)))
        for opt in options:
            saved = (set(trial.held), {k: set(v) for k, v in trial.nodes.items()}, len(chain))
            if all(obtain(r, level - 1) for r in requires(opt)):
                chain.append(opt)
                trial.gain(opt, node)
                return True
            trial.held, trial.nodes = saved[0], saved[1]
            del chain[saved[2]:]
        return False

    for needed in requires(tech_id):
        if not obtain(needed, depth):
            unmet.append(needed)
    return chain, unmet


def replay_unmet(hops: Iterable, entry_preference: Optional[str] = None) -> Tuple[int, int]:
    """(hops whose lead technique lacks a precondition, hops) for one scenario.

    Replays each hop's enablers then its lead technique through the state, so it
    works on scenarios built before enablers existed (all hops then count as-is).
    """
    state = start_state(entry_preference)
    bad = total = 0
    for hop in hops:
        if not hop.techniques:
            continue
        total += 1
        for e in getattr(hop, "enablers", []) or []:
            state.gain(e, hop.asset_name)
        lead = hop.techniques[0].id
        if state.missing(lead, hop.asset_name):
            bad += 1
        state.gain(lead, hop.asset_name)
    return bad, total
