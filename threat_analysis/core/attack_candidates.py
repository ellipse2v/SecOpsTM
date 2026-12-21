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

"""Closed list of ATT&CK techniques an LLM may choose from when it labels a threat.

The LLM writes the threat; it then picks the threat's ATT&CK IDs from this list
instead of inventing them or leaving SecOpsTM to derive them through CAPEC.
Two findings motivate it:

- Separating the label from the free text, and constraining it to a fixed set,
  cuts invalid outputs (Pourhanifeh, AbdulGhaffar & Matrawy 2026,
  https://arxiv.org/abs/2605.10808).
- The CWE/CAPEC to ATT&CK chain attaches a median of 8 techniques per CVE and a
  few generic ones to about half of them (Bonhomme & Dulaunoy 2026,
  https://arxiv.org/abs/2607.25572): too noisy to label a threat with.

The list comes from AssetTechniqueMapper (the same ranking GDAF uses for attack
paths, so threats and paths agree on techniques), the asset type's key
techniques, and a few anchors so every STRIDE category has a valid choice.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper

MAX_CANDIDATES = 20

# People are attacked through their accounts, not through software flaws.
_ACTOR_TECHNIQUES = (
    "T1566", "T1078", "T1110", "T1621", "T1539", "T1534", "T1098", "T1199",
)

# A reachable service can always be exploited remotely.
_SERVER_ANCHORS = ("T1190", "T1210")

# One or two valid choices per STRIDE category, appended when missing.
_CATEGORY_ANCHORS = (
    "T1078", "T1557",        # Spoofing
    "T1565",                 # Tampering
    "T1562.001",             # Repudiation
    "T1040",                 # Information Disclosure
    "T1499", "T1498",        # Denial of Service
)

# A managed service has no desktop, registry or USB port: only techniques ATT&CK lists for
# these platforms apply to it.
_MANAGED_PLATFORMS = frozenset({"IaaS", "SaaS", "Containers", "Identity Provider", "Office Suite"})
_platforms: Dict[str, Set[str]] = {}

_names: Optional[Dict[str, str]] = None
_tactics: Dict[str, List[str]] = {}


def technique_names() -> Dict[str, str]:
    """ATT&CK ID → name, from the local enterprise-attack corpus (cached)."""
    global _names
    if _names is None:
        names: Dict[str, str] = {}
        for tech in AssetTechniqueMapper._load_raw():
            for ref in tech.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    names[ref["external_id"]] = tech.get("name", "")
                    _platforms[ref["external_id"]] = set(tech.get("x_mitre_platforms") or [])
                    _tactics[ref["external_id"]] = [
                        p["phase_name"] for p in tech.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"
                    ]
        _names = names
    return _names


def technique_tactics(tech_id: str) -> List[str]:
    technique_names()
    return _tactics.get(tech_id, [])


def candidate_techniques(
    asset_type: str,
    *,
    is_actor: bool = False,
    asset_attrs: Optional[Dict[str, Any]] = None,
    services: Optional[Iterable[str]] = None,
    credentials_stored: bool = False,
    cloud_managed: bool = False,
    limit: int = MAX_CANDIDATES,
) -> List[Tuple[str, str]]:
    """Ranked (ID, name) pairs an LLM may use for a threat on this component."""
    names = technique_names()
    ranked: List[str] = []
    if is_actor:
        ranked.extend(_ACTOR_TECHNIQUES)
    else:
        mapper = AssetTechniqueMapper()
        best: Dict[str, float] = {}
        for position in ("entry", "intermediate", "target"):
            for tech in mapper.get_techniques(
                asset_type=asset_type,
                asset_attrs=asset_attrs or {},
                hop_position=position,
                top_k=8,
                services=set(services or ()),
                credentials_stored=credentials_stored,
            ):
                best[tech.id] = max(best.get(tech.id, 0.0), tech.score)
        if cloud_managed:
            best = {i: s for i, s in best.items() if _platforms.get(i, set()) & _MANAGED_PLATFORMS}
        entry = mapper._load_asset_types().get(mapper._normalize_type(asset_type), {})
        for key in entry.get("key_techniques", []):
            best[key] = max(best.get(key, 0.0), 10.0)  # the registry's own choice first
        ranked.extend(sorted(best, key=lambda i: (-best[i], i)))
    anchors = _CATEGORY_ANCHORS if is_actor else _SERVER_ANCHORS + _CATEGORY_ANCHORS
    out: List[str] = []
    per_family: Dict[str, int] = {}
    for tech_id in ranked:
        # Sub-techniques of one family (T1021.001 ... T1021.006) would crowd the list out.
        if tech_id not in names or tech_id in out or per_family.get(_family(tech_id), 0) >= 2:
            continue
        missing_anchors = sum(1 for a in anchors if a in names and a not in out and a != tech_id)
        if len(out) + 1 + missing_anchors > limit:
            break
        out.append(tech_id)
        per_family[_family(tech_id)] = per_family.get(_family(tech_id), 0) + 1
    for tech_id in anchors:
        if tech_id in names and tech_id not in out:
            out.append(tech_id)
    return [(i, names[i]) for i in out]


def format_candidates(candidates: Sequence[Tuple[str, str]]) -> str:
    """One line per technique with its tactics, as shown to the LLM."""
    lines = []
    for tid, name in candidates:
        tactics = ", ".join(technique_tactics(tid))
        lines.append(f"- {tid} {name}" + (f" [{tactics}]" if tactics else ""))
    return "\n".join(lines) or "- none"


# The candidates are shown to the LLM as "T1565 Data Manipulation [impact]", and it may
# answer with the same line: the ID is its first word.
_LEADING_ID = re.compile(r"^(T\d{4}(?:\.\d{3})?)\b")


def _family(tech_id: str) -> str:
    return tech_id.split(".", 1)[0]


def filter_attack_ids(ids: Any, allowed: Iterable[str]) -> Tuple[List[str], List[str]]:
    """Splits LLM-chosen IDs into (kept, dropped) against the candidate list.

    A sub-technique of a listed technique, or the parent of a listed sub-technique,
    is kept: it names the same behaviour at another level of detail.
    """
    allowed_set: Set[str] = {str(a).strip().upper() for a in allowed}
    families = {_family(a) for a in allowed_set}
    names = technique_names()
    kept: List[str] = []
    dropped: List[str] = []
    for raw in ids if isinstance(ids, list) else []:
        tech_id = str(raw).strip().upper()
        leading = _LEADING_ID.match(tech_id)
        if leading:
            tech_id = leading.group(1)
        # "T1557.000" is not a sub-technique: the reviewer means the technique itself.
        if tech_id.endswith(".000"):
            tech_id = tech_id[:-4]
        if tech_id in kept:
            continue
        if tech_id in names and (tech_id in allowed_set or _family(tech_id) in families):
            kept.append(tech_id)
        else:
            dropped.append(tech_id)
    return kept, dropped
