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

"""System-level LLM review: what does this design allow that the rules do not cover?

Rules know component types; they cannot know that a game score can be forged or that a
chatbot's knowledge base can be poisoned. So the LLM sees the whole architecture and the
rule threats, and is asked only for what is missing. Three controls follow:

1. the code drops threats on unknown components, with an invalid category, or citing an
   invented identifier;
2. a second LLM call rejects what is covered or useless and ranks the rest; the best are kept;
3. ATT&CK IDs are picked by the reviewer from the component's closed candidate list.

This replaces one call per batch of components, which produced generic threats: the model
never saw what the system is for.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Sequence

from threat_analysis.ai_engine.prompt_loader import get as _get_prompt
from threat_analysis.core.ai_threat_grounding import STRIDE_CATEGORIES, cites_cve, contains_placeholder
from threat_analysis.core.attack_candidates import filter_attack_ids

logger = logging.getLogger(__name__)

MIN_USEFUL = 2
# Asked of the LLM, so that the reviewer has something to choose from: at least this many,
# and always more than the threats a model may keep.
PROPOSALS = 8


# What the reviewer may write when a proposal has no flaw.
_NO_FLAW = {"none", "no", "false", "null", ""}


def _names_a_third_party(threat: Dict[str, Any]) -> bool:
    text = f"{threat.get('title', '')} {threat.get('description', '')}".lower()
    return any(word in text for word in ("supplier", "vendor", "third-party", "third party", "contractor"))


def _no_adversary(threat: Dict[str, Any]) -> bool:
    return str(threat.get("adversary", "")).strip().lower() in ("false", "no", "none")


def _first_sentence(text: Any) -> str:
    return str(text or "").split(". ")[0]


def _proposals(limit: int) -> int:
    return max(PROPOSALS, limit + 3)
# A second round, always asked, with its own prompt (system_review.propose_wider) and places
# of its own: the first round fills every place with network attacks.
# Places of the wider round when the first one kept threats; all places when it kept none.
WIDER_PLACES = 4
# The propose rules forbid starting from a compromised component; the reviewer misses it.
# A compromised supplier is a valid start (a third party); a compromised component is not.
_COMPROMISED_START = re.compile(
    r"\b(?:from|on|via|through|using|controls?|controlling) (?:an? |the )?(?:already )?compromised\b"
    r"|\balready[- ]compromised\b|\bhaving compromised\b|\bafter compromising\b",
    re.IGNORECASE)
# "an attacker who compromises the A-SMGCS-Server", "if Technical-Supervision is compromised":
# a compromised start only when what is compromised is a component of the model.
_COMPROMISES_NAMED = re.compile(
    r"\bwho (?:has |had |first )?compromi(?:ses|sed) (?P<a>[^,;.()]{1,60})"
    r"|\b(?:if|once|when|after) (?P<b>[^,;.()]{1,60}?) (?:is|was|has been|gets|becomes) compromised\b",
    re.IGNORECASE)


def _starts_from_compromised(threat: Dict[str, Any], components: Dict[str, Dict[str, Any]]) -> bool:
    if _names_a_third_party(threat):
        return False
    text = f"{threat.get('title', '')}. {_first_sentence(threat.get('description'))}"
    if _COMPROMISED_START.search(text):
        return True
    for match in _COMPROMISES_NAMED.finditer(text):
        # The component must be what is compromised: right after the verb, or right before "is".
        target = re.sub(r"^(?:the|an?|its) ", "", (match.group("a") or match.group("b")).lower().strip())
        if match.group("a") is not None:
            hit = any(re.match(rf"{re.escape(name)}(?![\w-])", target) for name in components)
        else:
            hit = target in components
        if hit:
            return True
    return False


def describe_architecture(name: str, context: Dict[str, Any], components: Sequence[Dict[str, Any]]) -> str:
    """The declared facts of the model, and nothing else."""
    lines = [f"System: {name}", f"Description: {context.get('system_description') or 'none'}"]
    for label, key in (("Sector", "sector"), ("Goals to protect", "business_goals_to_protect"),
                       ("Threat actors", "threat_actor_profiles")):
        if context.get(key):
            lines.append(f"{label}: {context[key]}")
    lines.append("\nComponents:")
    for c in components:
        facts = [str(c["type"]), f"in {c['trust_boundary']}"]
        if c.get("is_public"):
            facts.append("internet-facing")
        for key, empty in (("description", ""), ("technology_tags", "N/A"), ("extra_properties", "None"),
                           ("security_controls", "None declared in the model"),
                           ("cia_triad", "Not specified"), ("business_value", "Not specified")):
            if c.get(key) and c[key] != empty:
                facts.append(str(c[key]))
        lines.append(f"- {c['name']}: " + "; ".join(facts))
    lines.append("\nDataflows:")
    flows = [f.strip() for c in components for key in ("inbound_flows", "outbound_flows")
             for f in str(c.get(key) or "").splitlines() if f.strip() not in ("", "None")]
    lines.extend(dict.fromkeys(flows))
    return "\n".join(lines)


# The judge counts the same event reported at another level as covered, whatever the component.
ELSEWHERE_HEADER = "Already reported at other levels of the same project (model | component | category | title):"


def describe_known(rule_threats: Sequence[Dict[str, Any]]) -> str:
    lines = sorted({
        f"- {t['component']} | {t['stride_category']} | {str(t['description'])[:150]}" for t in rule_threats
    })
    return "\n".join(lines) or "- none"


def _items(raw: Any) -> List[Dict[str, Any]]:
    if isinstance(raw, dict):
        raw = next((v for v in raw.values() if isinstance(v, list)), [])
    return [i for i in raw if isinstance(i, dict)] if isinstance(raw, list) else []


def check_proposals(raw: Any, components: Dict[str, Dict[str, Any]], limit: int) -> List[Dict[str, Any]]:
    """Keeps the well-formed threats on a component of the model (``components``: lower name → details)."""
    kept = []
    for threat in _items(raw):
        details = components.get(str(threat.get("component", "")).strip().lower())
        if details is None or threat.get("category") not in STRIDE_CATEGORIES or not threat.get("title"):
            logger.info("AI review: dropped '%s' — unknown component or category (component=%r, category=%r)",
                        threat.get("title"), threat.get("component"), threat.get("category"))
        elif _starts_from_compromised(threat, components):
            logger.info("AI review: dropped '%s' — it starts from a compromised component", threat.get("title"))
        elif contains_placeholder(threat) or cites_cve(threat):
            logger.info("AI review: dropped '%s' — it cites an invented identifier", threat.get("title"))
        else:
            kept.append({**threat, "component": details["name"]})
    return kept[:limit]


def apply_verdicts(
    raw: Any, threats: Sequence[Dict[str, Any]], components: Dict[str, Dict[str, Any]], limit: int,
) -> List[Dict[str, Any]]:
    """The best threats in the reviewer's order, among those it finds useful and new."""
    kept: List[Dict[str, Any]] = []
    left = {str(n): t for n, t in enumerate(threats)}
    for verdict in _items(raw):
        threat = left.pop(str(verdict.get("n")), None)
        if threat is None:
            continue
        try:
            useful = int(verdict.get("useful", 0))
        except (TypeError, ValueError):
            useful = 0
        flawed = str(verdict.get("flaw") or "none").strip().lower() not in _NO_FLAW
        if useful < MIN_USEFUL or verdict.get("covered") is not False or flawed or len(kept) >= limit:
            logger.info("AI review: '%s' not kept by the reviewer %s", threat["title"], verdict)
            continue
        allowed = components[threat["component"].lower()].get("attack_candidate_ids", [])
        attack_ids, _ = filter_attack_ids(verdict.get("attack_ids"), allowed)
        kept.append({**threat, "attack_ids": attack_ids[:2], "capec_ids": [],
                     "confidence": 0.9 if useful > MIN_USEFUL else 0.8})
    return kept


async def _ask(provider: Any, prompt: str, system_prompt: str, temperature: Any = None) -> Any:
    """One JSON call, sent again once: the whole review depends on this single answer."""
    for _ in range(2):
        raw = await provider.generate_json(prompt, system_prompt, temperature=temperature, review=True)
        if raw:
            return raw
    return {}


async def _review_round(
    provider: Any, architecture: str, known: str, references: str, by_name: Dict[str, Dict[str, Any]],
    limit: int, prompt: str = "propose",
) -> tuple:
    """One proposal call and one judgement: (threats kept, proposals judged)."""
    raw = await _ask(
        provider, _get_prompt("system_review", prompt, architecture=architecture, known=known,
                              references=references, limit=str(_proposals(limit))),
        _get_prompt("system_review", "propose_system"),
    )
    if not raw:
        return [], None
    proposals = check_proposals(raw, by_name, _proposals(limit))
    if not proposals:
        logger.warning("AI review: no usable threat in the LLM answer")
        return [], []
    listing = "\n".join(
        json.dumps({"n": n, **{k: t.get(k) for k in ("component", "category", "title", "description")},
                    "candidates": by_name[t["component"].lower()].get("attack_candidates", "")},
                   ensure_ascii=False)
        for n, t in enumerate(proposals)
    )
    raw = await _ask(
        provider, _get_prompt("system_review", "judge", architecture=architecture, known=known, proposals=listing),
        _get_prompt("system_review", "judge_system"), temperature=0.0,
    )
    if not _items(raw):
        logger.warning("AI review: the reviewer did not answer, %d threat(s) left out", len(proposals))
    kept = apply_verdicts(raw, proposals, by_name, limit)
    logger.info("AI review: %d threat(s) proposed, %d kept", len(proposals), len(kept))
    return kept, proposals


async def review_system(
    provider: Any, name: str, context: Dict[str, Any], components: Sequence[Dict[str, Any]],
    rule_threats: Sequence[Dict[str, Any]], limit: int = 5, references: str = "- none",
    elsewhere: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    """Threats the rules miss, proposed by one LLM call and filtered by a second one.

    A second, wider round follows (physical, environmental, suppliers, people), with
    WIDER_PLACES places of its own, or every place when the first round kept nothing.
    ``elsewhere`` lists what the review already reported at other levels of the same
    project ("- model | component | category | title"): the same event is not reported twice.
    """
    by_name = {str(c["name"]).lower(): c for c in components}
    architecture, known = describe_architecture(name, context, components), describe_known(rule_threats)
    if elsewhere:
        known += f"\n\n{ELSEWHERE_HEADER}\n" + "\n".join(elsewhere)
    kept, proposals = await _review_round(provider, architecture, known, references, by_name, limit)
    if proposals is None:
        return kept
    # What the first round proposed counts as known: the wider round must not repeat it.
    first = "\n".join(f"- {t['component']} | {t['category']} | {t['title']}" for t in proposals)
    places = WIDER_PLACES if kept else limit
    logger.info("AI review: wider round, %d place(s)", places)
    wider, _ = await _review_round(provider, architecture, "\n".join(filter(None, (known, first))),
                                   references, by_name, places, prompt="propose_wider")
    # A failure or an accident has no attacker, so no ATT&CK technique (a cut fibre is not T1498).
    wider = [{**t, "attack_ids": []} if _no_adversary(t) else t for t in wider]
    return kept + wider
