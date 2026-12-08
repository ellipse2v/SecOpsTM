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

"""Picks the reference cards that fit a system, for the prompt of the system review.

The cards (external_data/threat_knowledge.json: ATLAS, CWE, CAPEC, EMB3D, OWASP API,
LINDDUN) are matched to each component with the local embedding model. On 30 ACSE-Eval
scenarios, adding them raised the share of LLM threats that match an expert's.
Any failure (no model, remote embedding provider) means no cards, never an error.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Sequence

logger = logging.getLogger(__name__)

CARDS_PATH = Path(__file__).resolve().parents[1] / "external_data" / "threat_knowledge.json"
PER_COMPONENT = 3
MAX_CARDS = 25


def select_cards(system: str, components: Sequence[Dict[str, Any]], embeddings: Any) -> List[Dict[str, str]]:
    """The cards closest to the components, best first."""
    import numpy as np

    cards = json.loads(CARDS_PATH.read_text(encoding="utf-8"))
    queries = [f"Attack on {c['name']} ({c['type']}) in {system}" for c in components]
    queries.append(f"Abuse of {system}")

    def _unit(texts: List[str]) -> Any:
        vectors = np.asarray(embeddings.embed_documents(texts), dtype=float)
        return vectors / np.maximum(np.linalg.norm(vectors, axis=1, keepdims=True), 1e-12)

    best: Dict[int, float] = {}
    for row in _unit(queries) @ _unit([f"{c['name']}: {c['text']}" for c in cards]).T:
        for i in np.argsort(-row)[:PER_COMPONENT]:
            best[int(i)] = max(best.get(int(i), -1.0), float(row[i]))
    return [cards[i] for i in sorted(best, key=lambda i: -best[i])[:MAX_CARDS]]


def reference_section(system: str, components: Sequence[Dict[str, Any]], ai_config: Dict[str, Any]) -> str:
    """The cards as prompt lines, or "- none"."""
    if (ai_config.get("embedding") or {}).get("provider", "huggingface") != "huggingface":
        logger.info("AI review: reference cards need the local embedding model, skipped")
        return "- none"
    try:
        from threat_analysis.ai_engine.embedding_factory import get_embeddings
        cards = select_cards(system, components, get_embeddings(ai_config))
    except Exception as exc:
        logger.warning("AI review: reference cards unavailable (non-fatal): %s", exc)
        return "- none"
    logger.info("AI review: %d reference card(s) added to the prompt", len(cards))
    return "\n".join(f"- {c['name']}" + (f": {c['text']}" if c["text"] else "") for c in cards)
