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

"""How often real intrusions combine two ATT&CK techniques (MITRE CTID TIE data).

external_data/technique_cooccurrence.json is built by
tooling/build_technique_cooccurrence.py from the Technique Inference Engine
dataset: for technique families A and B, the lift of seeing both in the same CTI
report. GDAF adds a small bonus to a hop's candidate technique that co-occurs with
the techniques already on the path, so chains look like what attackers do rather
than independent per-asset picks.
"""

from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable

_PATH = Path(__file__).resolve().parent.parent / "external_data" / "technique_cooccurrence.json"


@lru_cache(maxsize=1)
def _table() -> Dict[str, Dict[str, float]]:
    try:
        return json.loads(_PATH.read_text(encoding="utf-8")).get("families", {})
    except (OSError, ValueError):
        return {}


def _fam(tech_id: str) -> str:
    return str(tech_id).split(".", 1)[0]


def lift(a: str, b: str) -> float:
    """Lift of families a and b in CTI reports; 1.0 (independent) when unknown."""
    fa, fb = _fam(a), _fam(b)
    if fa == fb:
        return 1.0
    t = _table()
    return float(t.get(fa, {}).get(fb) or t.get(fb, {}).get(fa) or 1.0)


def affinity(candidate: str, path_techniques: Iterable[str]) -> float:
    """0..1: how strongly ``candidate`` goes with the techniques already on the path.

    log2 of the best lift, capped at 8× (=1.0); 0 when nothing is known or the
    path is empty.
    """
    best = max((lift(candidate, t) for t in path_techniques if t), default=1.0)
    return min(math.log2(best), 3.0) / 3.0 if best > 1.0 else 0.0
