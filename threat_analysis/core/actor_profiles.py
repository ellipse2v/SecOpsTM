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

"""Reusable threat actor profiles (config/threat_actor_profiles.yaml).

A ``threat_actors`` entry of a GDAF context can say ``profile: artex`` instead of
listing its techniques by hand. :func:`expand_actors` fills it from the profile;
keys written in the entry win. :func:`exposure` tells how much of a set of
attack paths runs on the profile's techniques.
"""

import copy
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

logger = logging.getLogger(__name__)

_PROFILES_PATH = Path(__file__).resolve().parent.parent / "config" / "threat_actor_profiles.yaml"


@lru_cache(maxsize=1)
def _load() -> Dict[str, Dict[str, Any]]:
    try:
        with open(_PROFILES_PATH, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as exc:
        logger.error("Threat actor profiles: cannot load %s: %s", _PROFILES_PATH, exc)
        return {}
    profiles = raw.get("profiles") or {}
    return {str(k).lower(): v for k, v in profiles.items() if isinstance(v, dict)}


def available() -> List[str]:
    """Names of the bundled profiles."""
    return sorted(_load())


def get(name: str) -> Optional[Dict[str, Any]]:
    """A copy of profile ``name`` (case-insensitive), or None."""
    profile = _load().get(str(name or "").strip().lower())
    return copy.deepcopy(profile) if profile else None


def expand_actors(actors: Iterable[Any], objective_ids: Iterable[str]) -> List[Any]:
    """Replace ``profile:`` references in a ``threat_actors`` list.

    The entry's own keys win over the profile. Without ``objectives`` the actor
    pursues every objective of the context. An unknown profile is dropped with a
    warning (an actor without techniques would look like ``known_ttps: []``,
    which means "every technique").
    """
    objective_ids = [str(o) for o in objective_ids or []]
    expanded: List[Any] = []
    for entry in actors or []:
        if not isinstance(entry, dict) or not entry.get("profile"):
            expanded.append(entry)
            continue
        profile = get(entry["profile"])
        if profile is None:
            logger.warning(
                "GDAF: unknown threat actor profile %r (bundled: %s), actor skipped",
                entry["profile"], ", ".join(available()) or "none",
            )
            continue
        actor = {k: v for k, v in profile.items()}
        actor.update({k: v for k, v in entry.items() if k != "profile"})
        actor["profile"] = str(entry["profile"]).strip().lower()
        if not actor.get("objectives"):
            actor["objectives"] = list(objective_ids)
        expanded.append(actor)
    return expanded


def _family(tid: str) -> str:
    return str(tid).split(".", 1)[0]


def exposure(scenarios: Iterable[Any], ttps: Iterable[str]) -> Dict[str, Any]:
    """How much of the attack paths runs on the techniques ``ttps``.

    A hop counts as exposed when its lead technique, or one of the enablers run
    before it, is in ``ttps`` (same ATT&CK family counts: T1021.001 is T1021).
    """
    wanted = {str(t) for t in ttps or []}
    families = {_family(t) for t in wanted}

    def _matches(tid: str) -> bool:
        return tid in wanted or _family(tid) in families

    hops_total = hops_exposed = 0
    used: Dict[str, int] = {}
    paths: List[Dict[str, Any]] = []
    for sc in scenarios or []:
        exposed_steps: List[str] = []
        for hop in getattr(sc, "hops", []) or []:
            hops_total += 1
            lead = hop.techniques[0].id if getattr(hop, "techniques", None) else ""
            steps = [t for t in list(getattr(hop, "enablers", []) or []) + ([lead] if lead else []) if t]
            hit = [t for t in steps if _matches(t)]
            if hit:
                hops_exposed += 1
                for t in hit:
                    used[t] = used.get(t, 0) + 1
                exposed_steps.append(f"{hop.asset_name}: {', '.join(hit)}")
        n_hops = len(getattr(sc, "hops", []) or [])
        paths.append({
            "scenario_id": getattr(sc, "scenario_id", ""),
            "actor_id": getattr(sc, "actor_id", ""),
            "objective": getattr(sc, "objective_name", ""),
            "entry_point": getattr(sc, "entry_point", ""),
            "target": getattr(sc, "target_asset", ""),
            "risk_level": getattr(sc, "risk_level", ""),
            "hops": n_hops,
            "exposed_hops": len(exposed_steps),
            "fully_exposed": n_hops > 0 and len(exposed_steps) == n_hops,
            "steps": exposed_steps,
        })
    return {
        "paths": paths,
        "hops_total": hops_total,
        "hops_exposed": hops_exposed,
        "fully_exposed_paths": sum(1 for p in paths if p["fully_exposed"]),
        "techniques_used": dict(sorted(used.items(), key=lambda kv: (-kv[1], kv[0]))),
    }
