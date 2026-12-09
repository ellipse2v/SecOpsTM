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

"""Actors that a sub-model inherits from the models above it.

A server with ``submodel=`` stands for a whole sub-model. Each sub-model file
is parsed on its own, so without this module the actors of the parent model
(an Internet customer, an administrator, a contractor...) do not exist when the
sub-model's threats are computed: exposure rules stay silent and the LLM review
does not know who can reach the inner components.

``inherit_parent_actors`` copies into the sub-model every parent actor that can
reach the parent server through the parent's dataflows, directly or through
other components, and connects it to the sub-model's entry components:

- the actor keeps its trust level and its boundary (copied as
  ``"<boundary> (from <parent model>)"``);
- the new flow takes the attributes of the flow that actually arrives at the
  parent server (protocol, encryption, authentication, data), since that is
  what the inner component receives;
- an actor whose data reaches the parent server through other components is
  "relayed": its flow drops the relay's credentials and does not make the entry
  component internet-exposed;
- everything added carries ``inherited_from``. Threats on inherited elements
  themselves are dropped (the parent model already reports them): what changes
  is what the sub-model's own components are found exposed to, what the LLM
  review sees, and where GDAF enters the sub-model. GDAF ignores the inherited
  flows (it bridges models itself).

The parent model passed in already holds its own inherited actors, so actors
travel down any number of levels.
"""

import logging
from collections import deque
from typing import Any, Dict, List, Optional, Tuple

from pytm import Data

logger = logging.getLogger(__name__)

# Data attributes copied when a parent data object is recreated in the sub-model.
_DATA_ATTRS = (
    "description", "format", "classification", "isPII", "isCredentials",
    "credentialsLife", "isStored", "isDestEncryptedAtRest", "isSourceEncryptedAtRest",
)
# Dataflow properties handled separately (endpoints, data objects).
_SKIPPED_FLOW_PROPS = {"from", "to", "data", "name"}


def _name(obj: Any) -> str:
    if obj is None:
        return ""
    if isinstance(obj, dict):
        return obj.get("name", "") or ""
    return getattr(obj, "name", "") or str(obj)


def _is_true(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def entry_components(threat_model: Any) -> List[str]:
    """Servers of a model through which outside traffic enters it.

    Servers declared ``entry_point=True`` win. Otherwise: servers that no other
    server of the model sends to. Last resort: every server.
    """
    names = [_name(s) for s in getattr(threat_model, "servers", [])]
    names = [n for n in names if n]
    declared = [
        _name(s) for s in getattr(threat_model, "servers", [])
        if isinstance(s, dict) and _is_true(s.get("entry_point", False)) and _name(s)
    ]
    if declared:
        return declared
    server_set = set(names)
    internal_sinks = {
        _name(getattr(df, "sink", None))
        for df in getattr(threat_model, "dataflows", [])
        if _name(getattr(df, "source", None)) in server_set
    }
    roots = [n for n in names if n not in internal_sinks]
    return roots or names


def _flow_index(threat_model: Any) -> Dict[str, List[Tuple[str, Any]]]:
    """Adjacency list: element name (lower case) -> [(next element name, flow)]."""
    adj: Dict[str, List[Tuple[str, Any]]] = {}
    for df in getattr(threat_model, "dataflows", []):
        src, snk = _name(getattr(df, "source", None)), _name(getattr(df, "sink", None))
        if not src or not snk:
            continue
        adj.setdefault(src.lower(), []).append((snk, df))
        if _is_true(getattr(df, "bidirectional", False)):
            adj.setdefault(snk.lower(), []).append((src, df))
    return adj


def actors_reaching(parent_tm: Any, server_name: str) -> List[Dict[str, Any]]:
    """Parent actors that can send data to ``server_name``, with how they get there.

    Each result holds the actor's props, the path of element names from the
    actor to the server, and the flow that arrives at the server on that path.
    The shortest path is kept for each actor.
    """
    target = server_name.lower()
    adj = _flow_index(parent_tm)
    results = []
    actor_names = {_name(a).lower() for a in getattr(parent_tm, "actors", [])}
    for actor in getattr(parent_tm, "actors", []):
        start = _name(actor)
        if not start or start.lower() == target:
            continue
        # Breadth-first search; never walks through another actor.
        queue = deque([(start, [start], None)])
        seen = {start.lower()}
        found = None
        while queue and found is None:
            node, path, _last = queue.popleft()
            for nxt, flow in adj.get(node.lower(), []):
                key = nxt.lower()
                if key == target:
                    found = (path + [nxt], flow)
                    break
                if key in seen or key in actor_names:
                    continue
                seen.add(key)
                queue.append((nxt, path + [nxt], flow))
        if found:
            results.append({"actor": actor, "path": found[0], "last_flow": found[1]})
    return results


def _copy_boundary(sub_tm: Any, parent_tm: Any, boundary_obj: Any, parent_label: str) -> Optional[str]:
    """Recreate the actor's parent boundary in the sub-model; return its name."""
    if boundary_obj is None:
        return None
    info = None
    for binfo in getattr(parent_tm, "boundaries", {}).values():
        if binfo.get("boundary") is boundary_obj:
            info = binfo
            break
    if info is None:
        return None
    original = info.get("original_name") or _name(boundary_obj)
    if info.get("inherited_from"):
        # Already a copy made one level up: keep its name, don't stack suffixes.
        new_name = original
    else:
        new_name = f"{original} (from {parent_label})"
    if new_name.lower() in sub_tm.boundaries:
        return new_name
    props = {
        k: v for k, v in info.items()
        if k not in ("boundary", "color", "business_value", "original_name")
    }
    props["inherited_from"] = info.get("inherited_from") or parent_label
    sub_tm.add_boundary(
        new_name,
        color=info.get("color", "lightgray"),
        business_value=info.get("business_value"),
        **props,
    )
    return new_name


def _copy_data(sub_tm: Any, flow: Any) -> Optional[str]:
    """Make the flow's first data object available in the sub-model; return its name."""
    data = getattr(flow, "data", None)
    items = list(data) if data else []
    if not items:
        return None
    original = items[0]
    name = _name(original)
    if not name:
        return None
    if name.lower() not in sub_tm.data_objects:
        kwargs = {a: getattr(original, a) for a in _DATA_ATTRS if hasattr(original, a)}
        sub_tm.data_objects[name.lower()] = Data(name, **kwargs)
    return name


def inherit_parent_actors(
    sub_tm: Any,
    parent_tm: Any,
    server_name: str,
    parent_label: Optional[str] = None,
) -> List[str]:
    """Add to ``sub_tm`` the parent actors that reach ``server_name``.

    Must run before ``sub_tm.process_threats()`` and, like model creation,
    under ``pytm_build_lock`` (pytm elements register in a shared registry).
    Returns the names of the actors added.
    """
    parent_label = parent_label or _name(getattr(parent_tm, "tm", None)) or "parent model"
    entries = entry_components(sub_tm)
    if not entries:
        return []
    local_names = {k.lower() for k in sub_tm._elements_by_name}
    added: List[str] = []
    for item in actors_reaching(parent_tm, server_name):
        actor = item["actor"]
        actor_name = _name(actor)
        if actor_name.lower() in local_names:
            logger.info(
                "Sub-model %s already declares '%s': parent actor not inherited.",
                _name(sub_tm.tm), actor_name,
            )
            continue
        origin = actor.get("inherited_from") or parent_label
        path = item["path"]
        via = list(actor.get("inherited_via", [])) + path[1:-1] + [server_name]
        boundary_name = _copy_boundary(sub_tm, parent_tm, actor.get("boundary"), parent_label)
        props = {
            k: v for k, v in actor.items()
            if k not in ("name", "object", "boundary", "business_value",
                         "inherited_from", "inherited_via", "inherited_relayed")
        }
        actor_obj = sub_tm.add_actor(
            actor_name,
            boundary_name=boundary_name,
            business_value=actor.get("business_value"),
            inherited_from=origin,
            inherited_via=via,
            inherited_relayed=len(path) > 2 or bool(actor.get("inherited_relayed")),
            **props,
        )
        last_flow = item["last_flow"]
        flow_props = {
            k: getattr(last_flow, k)
            for k in getattr(last_flow, "declared_properties", frozenset())
            if k not in _SKIPPED_FLOW_PROPS and hasattr(last_flow, k)
        }
        flow_props["is_encrypted"] = bool(getattr(last_flow, "is_encrypted", False))
        flow_props["is_authenticated"] = bool(getattr(last_flow, "is_authenticated", False))
        relayed = len(path) > 2 or bool(actor.get("inherited_relayed"))
        if relayed:
            # Another component forwards the actor's data: the credentials on that
            # hop are the relay's, not the actor's, and the actor does not reach
            # the entry component over the network (no internet exposure).
            flow_props.pop("authentication", None)
            flow_props["relayed"] = True
        data_name = _copy_data(sub_tm, last_flow)
        if data_name:
            flow_props["data"] = data_name
        route = f"{actor_name} via {', '.join(via)}"
        for entry in entries:
            entry_obj = sub_tm._elements_by_name.get(entry.lower())
            if entry_obj is None:
                continue
            flow_name = f"{route} to {entry} (inherited from {origin})"
            sub_tm.add_dataflow(
                actor_obj, entry_obj, flow_name,
                inherited_from=origin,
                **flow_props,
            )
        added.append(actor_name)
    if added:
        logger.info(
            "Sub-model %s inherits %d actor(s) from %s: %s",
            _name(sub_tm.tm), len(added), parent_label, ", ".join(added),
        )
    return added
