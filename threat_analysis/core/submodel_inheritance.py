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
# inherited_from/relayed: set again on the new flow; *_component: names inside the parent's sub-model.
_SKIPPED_FLOW_PROPS = {
    "from", "to", "data", "name", "inherited_from", "relayed", "to_component", "from_component",
}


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


def inner_component(flow: Any, end: str) -> str:
    """Sub-model component that a parent dataflow reaches (end="to") or leaves from (end="from").

    A dataflow whose ``to`` (or ``from``) is a ``submodel=`` server can say which component
    of the sub-model it actually reaches with ``to_component=`` (or ``from_component=``):
    an ADS-B broadcast enters the ground segment at the ADS-B station, not at every
    entry component. Empty when not declared.

    A path ``"Core-Network-Cabinet/Terminal-Wireless-LAN-Unit"`` goes down several
    levels: this returns its first part, and the flow inherited by the sub-model
    carries the rest (see ``inner_component_rest``).
    """
    value = getattr(flow, f"{end}_component", None)
    return str(value).split("/")[0].strip() if value else ""


def inner_component_rest(flow: Any, end: str) -> str:
    """What follows the first part of a ``to_component=`` / ``from_component=`` path."""
    value = getattr(flow, f"{end}_component", None)
    parts = [p.strip() for p in str(value).split("/")] if value else []
    return "/".join(p for p in parts[1:] if p)


def _server_named(threat_model: Any, name: str) -> str:
    """The sub-model server called ``name`` (any case), or "" when there is none."""
    wanted = name.strip().lower()
    for server in getattr(threat_model, "servers", []):
        server_name = _name(server)
        if server_name and server_name.lower() == wanted:
            return server_name
    return ""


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


def _flow_index(threat_model: Any) -> Dict[str, List[Tuple[str, Any, bool]]]:
    """Adjacency list: element name (lower case) -> [(next element name, flow, reversed)].

    ``reversed`` marks the way back along a bidirectional flow.
    """
    adj: Dict[str, List[Tuple[str, Any, bool]]] = {}
    for df in getattr(threat_model, "dataflows", []):
        src, snk = _name(getattr(df, "source", None)), _name(getattr(df, "sink", None))
        if not src or not snk:
            continue
        adj.setdefault(src.lower(), []).append((snk, df, False))
        if _is_true(getattr(df, "bidirectional", False)):
            adj.setdefault(snk.lower(), []).append((src, df, True))
    return adj


def internal_reach(threat_model: Any) -> Dict[str, set]:
    """For each server of a model: the servers its data can reach through the model's
    own dataflows (itself included). Used to tell whether data that enters a
    sub-model at one component can leave it at another."""
    adj: Dict[str, set] = {}
    for df in getattr(threat_model, "dataflows", []):
        if getattr(df, "inherited_from", None):
            continue
        src, snk = _name(getattr(df, "source", None)).lower(), _name(getattr(df, "sink", None)).lower()
        adj.setdefault(src, set()).add(snk)
        if _is_true(getattr(df, "bidirectional", False)):
            adj.setdefault(snk, set()).add(src)
    reach: Dict[str, set] = {}
    for server in getattr(threat_model, "servers", []):
        start = _name(server).lower()
        seen, todo = {start}, [start]
        while todo:
            for nxt in adj.get(todo.pop(), ()):
                if nxt not in seen:
                    seen.add(nxt)
                    todo.append(nxt)
        reach[start] = seen
    return reach


def _flow_end_component(flow: Any, reversed_: bool, side: str) -> str:
    """Component of a sub-model a flow reaches (side="arrive") or leaves from (side="leave")."""
    end = {("arrive", False): "to", ("arrive", True): "from",
           ("leave", False): "from", ("leave", True): "to"}[(side, reversed_)]
    return inner_component(flow, end).lower()


def actors_reaching(
    parent_tm: Any,
    server_name: str,
    inner_reach: Optional[Dict[str, Dict[str, set]]] = None,
) -> List[Dict[str, Any]]:
    """Parent actors that can send data to ``server_name``, with how they get there.

    Each result holds the actor's props, the path of element names from the
    actor to the server, and the flow that arrives at the server on that path.
    The shortest path is kept for each actor.

    ``inner_reach`` maps a ``submodel=`` server of the parent (lower case) to the
    ``internal_reach`` of its sub-model. A path may then cross that server only when
    the component its data enters by (``to_component=``) can reach the component the
    next flow leaves from (``from_component=``): a passenger's Wi-Fi traffic reaches
    the aircraft's entertainment system, not the transponder that answers the radar.
    """
    target = server_name.lower()
    adj = _flow_index(parent_tm)
    inner_reach = inner_reach or {}
    results = []
    actor_names = {_name(a).lower() for a in getattr(parent_tm, "actors", [])}
    for actor in getattr(parent_tm, "actors", []):
        start = _name(actor)
        if not start or start.lower() == target:
            continue
        # Breadth-first search; never walks through another actor. A node is visited
        # once per component it is entered by (a sub-model box can be entered twice).
        queue = deque([(start, [start], "")])
        seen = {(start.lower(), "")}
        found = None
        while queue and found is None:
            node, path, entered_at = queue.popleft()
            reach = inner_reach.get(node.lower())
            for nxt, flow, reversed_ in adj.get(node.lower(), []):
                leaves_from = _flow_end_component(flow, reversed_, "leave")
                if reach is not None and entered_at and leaves_from:
                    if leaves_from not in reach.get(entered_at, {entered_at}):
                        continue  # the data does not get from there to here inside the box
                key = nxt.lower()
                if key == target:
                    found = (path + [nxt], flow)
                    break
                arrives_at = _flow_end_component(flow, reversed_, "arrive")
                if (key, arrives_at) in seen or key in actor_names:
                    continue
                seen.add((key, arrives_at))
                queue.append((nxt, path + [nxt], arrives_at))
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
    inner_reach: Optional[Dict[str, Dict[str, set]]] = None,
) -> List[str]:
    """Add to ``sub_tm`` the parent actors that reach ``server_name``.

    Must run before ``sub_tm.process_threats()`` and, like model creation,
    under ``pytm_build_lock`` (pytm elements register in a shared registry).
    ``inner_reach``: see ``actors_reaching``. Returns the names of the actors added.
    """
    parent_label = parent_label or _name(getattr(parent_tm, "tm", None)) or "parent model"
    entries = entry_components(sub_tm)
    if not entries:
        return []
    local_names = {k.lower() for k in sub_tm._elements_by_name}
    added: List[str] = []
    for item in actors_reaching(parent_tm, server_name, inner_reach):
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
        # The flow that arrives at the parent server may name the component it reaches:
        # the actor then enters there only, not at every entry component.
        named = inner_component(last_flow, "to")
        targets = entries
        if named:
            inner = _server_named(sub_tm, named)
            if inner:
                targets = [inner]
            else:
                logger.warning(
                    "Dataflow '%s' names to_component='%s', which sub-model %s does not declare: "
                    "the actor is connected to the entry components instead.",
                    _name(last_flow), named, _name(sub_tm.tm),
                )
        rest = inner_component_rest(last_flow, "to") if named else ""
        if rest:
            # The path goes further down: the inherited flow names the next level.
            flow_props["to_component"] = rest
        for entry in targets:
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


# Impact levels a submodel= box can pass to its components.
_CIA_KEYS = ("confidentiality", "integrity", "availability")


def inherit_box_attributes(
    sub_tm: Any,
    box_props: Dict[str, Any],
    box_multiplier: Optional[float] = None,
) -> List[str]:
    """Give the components of a sub-model the impact levels its box declares.

    A ``submodel=`` server such as ``DatabaseCluster: confidentiality=critical`` says
    how much the whole sub-system matters. A component inside that declares none of
    confidentiality / integrity / availability takes the box's values; one that
    declares any of them keeps its own (the author chose them). The box's severity
    multiplier applies the same way to components without their own multiplier.

    Must run before ``sub_tm.process_threats()``. Returns the names of the
    components that received something.
    """
    cia = {k: box_props[k] for k in _CIA_KEYS if box_props.get(k) not in (None, "")}
    own_multipliers = {str(k).lower() for k in (getattr(sub_tm, "severity_multipliers", {}) or {})}
    changed: List[str] = []
    for server in getattr(sub_tm, "servers", []):
        if not isinstance(server, dict) or not server.get("name"):
            continue
        name = server["name"]
        got = []
        if cia and not any(server.get(k) not in (None, "") for k in _CIA_KEYS):
            server.update(cia)
            server["inherited_impact_from"] = _name(box_props)
            got.append("impact")
        if box_multiplier and name.lower() not in own_multipliers:
            sub_tm.add_severity_multiplier(name, float(box_multiplier))
            got.append("multiplier")
        if got:
            changed.append(name)
    if changed:
        logger.info(
            "Sub-model %s: %d component(s) take the impact levels of box '%s': %s",
            _name(getattr(sub_tm, "tm", None)), len(changed), _name(box_props), ", ".join(changed),
        )
    return changed
