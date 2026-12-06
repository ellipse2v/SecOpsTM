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

"""Choke points: which few fixes cut the most GDAF attack paths.

A ranked list of 40 scenarios is hard to act on. What a defender wants is "these
three changes break most of the routes to your objectives". Two views:

- **Greedy fix list**: the nodes and dataflows used by the most scenarios, chosen
  one after the other so each pick adds the most newly-cut scenarios (set cover).
- **Minimum cut per objective**: the smallest set of intermediate nodes whose
  removal disconnects every entry point from the objective's targets, on the union
  of that objective's scenario routes (max-flow / min-cut, Menger's theorem).

Entry points and targets are never proposed: the attacker's starting point is not
ours to remove and the target is what we protect.

Same deliverable as attack-graph tools built on "choke points" (XM Cyber,
Microsoft Security Exposure Management) and as the minimal-cut analyses of
logic-based attack graphs (Sheyner et al., IEEE S&P 2002; Ou et al., MulVAL, 2005).
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any, Dict, Iterable, List, Set, Tuple

_INF = 10 ** 9


def _route(scenario: Any) -> Tuple[List[str], List[str]]:
    """(intermediate nodes, dataflows) a scenario goes through."""
    hops = list(getattr(scenario, "hops", []) or [])
    nodes = [h.asset_name for h in hops[:-1]]  # last hop is the target
    flows = [h.dataflow_name for h in hops if getattr(h, "dataflow_name", "")]
    return nodes, flows


def greedy_fixes(scenarios: List[Any], k: int = 3) -> List[Dict[str, Any]]:
    """Up to ``k`` nodes or dataflows that together cut the most scenarios."""
    covers: Dict[Tuple[str, str], Set[int]] = defaultdict(set)
    for i, s in enumerate(scenarios):
        nodes, flows = _route(s)
        for n in nodes:
            covers[("node", n)].add(i)
        for f in flows:
            if f.startswith("internal:"):
                continue
            covers[("dataflow", f)].add(i)
    total = len(scenarios)
    cut: Set[int] = set()
    out: List[Dict[str, Any]] = []
    for _ in range(k):
        best = max(
            covers.items(),
            key=lambda kv: (len(kv[1] - cut), kv[0][0] == "node", kv[0][1]),
            default=None,
        )
        if best is None or not (best[1] - cut):
            break
        (kind, name), hit = best
        cut |= hit
        out.append({
            "kind": kind,
            "name": name,
            "scenarios": len(hit),
            "cumulative_cut_share": round(len(cut) / total, 3) if total else 0.0,
        })
    # "new": scenarios this pick cuts that earlier picks did not
    seen: Set[int] = set()
    for item in out:
        hit = covers[(item["kind"], item["name"])]
        item["new"] = len(hit - seen)
        seen |= hit
    return out


def _max_flow_min_cut(edges: Iterable[Tuple[str, str, int]], s: str, t: str) -> Tuple[int, Set[str]]:
    """Edmonds–Karp. Returns (flow value, nodes reachable from s in the residual)."""
    cap: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for u, v, c in edges:
        cap[u][v] += c
        cap[v][u] += 0
    flow = 0
    while True:
        parent = {s: None}
        q = deque([s])
        while q and t not in parent:
            u = q.popleft()
            for v, c in cap[u].items():
                if c > 0 and v not in parent:
                    parent[v] = u
                    q.append(v)
        if t not in parent:
            break
        # bottleneck
        v, b = t, _INF
        while parent[v] is not None:
            b = min(b, cap[parent[v]][v])
            v = parent[v]
        v = t
        while parent[v] is not None:
            u = parent[v]
            cap[u][v] -= b
            cap[v][u] += b
            v = u
        flow += b
        if flow >= _INF:
            break
    return flow, set(parent)


def min_node_cut(scenarios: List[Any]) -> List[str]:
    """Smallest set of intermediate nodes that disconnects entries from targets.

    Built on the union of the scenarios' routes. Each node v becomes v_in → v_out
    with capacity 1 (entries and targets: infinite), route edges get infinite
    capacity, so the min cut is made of nodes only.
    """
    entries, targets, inner = set(), set(), set()
    edges: List[Tuple[str, str, int]] = []
    for s in scenarios:
        hops = list(getattr(s, "hops", []) or [])
        if not hops:
            continue
        route = [s.entry_point] + [h.asset_name for h in hops]
        entries.add(route[0])
        targets.add(route[-1])
        inner.update(route[1:-1])
        for a, b in zip(route, route[1:]):
            edges.append((f"{a}#out", f"{b}#in", _INF))
    inner -= entries | targets
    for n in entries | targets | inner:
        edges.append((f"{n}#in", f"{n}#out", 1 if n in inner else _INF))
    for e in entries:
        edges.append(("__S__", f"{e}#in", _INF))
    for t in targets:
        edges.append((f"{t}#out", "__T__", _INF))
    value, reach = _max_flow_min_cut(edges, "__S__", "__T__")
    if value >= _INF:  # an entry is directly a target's neighbour with no inner node
        return []
    return sorted(n for n in inner if f"{n}#in" in reach and f"{n}#out" not in reach)


def analyze(scenarios: List[Any], k: int = 3) -> Dict[str, Any]:
    """Choke point summary for the report and JSON export."""
    scenarios = [s for s in scenarios or [] if getattr(s, "hops", None)]
    by_objective: Dict[str, List[Any]] = defaultdict(list)
    for s in scenarios:
        by_objective[getattr(s, "objective_name", "") or "?"].append(s)
    per_objective = []
    for name, group in sorted(by_objective.items()):
        cut = min_node_cut(group)
        per_objective.append({
            "objective": name,
            "scenarios": len(group),
            "min_cut": cut,
            "direct_routes": sum(1 for s in group if len(s.hops) == 1),
        })
    node_use: Dict[str, int] = defaultdict(int)
    for s in scenarios:
        for n in set(_route(s)[0]):
            node_use[n] += 1
    return {
        "scenarios": len(scenarios),
        "fixes": greedy_fixes(scenarios, k),
        "per_objective": per_objective,
        "most_traversed": sorted(node_use.items(), key=lambda kv: (-kv[1], kv[0]))[:5],
    }
