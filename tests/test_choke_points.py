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

"""Choke points over GDAF scenarios."""

from types import SimpleNamespace as NS

from threat_analysis.core.choke_points import analyze, greedy_fixes, min_node_cut


def _sc(objective, entry, *nodes, flows=None):
    flows = flows or [f"{a}->{b}" for a, b in zip((entry,) + nodes, nodes)]
    hops = [NS(asset_name=n, dataflow_name=f) for n, f in zip(nodes, flows)]
    return NS(objective_name=objective, entry_point=entry, hops=hops)


def test_greedy_picks_the_shared_node_first_and_reports_cumulative_share():
    scs = [_sc("O", "A", "LB", "Web", "DB"), _sc("O", "A", "LB", "App", "DB"),
           _sc("O", "B", "VPN", "DB")]
    fixes = greedy_fixes(scs, k=3)
    assert fixes[0]["name"] == "LB" and fixes[0]["new"] == 2
    assert fixes[0]["cumulative_cut_share"] == round(2 / 3, 3)
    assert fixes[-1]["cumulative_cut_share"] == 1.0
    assert all(f["name"] not in ("A", "B", "DB") for f in fixes)  # never entry or target


def test_min_cut_finds_the_single_gate_between_two_branches():
    scs = [_sc("O", "A", "FW", "Web", "DB"), _sc("O", "A", "FW", "App", "DB")]
    assert min_node_cut(scs) == ["FW"]


def test_min_cut_needs_both_branches_when_there_is_no_gate():
    scs = [_sc("O", "A", "Web", "DB"), _sc("O", "A", "App", "DB")]
    assert min_node_cut(scs) == ["App", "Web"]


def test_direct_route_cannot_be_cut_and_is_reported():
    scs = [_sc("O", "A", "DB"), _sc("O", "A", "Web", "DB")]
    assert min_node_cut(scs) == []
    out = analyze(scs)
    assert out["per_objective"][0]["direct_routes"] == 1


def test_internal_wiring_flows_are_not_proposed():
    scs = [_sc("O", "A", "Sub", "DB", flows=["internal:P→Sub", "internal:Sub→DB"])]
    assert [f["kind"] for f in greedy_fixes(scs)] == ["node"]


def test_empty_input():
    assert analyze([]) == {"scenarios": 0, "fixes": [], "per_objective": [], "most_traversed": []}
