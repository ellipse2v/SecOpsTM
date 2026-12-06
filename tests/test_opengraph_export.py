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

"""BloodHound OpenGraph export of the GDAF graph and attack paths."""

import json
from types import SimpleNamespace as NS

from threat_analysis.generation.opengraph_export import build_opengraph, write_opengraph


def _graph():
    def edge(t, name):
        return {"target": t, "dataflow_name": name, "protocol": "https",
                "is_encrypted": True, "is_authenticated": False}
    return {
        "Internet User": {"kind": "actor", "type": "actor", "edges": [edge("Web: Front", "u->web")]},
        "Web: Front": {"kind": "server", "type": "web_server", "internet_facing": True,
                       "confidentiality": "high", "kev_cves": ["CVE-2021-44228"],
                       "services": {"https"}, "edges": [edge("DB", "web->db"), edge("App", "web->app")]},
        "App": {"kind": "server", "type": "app_server", "edges": [edge("DB", "app->db")]},
        "DB": {"kind": "server", "type": "database", "edges": []},
    }


def _hop(name, flow, *tids, p=0.5):
    return NS(asset_name=name, dataflow_name=flow, enablers=[],
              techniques=[NS(id=t) for t in tids], success_probability=p)


def _sc(sid, *hops, score=5.0):
    return NS(scenario_id=sid, actor_id="ext", actor_name="External attacker",
              actor_sophistication="medium", objective_id="exfil",
              objective_name="Data exfiltration", objective_business_impact="high",
              entry_point="Internet User", hops=list(hops), path_score=score)


def _payload():
    scs = [_sc("S1", _hop("Web: Front", "u->web", "T1190", p=0.7), _hop("DB", "web->db", "T1005"), score=7.0),
           _sc("S2", _hop("Web: Front", "u->web", "T1133", p=0.4), _hop("App", "web->app", "T1078"),
               _hop("DB", "app->db", "T1005"), score=4.0)]
    chokes = {"fixes": [{"kind": "node", "name": "Web: Front"}, {"kind": "dataflow", "name": "web->db"}]}
    return build_opengraph(_graph(), scs, chokes, model_name="Demo")


def test_payload_follows_opengraph_rules():
    data = _payload()
    assert data["metadata"]["source_kind"] == "SecOpsTM"
    ids = {n["id"] for n in data["graph"]["nodes"]}
    for n in data["graph"]["nodes"]:
        assert ":" not in n["id"] and 1 <= len(n["kinds"]) <= 3
        for v in n["properties"].values():
            assert isinstance(v, (str, int, float, bool, list))
            if isinstance(v, list):
                assert len({type(x) for x in v}) <= 1
    for e in data["graph"]["edges"]:
        assert e["start"]["value"] in ids and e["end"]["value"] in ids
        assert e["start"]["match_by"] == "id"
        assert all(not isinstance(v, dict) for v in e["properties"].values())


def test_attack_steps_are_aggregated_over_scenarios():
    edges = _payload()["graph"]["edges"]
    step = next(e for e in edges if e["kind"] == "STMAttackStep"
                and e["start"]["value"] == "stm-actor-internet-user"
                and e["end"]["value"] == "stm-server-web-front")
    p = step["properties"]
    assert p["scenarios"] == 2 and p["scenario_ids"] == ["S1", "S2"]
    assert p["techniques"] == ["T1190", "T1133"]
    assert p["success_probability"] == 0.7 and p["max_risk_score"] == 7.0
    reach = [e for e in edges if e["kind"] == "STMReachesObjective"]
    assert len(reach) == 1 and reach[0]["properties"]["scenarios"] == 2
    assert sum(e["kind"] == "STMDataflow" for e in edges) == 4


def test_choke_points_and_kev_are_flagged_on_nodes(tmp_path):
    nodes = {n["id"]: n for n in _payload()["graph"]["nodes"]}
    web = nodes["stm-server-web-front"]["properties"]
    assert web["choke_point"] is True and web["kev_cves"] == ["CVE-2021-44228"]
    assert nodes["stm-server-db"]["properties"]["choke_point"] is False
    assert nodes["stm-threat-actor-ext"]["kinds"] == ["STMThreatActor"]
    out = write_opengraph(tmp_path / "gdaf" / "opengraph.json", _payload())
    assert json.loads(out.read_text(encoding="utf-8"))["graph"]["nodes"]


def test_empty_scenarios_still_export_the_model_graph():
    data = build_opengraph(_graph(), [], None)
    assert len(data["graph"]["nodes"]) == 4
    assert all(e["kind"] == "STMDataflow" for e in data["graph"]["edges"])
