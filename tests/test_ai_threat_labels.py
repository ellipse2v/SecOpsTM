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

"""Few-shot examples and closed-list ATT&CK labelling of AI threats.

See threat_analysis/core/attack_candidates.py and threat_analysis/config/threat_examples.yaml
for the studies behind both changes.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, mock_open, patch

import pytest
import yaml

from threat_analysis.ai_engine.ai_runtime import run_stats
from threat_analysis.ai_engine.prompts import stride_prompts
from threat_analysis.core import attack_candidates as ac
from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper
from threat_analysis.core.attack_id_validator import AttackIdValidator
from threat_analysis.core.mitre_mapping_module import _STRIDE_TACTICS
from threat_analysis.server.ai_service import AIService

_TACTIC_NAMES = {  # kill-chain phase → tactic display name used by _STRIDE_TACTICS
    "initial-access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation", "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access", "discovery": "Discovery",
    "lateral-movement": "Lateral Movement", "collection": "Collection",
    "command-and-control": "Command And Control", "exfiltration": "Exfiltration",
    "impact": "Impact", "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
}


def _fits(tech_id: str, category: str) -> bool:
    tactics = {_TACTIC_NAMES.get(t, t) for t in ac.technique_tactics(tech_id)}
    return bool(tactics & _STRIDE_TACTICS[category])


# --- candidate list ---------------------------------------------------------

@pytest.mark.parametrize("asset_type,expected", [
    ("domain-controller", "T1003.006"),
    ("web_server", "T1190"),
    ("api-gateway", "T1528"),
    ("database", "T1213"),
])
def test_candidates_include_the_asset_type_key_techniques(asset_type, expected):
    assert expected in [tid for tid, _ in ac.candidate_techniques(asset_type)]


def test_actor_candidates_are_account_techniques():
    ids = [tid for tid, _ in ac.candidate_techniques("Actor (user)", is_actor=True)]
    assert "T1566" in ids and "T1078" in ids
    assert "T1190" not in ids


@pytest.mark.parametrize("asset_type,is_actor", [
    ("default", False), ("database", False), ("plc", False), ("user", True),
])
def test_candidates_offer_every_stride_category_a_valid_choice(asset_type, is_actor):
    ids = [tid for tid, _ in ac.candidate_techniques(asset_type, is_actor=is_actor)]
    assert len(ids) <= ac.MAX_CANDIDATES
    families = [tid.split(".")[0] for tid in ids]
    assert max(families.count(f) for f in families) <= 2
    for category in _STRIDE_TACTICS:
        assert any(_fits(tid, category) for tid in ids), category


def test_format_candidates_shows_tactics():
    text = ac.format_candidates([("T1190", "Exploit Public-Facing Application")])
    assert text == "- T1190 Exploit Public-Facing Application [initial-access]"


def test_filter_keeps_listed_ids_and_their_family():
    kept, dropped = ac.filter_attack_ids(
        ["T1190", "t1566.001", "T1003", "T9999", "T1059", "T1190"], ["T1190", "T1566", "T1003.006"]
    )
    assert kept == ["T1190", "T1566.001", "T1003"]
    assert dropped == ["T9999", "T1059"]
    assert ac.filter_attack_ids(None, ["T1190"]) == ([], [])


def test_filter_reads_the_id_of_a_candidate_line_copied_with_its_name():
    # The candidates are shown as "T1565 Data Manipulation [impact]"; the reviewer of the
    # control tower project answered with "T1565 Data Manipulation", and lost every ID.
    kept, dropped = ac.filter_attack_ids(
        ["T1565 Data Manipulation", "T1021.001 Remote Desktop Protocol", "Valid Accounts"],
        ["T1565", "T1021"],
    )
    assert kept == ["T1565", "T1021.001"]
    assert dropped == ["VALID ACCOUNTS"]


def test_filter_reads_a_dot_000_suffix_as_the_technique_itself():
    # Second control tower run: the reviewer wrote "T1557.000" and the threat lost its technique.
    assert ac.filter_attack_ids(["T1557.000", "T1565.000 Data Manipulation"], ["T1557", "T1565"]) == (
        ["T1557", "T1565"], [])


# --- reference examples -----------------------------------------------------

def _examples():
    with open(stride_prompts._EXAMPLES_PATH, encoding="utf-8") as fh:
        return yaml.safe_load(fh)["examples"]


def test_examples_use_known_types_and_valid_coherent_ids():
    types = set(AssetTechniqueMapper._load_asset_types()) | {"actor", "default"}
    names = ac.technique_names()
    capecs = AttackIdValidator._load_capec_index()
    for key, threats in _examples().items():
        assert key in types, key
        for t in threats:
            assert t["category"] in _STRIDE_TACTICS
            assert t["attack_ids"], t["title"]
            for tid in t["attack_ids"]:
                assert tid in names, tid
                assert _fits(tid, t["category"]), f"{tid} does not fit {t['category']}"
            for cid in t.get("capec_ids", []):
                assert cid in capecs, cid


def test_examples_section_falls_back_to_default_and_caps_types():
    text = stride_prompts.build_examples_section(["unknown-type"])
    assert "Example (default)" in text
    text = stride_prompts.build_examples_section(
        ["database", "web-server", "actor", "cicd", "database"]
    )
    assert text.count("Example (") == 3
    assert "Do not copy them" in text
    assert stride_prompts.build_examples_section([]) == ""


def _component(**extra):
    base = {"name": "Orders DB", "type": "database", "example_type": "database",
            "attack_candidates": "- T1190 Exploit Public-Facing Application [initial-access]"}
    base.update(extra)
    return base


def test_component_prompt_shows_candidates_and_examples():
    prompt = stride_prompts.build_component_prompt(_component(), {})
    assert "## Candidate ATT&CK Techniques" in prompt
    assert "- T1190 Exploit Public-Facing Application" in prompt
    assert "Example (database)" in prompt
    assert "attack_ids" in prompt
    assert "<<" not in prompt


def test_batch_prompt_shows_each_component_candidates():
    comps = [_component(), _component(name="Portal", example_type="web-server",
                                      attack_candidates="- T1505.003 Web Shell [persistence]")]
    prompt = stride_prompts.build_batch_prompt(comps, {})
    assert "- T1505.003 Web Shell" in prompt and "- T1190 Exploit" in prompt
    assert "Example (database)" in prompt and "Example (web-server)" in prompt
    assert "<<" not in prompt


# --- AI service: IDs outside the candidate list are dropped -----------------

_CONFIG = "ai_providers: {}\nrag:\n  enabled: false\n"


@pytest.fixture
def ai_service():
    with patch("os.path.exists", return_value=True):
        with patch("builtins.open", mock_open(read_data=_CONFIG)):
            return AIService(config_path="dummy_config.yaml")


def test_off_list_attack_ids_are_dropped(ai_service):
    class Element:
        def __init__(self):
            self.name = "Orders DB"
            self.description = ""
            self.threats = []

    server = Element()
    threat_model = MagicMock()
    threat_model.actors = []
    threat_model.servers = [{"object": server, "name": "Orders DB", "type": "database"}]
    threat_model.dataflows = []
    threat_model.boundaries = {}
    threat_model.tm.description = ""
    payload = {
        "title": "SQL injection in order search", "description": "Concatenated filter.",
        "category": "Tampering", "attack_ids": ["T1190", "T9999", "T1611"],
        "likelihood": "high", "business_impact": {"severity": "high"},
    }
    ai_service.ai_online = True
    ai_service.confidence_threshold = 0
    ai_service.provider = MagicMock()
    ai_service.provider.generate_threats_batch = AsyncMock(return_value={"Orders DB": [payload]})
    ai_service.provider.generate_threats = AsyncMock(return_value=[payload])
    before = run_stats.counters["dropped_off_list_attack_id"]

    with patch("threat_analysis.server.ai_service.AIThreatCache") as cache_cls:
        cache_cls.return_value.get.return_value = None
        cache_cls.return_value.hits = cache_cls.return_value.misses = 0
        cache_cls.compute_hash.return_value = "h"
        asyncio.run(ai_service._enrich_with_ai_threats(threat_model))

    assert len(server.threats) == 1
    assert server.threats[0].attack_ids == ["T1190"]
    assert run_stats.counters["dropped_off_list_attack_id"] - before == 2


@pytest.mark.parametrize("props,expected", [
    ({"name": "External Attacker"}, True),
    ({"name": "RF Attacker"}, True),
    ({"name": "Threat Actor"}, True),
    ({"name": "End User"}, False),
    ({"name": "APT28", "adversary": True}, True),
    ({"name": "APT28", "adversary": "True"}, True),
    ({"name": "Attacker Simulation Team", "adversary": False}, False),
])
def test_is_adversary_actor(props, expected):
    from threat_analysis.core.models_module import is_adversary_actor
    assert is_adversary_actor(props) is expected


def test_adversary_actors_are_not_enriched(ai_service):
    class Element:
        def __init__(self, name):
            self.name = name
            self.description = ""
            self.threats = []

    attacker, employee = Element("External Attacker"), Element("Employee")
    threat_model = MagicMock()
    threat_model.actors = [{"object": attacker, "name": "External Attacker"},
                           {"object": employee, "name": "Employee"}]
    threat_model.servers = []
    threat_model.dataflows = []
    threat_model.boundaries = {}
    threat_model.tm.description = ""
    ai_service.ai_online = True
    ai_service.confidence_threshold = 0
    ai_service.provider = MagicMock()
    ai_service.provider.generate_threats_batch = AsyncMock(return_value={})
    ai_service.provider.generate_threats = AsyncMock(return_value=[])

    with patch("threat_analysis.server.ai_service.AIThreatCache") as cache_cls:
        cache_cls.return_value.get.return_value = None
        cache_cls.return_value.hits = cache_cls.return_value.misses = 0
        cache_cls.compute_hash.return_value = "h"
        asyncio.run(ai_service._enrich_with_ai_threats(threat_model))

    sent = [c.args[0] for c in ai_service.provider.generate_threats_batch.call_args_list]
    sent += [[c.args[0]] for c in ai_service.provider.generate_threats.call_args_list]
    names = {d["name"] for batch in sent for d in batch}
    assert "Employee" in names
    assert "External Attacker" not in names
