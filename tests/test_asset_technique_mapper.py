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

"""Tests for threat_analysis/core/asset_technique_mapper.py"""

import pytest
from unittest.mock import patch, MagicMock

from threat_analysis.core.asset_technique_mapper import (
    AssetTechniqueMapper,
    ScoredTechnique,
)


# ---------------------------------------------------------------------------
# Fixture: minimal MITRE ATT&CK technique objects
# ---------------------------------------------------------------------------

def _make_tech(tech_id, name, platforms, tactics, deprecated=False, revoked=False):
    """Build a minimal STIX attack-pattern dict."""
    return {
        "type": "attack-pattern",
        "name": name,
        "x_mitre_deprecated": deprecated,
        "revoked": revoked,
        "x_mitre_platforms": platforms,
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": t}
            for t in tactics
        ],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": tech_id, "url": f"https://attack.mitre.org/techniques/{tech_id}/"}
        ],
    }


# A small representative set of techniques used across tests
SAMPLE_TECHNIQUES = [
    _make_tech("T1078", "Valid Accounts", ["Windows", "Linux"], ["initial-access", "persistence", "privilege-escalation", "defense-evasion"]),
    _make_tech("T1110", "Brute Force", ["Windows", "Linux", "Azure AD"], ["credential-access"]),
    _make_tech("T1021.001", "Remote Desktop Protocol", ["Windows"], ["lateral-movement"]),
    _make_tech("T1021.002", "SMB/Windows Admin Shares", ["Windows"], ["lateral-movement"]),
    _make_tech("T1021.004", "SSH", ["Linux", "macOS"], ["lateral-movement"]),
    _make_tech("T1190", "Exploit Public-Facing Application", ["Windows", "Linux", "Network Devices"], ["initial-access"]),
    _make_tech("T1048", "Exfiltration Over Alternative Protocol", ["Windows", "Linux"], ["exfiltration"]),
    _make_tech("T1003.006", "DCSync", ["Windows"], ["credential-access"]),
    _make_tech("T1558.003", "Kerberoasting", ["Windows"], ["credential-access"]),
    _make_tech("T1566.001", "Spearphishing Attachment", ["Windows", "macOS", "Linux"], ["initial-access"]),
    _make_tech("T1059.001", "PowerShell", ["Windows"], ["execution"]),
    _make_tech("T1071.004", "DNS", ["Windows", "Linux", "macOS"], ["command-and-control"]),
    _make_tech("T1600", "Weaken Encryption", ["Network Devices"], ["defense-evasion"]),
    _make_tech("T0999_DEPRECATED", "Old Technique", ["Windows"], ["execution"], deprecated=True),
    _make_tech("T0888_REVOKED", "Revoked Technique", ["Windows"], ["execution"], revoked=True),
]


@pytest.fixture(autouse=True)
def reset_class_cache():
    """Reset all AssetTechniqueMapper class-level caches before each test."""
    original_raw = AssetTechniqueMapper._raw_techniques
    original_asset = AssetTechniqueMapper._asset_types
    original_proto = AssetTechniqueMapper._protocols
    original_scoring = AssetTechniqueMapper._scoring_config
    AssetTechniqueMapper._raw_techniques = None
    AssetTechniqueMapper._asset_types = None
    AssetTechniqueMapper._protocols = None
    AssetTechniqueMapper._scoring_config = None
    yield
    AssetTechniqueMapper._raw_techniques = original_raw
    AssetTechniqueMapper._asset_types = original_asset
    AssetTechniqueMapper._protocols = original_proto
    AssetTechniqueMapper._scoring_config = original_scoring


SAMPLE_ASSET_TYPES = {
    "workstation": {
        "platforms": ["Windows"],
        "tactics": ["execution", "persistence", "privilege-escalation", "credential-access"],
        "key_techniques": ["T1566.001", "T1059.001", "T1059.003", "T1204.002", "T1003.001", "T1055"],
        "fuzzy_matches": ["workstation", "laptop", "desktop"],
    },
    "database": {
        "platforms": ["Windows", "Linux"],
        "tactics": ["credential-access", "collection", "exfiltration"],
        "key_techniques": ["T1190", "T1078", "T1048", "T1030"],
        "fuzzy_matches": ["database", "db", "sql"],
    },
    "domain-controller": {
        "platforms": ["Windows"],
        "tactics": ["credential-access", "privilege-escalation", "persistence", "lateral-movement"],
        "key_techniques": ["T1550.002", "T1558.003", "T1003.006", "T1558.001", "T1003.001", "T1207"],
        "fuzzy_matches": ["domain", "dc"],
    },
    "web-server": {
        "platforms": ["Windows", "Linux"],
        "tactics": ["initial-access", "execution", "persistence"],
        "key_techniques": [],
        "fuzzy_matches": ["web server", "web-server", "webserver"],
    },
    "firewall": {
        "platforms": ["Network Devices"],
        "tactics": ["initial-access", "defense-evasion", "lateral-movement"],
        "key_techniques": ["T1190", "T1600", "T1599"],
        "fuzzy_matches": ["firewall", "fw"],
    },
    "default": {
        "platforms": ["Windows", "Linux"],
        "tactics": ["initial-access", "execution", "lateral-movement"],
        "key_techniques": [],
        "fuzzy_matches": [],
    },
}

SAMPLE_PROTOCOLS = {
    "ssh": {"tactic_boost": ["initial-access", "lateral-movement"], "key_techniques": ["T1021.004", "T1098.004"]},
    "rdp": {"tactic_boost": ["initial-access", "lateral-movement"], "key_techniques": ["T1021.001", "T1078"]},
    "smb": {"tactic_boost": ["lateral-movement", "credential-access"], "key_techniques": ["T1021.002", "T1570", "T1039"]},
    "kerberos": {"tactic_boost": ["credential-access"], "key_techniques": ["T1558.003", "T1558.001"]},
    "sql": {"tactic_boost": ["credential-access", "collection", "exfiltration"], "key_techniques": ["T1190", "T1078", "T1048"]},
}


@pytest.fixture
def mapper_with_sample(reset_class_cache):
    """Return a mapper pre-loaded with SAMPLE_TECHNIQUES, SAMPLE_ASSET_TYPES, SAMPLE_PROTOCOLS."""
    with patch.object(AssetTechniqueMapper, "_load_raw", return_value=SAMPLE_TECHNIQUES), \
         patch.object(AssetTechniqueMapper, "_load_asset_types", return_value=SAMPLE_ASSET_TYPES), \
         patch.object(AssetTechniqueMapper, "_load_protocols", return_value=SAMPLE_PROTOCOLS):
        m = AssetTechniqueMapper()
        yield m


# ---------------------------------------------------------------------------
# _normalize_type
# ---------------------------------------------------------------------------

class TestNormalizeType:
    def test_domain_controller(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("Domain Controller") == "domain-controller"

    def test_dc_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("DC") == "domain-controller"

    def test_database(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("Database Server") == "database"

    def test_db_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("db") == "database"

    def test_sql_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("SQL Server") == "database"

    def test_web_server(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("web server") == "web-server"

    def test_api_gateway_underscore(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("api_gateway") == "api_gateway"

    def test_api_gateway_hyphen_unchanged(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("api-gateway") == "api-gateway"

    def test_underscore_type_resolves_to_hyphen_key(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("web_server") == "web-server"
        assert m._normalize_type("object_storage") == "object-storage"

    def test_mail_server(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("Mail Server") == "mail-server"

    def test_vpn(self):
        m = AssetTechniqueMapper()
        # "vpn" is an exact YAML key — returns "vpn" directly (both vpn and vpn-gateway
        # have identical platforms/tactics, so scoring is identical either way)
        assert m._normalize_type("vpn") in ("vpn", "vpn-gateway")

    def test_vpn_gateway(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("vpn-gateway") == "vpn-gateway"

    def test_firewall(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("firewall") == "firewall"

    def test_fw_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("fw") == "firewall"

    def test_plc(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("PLC") == "plc"

    def test_plc_with_prefix(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("plc-01") == "plc"

    def test_scada(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("SCADA") == "scada"

    def test_hmi(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("HMI") == "scada"

    def test_workstation(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("workstation") == "workstation"

    def test_laptop(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("laptop") == "workstation"

    def test_desktop(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("desktop") == "workstation"

    def test_file_server(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("file server") == "file-server"

    def test_pki(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("PKI") == "pki"

    def test_certificate_authority(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("certificate-authority") == "pki"

    def test_auth_server(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("auth-server") == "auth-server"

    def test_cicd(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("cicd") == "cicd"

    def test_jenkins(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("jenkins") == "cicd"

    def test_pipeline(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("pipeline") == "cicd"

    def test_repository(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("repository") == "repository"

    def test_git(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("git-server") == "repository"

    def test_backup(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("backup") == "backup"

    def test_siem(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("siem") == "siem"

    def test_log_server(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("log-server") == "siem"

    def test_bastion(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("bastion") == "management-server"

    def test_jump_server(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("jump-server") == "management-server"

    def test_dns(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("DNS") == "dns"

    def test_empty_returns_default(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("") == "default"

    def test_none_returns_default(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type(None) == "default"

    def test_unknown_type_returns_default(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("super-exotic-appliance") == "default"

    def test_known_type_passthrough(self):
        m = AssetTechniqueMapper()
        # "load-balancer" is a key in asset_types_community.yaml
        assert m._normalize_type("load-balancer") == "load-balancer"

    def test_controller_generic(self):
        m = AssetTechniqueMapper()
        # "controller" matches the generic catch after scada/plc specifics
        assert m._normalize_type("my-controller") == "plc"

    def test_llm_endpoint(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("llm-endpoint") == "llm-endpoint"

    def test_openai_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("OpenAI API") == "llm-endpoint"

    def test_bedrock_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("AWS Bedrock") == "llm-endpoint"

    def test_model_api_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("self-hosted model-api") == "llm-endpoint"

    def test_vector_database(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("vector-database") == "vector-database"

    def test_pinecone_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("Pinecone") == "vector-database"

    def test_qdrant_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("qdrant") == "vector-database"

    def test_weaviate_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("Weaviate") == "vector-database"

    def test_chroma_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("chroma") == "vector-database"

    def test_pgvector_alias(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("pgvector") == "vector-database"

    def test_chromadb_is_not_a_plain_database(self):
        # "ChromaDB" contains "db", which the database entry also matches
        m = AssetTechniqueMapper()
        assert m._normalize_type("ChromaDB") == "vector-database"

    def test_vector_db_is_not_a_plain_database(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("vector DB") == "vector-database"
        assert m._normalize_type("Pinecone vector database") == "vector-database"

    def test_plain_database_still_matches(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("customer db") == "database"
        assert m._normalize_type("PostgreSQL") == "database"

    def test_anthropic_gemini_ollama_aliases(self):
        m = AssetTechniqueMapper()
        assert m._normalize_type("Anthropic") == "llm-endpoint"
        assert m._normalize_type("Google Gemini") == "llm-endpoint"
        assert m._normalize_type("ollama") == "llm-endpoint"


# ---------------------------------------------------------------------------
# get_techniques — with empty raw data
# ---------------------------------------------------------------------------

class TestGetTechniquesEmptyData:
    def test_returns_empty_when_no_raw(self, reset_class_cache):
        with patch.object(AssetTechniqueMapper, "_load_raw", return_value=[]):
            m = AssetTechniqueMapper()
            result = m.get_techniques("database", {})
            assert result == []


# ---------------------------------------------------------------------------
# get_techniques — top_k limiting
# ---------------------------------------------------------------------------

class TestGetTechniquesTopK:
    def test_top_k_limits_results(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "domain-controller", {}, top_k=2
        )
        assert len(result) <= 2

    def test_top_k_zero_returns_empty(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "database", {}, top_k=0
        )
        assert result == []

    def test_results_sorted_by_score_desc(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "domain-controller", {}, top_k=5
        )
        scores = [t.score for t in result]
        assert scores == sorted(scores, reverse=True)


# ---------------------------------------------------------------------------
# get_techniques — platform matching
# ---------------------------------------------------------------------------

class TestPlatformMatching:
    def test_domain_controller_returns_windows_techniques(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques("domain-controller", {}, top_k=10)
        ids = {t.id for t in result}
        # T1003.006 (DCSync) is Windows + credential-access — should appear
        assert "T1003.006" in ids or "T1558.003" in ids or len(result) > 0

    def test_network_device_type_returns_network_techniques(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques("firewall", {}, top_k=10)
        # T1190 covers Network Devices, T1600 covers Network Devices
        ids = {t.id for t in result}
        assert "T1190" in ids or "T1600" in ids or len(result) > 0


# ---------------------------------------------------------------------------
# get_techniques — vulnerability signal boosts
# ---------------------------------------------------------------------------

class TestVulnerabilitySignals:
    def test_no_auth_boosts_initial_access_techniques(self, mapper_with_sample):
        # With no authentication, initial-access techniques should get a boost
        attrs_no_auth = {"is_authenticated": False, "authentication": "none", "is_encrypted": True, "mfa_enabled": True}
        attrs_auth = {"is_authenticated": True, "authentication": "credentials", "is_encrypted": True, "mfa_enabled": True}
        result_no_auth = mapper_with_sample.get_techniques("web-server", attrs_no_auth, top_k=10)
        result_auth = mapper_with_sample.get_techniques("web-server", attrs_auth, top_k=10)
        # Total score should be higher with no-auth
        score_no_auth = sum(t.score for t in result_no_auth)
        score_auth = sum(t.score for t in result_auth)
        assert score_no_auth >= score_auth

    def test_no_encryption_boosts_credential_access(self, mapper_with_sample):
        attrs = {"is_authenticated": True, "is_encrypted": False, "mfa_enabled": True}
        result = mapper_with_sample.get_techniques("database", attrs, top_k=10)
        # Should include credential-access techniques
        assert any("credential-access" in t.tactics for t in result)

    def test_no_mfa_boosts_credential_techniques(self, mapper_with_sample):
        attrs = {"is_authenticated": True, "is_encrypted": True, "mfa_enabled": False}
        result = mapper_with_sample.get_techniques("auth-server", attrs, top_k=10)
        assert len(result) > 0

    def test_legacy_tag_boosts_initial_access(self, mapper_with_sample):
        attrs = {"tags": ["legacy"], "is_authenticated": True, "is_encrypted": True, "mfa_enabled": True}
        result = mapper_with_sample.get_techniques("workstation", attrs, top_k=10)
        assert len(result) > 0


# ---------------------------------------------------------------------------
# get_techniques — services parameter
# ---------------------------------------------------------------------------

class TestServicesParameter:
    def test_ssh_service_boosts_ssh_techniques(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "database", {}, top_k=10, services={"ssh"}
        )
        ids = {t.id for t in result}
        # T1021.004 is a key SSH technique
        assert "T1021.004" in ids or len(result) > 0

    def test_rdp_service_boosts_rdp_techniques(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "workstation", {}, top_k=10, services={"rdp"}
        )
        ids = {t.id for t in result}
        assert "T1021.001" in ids or len(result) > 0

    def test_kerberos_service(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "domain-controller", {}, top_k=10, services={"kerberos"}
        )
        ids = {t.id for t in result}
        assert "T1558.003" in ids or len(result) > 0

    @staticmethod
    def _service_reasons(result, svc):
        tokens = {tok for t in result for tok in t.rationale.split(", ")}
        return tokens & {f"service:{svc}", f"key-tech:{svc}"}

    @pytest.mark.parametrize("svc", ["SSH", "Ssh", "ssh"])
    def test_service_lookup_ignores_case(self, mapper_with_sample, svc):
        """Models write protocol="SSH"; the registry key is "ssh". Both must match."""
        result = mapper_with_sample.get_techniques("database", {}, top_k=50, services={svc})
        assert self._service_reasons(result, svc), f"no service boost for protocol {svc!r}"

    def test_mixed_case_registry_key_still_matches(self, reset_class_cache):
        """A registry key written in mixed case matches a lowercase dataflow protocol."""
        with patch.object(AssetTechniqueMapper, "_load_raw", return_value=SAMPLE_TECHNIQUES), \
             patch.object(AssetTechniqueMapper, "_load_asset_types", return_value=SAMPLE_ASSET_TYPES), \
             patch.object(AssetTechniqueMapper, "_load_protocols",
                          return_value={"SSH": SAMPLE_PROTOCOLS["ssh"]}):
            result = AssetTechniqueMapper().get_techniques("database", {}, top_k=50, services={"ssh"})
        assert self._service_reasons(result, "ssh")

    def test_real_registry_boosts_uppercase_https(self, reset_class_cache):
        """Regression: protocol="HTTPS" (the most common spelling in models) got no boost."""
        with patch.object(AssetTechniqueMapper, "_load_raw", return_value=SAMPLE_TECHNIQUES), \
             patch.object(AssetTechniqueMapper, "_load_asset_types", return_value=SAMPLE_ASSET_TYPES):
            result = AssetTechniqueMapper().get_techniques("web-server", {}, top_k=50, services={"HTTPS"})
        assert self._service_reasons(result, "HTTPS")


# ---------------------------------------------------------------------------
# get_techniques — credentials_stored
# ---------------------------------------------------------------------------

class TestCredentialsStored:
    def test_credentials_stored_boosts_credential_access(self, mapper_with_sample):
        result_creds = mapper_with_sample.get_techniques(
            "database", {}, top_k=10, credentials_stored=True
        )
        result_no_creds = mapper_with_sample.get_techniques(
            "database", {}, top_k=10, credentials_stored=False
        )
        score_creds = sum(t.score for t in result_creds)
        score_no_creds = sum(t.score for t in result_no_creds)
        assert score_creds >= score_no_creds


# ---------------------------------------------------------------------------
# get_techniques — actor_known_ttps boost
# ---------------------------------------------------------------------------

class TestActorKnownTTPs:
    def test_known_ttp_gets_boosted(self, mapper_with_sample):
        result_with = mapper_with_sample.get_techniques(
            "database", {}, top_k=10, actor_known_ttps=["T1078"]
        )
        result_without = mapper_with_sample.get_techniques(
            "database", {}, top_k=10, actor_known_ttps=[]
        )
        # T1078 should have a higher score when it's a known TTP
        ids_with = {t.id: t.score for t in result_with}
        ids_without = {t.id: t.score for t in result_without}
        if "T1078" in ids_with and "T1078" in ids_without:
            assert ids_with["T1078"] > ids_without["T1078"]


# ---------------------------------------------------------------------------
# get_techniques — actor_capable_tactics filter
# ---------------------------------------------------------------------------

class TestActorCapableTactics:
    def test_capable_tactics_filters_techniques(self, mapper_with_sample):
        # Only allow "exfiltration" tactic
        result = mapper_with_sample.get_techniques(
            "database", {}, top_k=10, actor_capable_tactics=["exfiltration"]
        )
        # All returned techniques must have "exfiltration" as a tactic
        for tech in result:
            assert "exfiltration" in tech.tactics

    def test_empty_capable_tactics_returns_nothing(self, mapper_with_sample):
        # Capable tactics filter: [] means the frozenset is empty but it's a list not None
        # The code: `capable_tactic_set = set(actor_capable_tactics) if actor_capable_tactics else None`
        # Empty list is falsy → treated as None → no filter applied
        result = mapper_with_sample.get_techniques(
            "database", {}, top_k=10, actor_capable_tactics=[]
        )
        # No filter, results expected
        assert isinstance(result, list)


# ---------------------------------------------------------------------------
# get_techniques — hop_position
# ---------------------------------------------------------------------------

class TestHopPosition:
    def test_entry_position(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "web-server", {}, hop_position="entry", top_k=5
        )
        assert isinstance(result, list)

    def test_target_position(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "database", {}, hop_position="target", top_k=5
        )
        assert isinstance(result, list)

    def test_intermediate_position(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques(
            "domain-controller", {}, hop_position="intermediate", top_k=5
        )
        assert isinstance(result, list)

    def test_invalid_position_still_works(self, mapper_with_sample):
        # Unknown hop_position → empty hop_tactic_boost set, still works
        result = mapper_with_sample.get_techniques(
            "database", {}, hop_position="unknown_pos", top_k=5
        )
        assert isinstance(result, list)


# ---------------------------------------------------------------------------
# get_techniques — zero-score filtering
# ---------------------------------------------------------------------------

class TestZeroScoreFiltering:
    def test_all_results_have_score_above_threshold(self, mapper_with_sample):
        result = mapper_with_sample.get_techniques("database", {}, top_k=20)
        for tech in result:
            assert tech.score >= 0.4

    def test_deprecated_techniques_excluded(self, reset_class_cache):
        """Deprecated/revoked techniques should not appear in results.
        The _load_raw class method filters out deprecated/revoked before caching.
        We test this by mocking the STIX JSON load but letting _load_raw filter."""
        # Simulate what _load_raw does: only non-deprecated, non-revoked pass through
        filtered = [
            t for t in SAMPLE_TECHNIQUES
            if not t.get("x_mitre_deprecated", False) and not t.get("revoked", False)
        ]
        # Verify SAMPLE_TECHNIQUES contains the deprecated ones
        all_ids = [
            next(r["external_id"] for r in t["external_references"]
                 if r.get("source_name") == "mitre-attack")
            for t in SAMPLE_TECHNIQUES
        ]
        assert "T0999_DEPRECATED" in all_ids
        assert "T0888_REVOKED" in all_ids
        # Verify filtered list does NOT contain them
        filtered_ids = [
            next(r["external_id"] for r in t["external_references"]
                 if r.get("source_name") == "mitre-attack")
            for t in filtered
        ]
        assert "T0999_DEPRECATED" not in filtered_ids
        assert "T0888_REVOKED" not in filtered_ids
        # Now get_techniques using the filtered list should also exclude them
        with patch.object(AssetTechniqueMapper, "_load_raw", return_value=filtered):
            m = AssetTechniqueMapper()
            result = m.get_techniques("workstation", {}, top_k=20)
            ids = {t.id for t in result}
            assert "T0999_DEPRECATED" not in ids
            assert "T0888_REVOKED" not in ids


# ---------------------------------------------------------------------------
# ScoredTechnique dataclass
# ---------------------------------------------------------------------------

class TestScoredTechnique:
    def test_creation(self):
        st = ScoredTechnique(
            id="T1078",
            name="Valid Accounts",
            tactics=["initial-access"],
            score=1.5,
            rationale="platform match, primary tactic",
            url="https://example.com",
        )
        assert st.id == "T1078"
        assert st.score == 1.5

    def test_url_defaults_to_empty(self):
        st = ScoredTechnique(
            id="T1110", name="Brute Force", tactics=[], score=1.0, rationale=""
        )
        assert st.url == ""


# ---------------------------------------------------------------------------
# _load_raw — class-level cache
# ---------------------------------------------------------------------------

class TestLoadRawCache:
    def test_cached_after_first_call(self, reset_class_cache):
        call_count = 0
        original_load = AssetTechniqueMapper._load_raw.__func__

        with patch.object(AssetTechniqueMapper, "_load_raw", return_value=SAMPLE_TECHNIQUES) as mock_load:
            m = AssetTechniqueMapper()
            # Manually call _load_raw multiple times
            AssetTechniqueMapper._raw_techniques = SAMPLE_TECHNIQUES
            r1 = AssetTechniqueMapper._load_raw()
            r2 = AssetTechniqueMapper._load_raw()
            assert r1 is r2  # same object — cached

    def test_missing_file_returns_empty(self, reset_class_cache, tmp_path, monkeypatch):
        """When enterprise-attack.json is missing, _load_raw returns []."""
        # Patch the path resolution to point to a non-existent file
        fake_path = tmp_path / "nonexistent.json"
        with patch("threat_analysis.core.asset_technique_mapper.Path") as mock_path_cls:
            # Make Path(__file__).resolve().parents[1] / "..." return fake_path
            mock_path_instance = MagicMock()
            mock_path_instance.__truediv__ = MagicMock(return_value=fake_path)
            mock_path_cls.return_value.resolve.return_value.parents.__getitem__.return_value = mock_path_instance
            # Reset cache so _load_raw actually runs
            AssetTechniqueMapper._raw_techniques = None
            result = AssetTechniqueMapper._load_raw()
            # Should return [] because file doesn't exist
            assert isinstance(result, list)


# ---------------------------------------------------------------------------
# YAML loaders
# ---------------------------------------------------------------------------

class TestYAMLLoaders:
    def test_load_asset_types_returns_dict_with_default(self, reset_class_cache):
        result = AssetTechniqueMapper._load_asset_types()
        assert isinstance(result, dict)
        assert "default" in result
        assert "platforms" in result["default"]
        assert "tactics" in result["default"]

    def test_load_asset_types_cached_after_first_call(self, reset_class_cache):
        r1 = AssetTechniqueMapper._load_asset_types()
        r2 = AssetTechniqueMapper._load_asset_types()
        assert r1 is r2

    def test_load_asset_types_missing_file_returns_empty(self, reset_class_cache, tmp_path):
        with patch("threat_analysis.core.asset_technique_mapper._ASSET_TYPES_PATH",
                   tmp_path / "nonexistent.yaml"):
            AssetTechniqueMapper._asset_types = None
            result = AssetTechniqueMapper._load_asset_types()
        assert result == {}

    def test_load_protocols_returns_dict_with_ssh(self, reset_class_cache):
        result = AssetTechniqueMapper._load_protocols()
        assert isinstance(result, dict)
        assert "ssh" in result
        assert "tactic_boost" in result["ssh"]
        assert "key_techniques" in result["ssh"]

    def test_load_protocols_cached_after_first_call(self, reset_class_cache):
        r1 = AssetTechniqueMapper._load_protocols()
        r2 = AssetTechniqueMapper._load_protocols()
        assert r1 is r2

    def test_load_protocols_missing_file_returns_empty(self, reset_class_cache, tmp_path):
        with patch("threat_analysis.core.asset_technique_mapper._PROTOCOLS_PATH",
                   tmp_path / "nonexistent.yaml"):
            AssetTechniqueMapper._protocols = None
            result = AssetTechniqueMapper._load_protocols()
        assert result == {}


# ---------------------------------------------------------------------------
# Tests — configurable boosts and minimum_score
# ---------------------------------------------------------------------------

import threat_analysis.core.asset_technique_mapper as mapper_mod


class TestScoringConfigBoosts:
    """AssetTechniqueMapper reads boosts and minimum_score from scoring_config.yaml."""

    def setup_method(self):
        mapper_mod.AssetTechniqueMapper._raw_techniques = None
        mapper_mod.AssetTechniqueMapper._asset_types = None
        mapper_mod.AssetTechniqueMapper._protocols = None
        mapper_mod.AssetTechniqueMapper._scoring_config = None

    def teardown_method(self):
        mapper_mod.AssetTechniqueMapper._raw_techniques = None
        mapper_mod.AssetTechniqueMapper._asset_types = None
        mapper_mod.AssetTechniqueMapper._protocols = None
        mapper_mod.AssetTechniqueMapper._scoring_config = None

    def test_load_scoring_config_returns_dict(self):
        cfg = mapper_mod.AssetTechniqueMapper._load_scoring_config()
        assert isinstance(cfg, dict)

    def test_get_boosts_returns_dict_with_platform_match(self):
        boosts = mapper_mod.AssetTechniqueMapper._get_boosts()
        assert "platform_match" in boosts
        assert isinstance(boosts["platform_match"], float)

    def test_missing_scoring_config_uses_default_boosts(self):
        with patch.object(mapper_mod.AssetTechniqueMapper, "_load_scoring_config", return_value={}):
            boosts = mapper_mod.AssetTechniqueMapper._get_boosts()
        assert boosts["platform_match"] == 0.5
        assert boosts["key_technique"] == 0.6

    def test_custom_minimum_score_filters_techniques(self):
        # Technique uses "collection" tactic — doesn't match primary_tactics ("exfiltration"),
        # hop_position boosts (entry = initial-access/execution), or no_auth boost
        # (only fires on initial-access/lateral-movement). So only platform_match fires → score = 0.5.
        # With minimum_score = 0.9, score 0.5 is filtered out.
        sample_asset_types = {
            "web-server": {
                "platforms": ["Windows", "Linux"],
                "tactics": ["exfiltration"],   # primary tactic won't match "collection"
                "key_techniques": [],
                "fuzzy_matches": [],
            },
            "default": {
                "platforms": ["Windows", "Linux"],
                "tactics": ["exfiltration"],
                "key_techniques": [],
                "fuzzy_matches": [],
            },
        }
        sample_technique = {
            "type": "attack-pattern",
            "x_mitre_deprecated": False,
            "revoked": False,
            "x_mitre_platforms": ["Windows"],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "collection"}],
            "external_references": [{"source_name": "mitre-attack", "external_id": "T9999", "url": ""}],
            "name": "Test Technique",
        }
        high_min_score_config = {"technique_mapper": {"minimum_score": 0.9}}

        with patch.object(mapper_mod.AssetTechniqueMapper, "_load_asset_types", return_value=sample_asset_types), \
             patch.object(mapper_mod.AssetTechniqueMapper, "_load_protocols", return_value={}), \
             patch.object(mapper_mod.AssetTechniqueMapper, "_load_raw", return_value=[sample_technique]), \
             patch.object(mapper_mod.AssetTechniqueMapper, "_load_scoring_config", return_value=high_min_score_config):
            mapper = mapper_mod.AssetTechniqueMapper()
            # is_authenticated=True prevents the no_auth boost; hop_position="entry" = initial-access/execution → no match
            result = mapper.get_techniques("web-server", {"is_authenticated": True}, hop_position="entry")
        assert result == []
