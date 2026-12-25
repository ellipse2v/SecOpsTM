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

import pytest
from unittest.mock import MagicMock, patch

import threat_analysis.severity_calculator_module as mod
from threat_analysis.severity_calculator_module import (
    SeverityCalculator,
    RiskContext,
    _load_scoring_config,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

CUSTOM_CONFIG = {
    "stride": {
        "base_scores": {"Spoofing": 4.0, "Tampering": 4.5},
        "severity_thresholds": {
            "CRITICAL": [9.0, 10.0],
            "HIGH": [7.0, 8.9],
            "MEDIUM": [5.0, 6.9],
            "LOW": [3.0, 4.9],
            "INFORMATIONAL": [1.0, 2.9],
        },
        "protocol_adjustments": {"SSH": 1.0, "HTTPS": -0.5},
        "classification_multipliers": {"PUBLIC": 1.0, "SECRET": 2.0},
        "voc_deltas": {
            "cve_match": 1.0,
            "cwe_high_risk": 0.5,
            "network_exposed": 1.5,
            "d3fend_mitigations": -1.0,
        },
    },
    "high_risk_cwes": ["89", "78"],
}


@pytest.fixture(autouse=True)
def reset_scoring_config_cache():
    """Reset module-level cache before each test."""
    mod._scoring_config = None
    yield
    mod._scoring_config = None


# ---------------------------------------------------------------------------
# Loader tests
# ---------------------------------------------------------------------------

class TestLoadScoringConfig:
    def test_returns_dict(self):
        cfg = _load_scoring_config()
        assert isinstance(cfg, dict)

    def test_cached_on_second_call(self):
        first = _load_scoring_config()
        second = _load_scoring_config()
        assert first is second

    def test_returns_empty_dict_when_yaml_missing(self):
        mod._scoring_config = None
        with patch("threat_analysis.severity_calculator_module._SCORING_CONFIG_PATH",
                   "/nonexistent/path/scoring_config.yaml"):
            cfg = _load_scoring_config()
        assert cfg == {}

    def test_cache_reset_clears_module_variable(self):
        _load_scoring_config()
        assert mod._scoring_config is not None
        mod._scoring_config = None
        assert mod._scoring_config is None


# ---------------------------------------------------------------------------
# SeverityCalculator — YAML-driven construction
# ---------------------------------------------------------------------------

class TestSeverityCalculatorFromYaml:
    def test_custom_base_score_used(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        assert calc.base_scores["Spoofing"] == 4.0

    def test_custom_protocol_adjustment_used(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        assert calc.protocol_adjustments["SSH"] == 1.0

    def test_custom_classification_multiplier_used(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        assert calc.classification_multipliers["SECRET"] == 2.0

    def test_fallback_base_scores_when_yaml_empty(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value={}):
            calc = SeverityCalculator()
        assert calc.base_scores["ElevationOfPrivilege"] == 9.0


# ---------------------------------------------------------------------------
# HIGH_RISK_CWES from YAML
# ---------------------------------------------------------------------------

class TestHighRiskCwes:
    def test_default_cwes_include_sql_injection(self):
        from threat_analysis.severity_calculator_module import _get_high_risk_cwes
        cwes = _get_high_risk_cwes()
        assert "89" in cwes

    def test_custom_cwes_loaded_from_yaml(self):
        from threat_analysis.severity_calculator_module import _get_high_risk_cwes
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value={"high_risk_cwes": ["1234"]}):
            cwes = _get_high_risk_cwes()
        assert "1234" in cwes
        assert "89" not in cwes

    def test_risk_context_cwe_high_risk_uses_configurable_set(self):
        from threat_analysis.severity_calculator_module import _get_high_risk_cwes
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value={"high_risk_cwes": ["9999"]}):
            ctx = RiskContext(cwe_ids=["9999"])
            assert ctx.cwe_high_risk is True


# ---------------------------------------------------------------------------
# VOC deltas from YAML
# ---------------------------------------------------------------------------

class TestVocDeltas:
    def test_custom_cve_delta_applied(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        base = calc.base_scores.get("Spoofing", 7.0)
        ctx = RiskContext(has_cve_match=True)
        score = calc.calculate_score("Spoofing", "server", risk_context=ctx)
        # cve_match delta = 1.0 from CUSTOM_CONFIG
        assert score > base

    def test_custom_network_exposed_delta_applied(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        ctx = RiskContext(network_exposed=True)
        score_with = calc.calculate_score("Spoofing", "server", risk_context=ctx)
        score_without = calc.calculate_score("Spoofing", "server", risk_context=RiskContext())
        assert score_with > score_without

    def test_d3fend_delta_reduces_score(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        ctx_with = RiskContext(has_d3fend_mitigations=True)
        ctx_without = RiskContext(has_d3fend_mitigations=False)
        score_with = calc.calculate_score("Spoofing", "server", risk_context=ctx_with)
        score_without = calc.calculate_score("Spoofing", "server", risk_context=ctx_without)
        assert score_with < score_without


# ---------------------------------------------------------------------------
# Severity label from configurable thresholds
# ---------------------------------------------------------------------------

class TestSeverityLevelsFromYaml:
    def test_custom_threshold_changes_label(self):
        custom = {
            "stride": {
                "severity_thresholds": {
                    "CRITICAL": [5.0, 10.0],
                    "HIGH": [3.0, 4.9],
                    "MEDIUM": [2.0, 2.9],
                    "LOW": [1.0, 1.9],
                    "INFORMATIONAL": [0.0, 0.9],
                }
            }
        }
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=custom):
            calc = SeverityCalculator()
        label, _ = calc.get_severity_level(5.0)
        assert label == "CRITICAL"


# ---------------------------------------------------------------------------
# get_calculation_explanation — reflects YAML values
# ---------------------------------------------------------------------------

class TestCalculationExplanation:
    def test_explanation_reflects_custom_base_score(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        explanation = calc.get_calculation_explanation()
        # Custom Spoofing score is 4.0 — must appear in the explanation
        assert "4.0" in explanation

    def test_explanation_reflects_custom_voc_delta(self):
        with patch("threat_analysis.severity_calculator_module._load_scoring_config",
                   return_value=CUSTOM_CONFIG):
            calc = SeverityCalculator()
        explanation = calc.get_calculation_explanation()
        # Custom cve_match delta is 1.0
        assert "1.0" in explanation


# ---------------------------------------------------------------------------
# update_target_multipliers — must REPLACE, not merge
# ---------------------------------------------------------------------------

class TestUpdateTargetMultipliers:
    def test_replaces_previous_multipliers(self):
        """A long-lived SeverityCalculator (server singleton) reused across different
        models must not leak a previous model's multipliers into a later one — a merge
        (.update()) would; a replace won't.
        """
        calc = SeverityCalculator()
        calc.target_multipliers = {"OldServer": 2.0}
        calc.update_target_multipliers({"NewServer": 1.5})
        assert calc.target_multipliers == {"NewServer": 1.5}
        assert "OldServer" not in calc.target_multipliers

    def test_empty_dict_clears_previous_multipliers(self):
        """A model with no '## Severity Multipliers' section of its own must clear
        whatever a previous model (or the constructor default) left behind.
        """
        calc = SeverityCalculator()
        calc.target_multipliers = {"StaleServer": 3.0}
        calc.update_target_multipliers({})
        assert calc.target_multipliers == {}


# ---------------------------------------------------------------------------
# SeverityCalculator(markdown_content=...) — in-memory content takes precedence
# ---------------------------------------------------------------------------

class TestSeverityCalculatorMarkdownContent:
    def test_markdown_content_used_over_file(self, tmp_path):
        content = "## Severity Multipliers\n- **RealServer**: 2.5\n"
        # Point markdown_file_path at a file that would give DIFFERENT multipliers,
        # to prove markdown_content wins.
        bogus_file = tmp_path / "bogus.md"
        bogus_file.write_text("## Severity Multipliers\n- **WrongServer**: 9.0\n")
        calc = SeverityCalculator(markdown_file_path=str(bogus_file), markdown_content=content)
        assert calc.target_multipliers == {"RealServer": 2.5}

    def test_markdown_content_none_falls_back_to_file(self, tmp_path):
        f = tmp_path / "model.md"
        f.write_text("## Severity Multipliers\n- **FileServer**: 1.8\n")
        calc = SeverityCalculator(markdown_file_path=str(f))
        assert calc.target_multipliers == {"FileServer": 1.8}

    def test_markdown_content_with_no_multipliers_section_is_empty(self):
        calc = SeverityCalculator(markdown_content="# System Model: X\n\n## Boundaries\n")
        assert calc.target_multipliers == {}


@pytest.mark.parametrize("score, level", [
    (3.94, "INFORMATIONAL"), (3.96, "LOW"), (5.94, "LOW"), (5.96, "MEDIUM"), (7.44, "MEDIUM"),
    (7.46, "HIGH"), (8.94, "HIGH"), (8.96, "CRITICAL"), (10.0, "CRITICAL"), (1.0, "INFORMATIONAL"),
])
def test_no_score_falls_between_two_levels(score, level):
    with patch("threat_analysis.severity_calculator_module._load_scoring_config", return_value={}):
        assert SeverityCalculator().get_severity_level(score)[0] == level


# ---------------------------------------------------------------------------
# Severity multipliers written as whole numbers must parse (regression)
# ---------------------------------------------------------------------------

class TestIntegerSeverityMultiplier:
    """The DSL parser accepts an integer multiplier (float("2") == 2.0), so the
    '## Severity Multipliers' markdown parser that feeds the scoring calculator
    must accept one too. A decimal-only pattern silently dropped whole-number
    multipliers, leaving the affected target scored as if it had none.
    """

    def test_integer_multiplier_is_parsed(self):
        parsed = SeverityCalculator._parse_severity_multipliers(
            "## Severity Multipliers\n- **DMZ Server**: 2\n- **DB**: 3\n"
        )
        assert parsed == {"DMZ Server": 2.0, "DB": 3.0}

    def test_decimal_multiplier_still_parsed(self):
        parsed = SeverityCalculator._parse_severity_multipliers(
            "## Severity Multipliers\n- **Web Server**: 1.5\n"
        )
        assert parsed == {"Web Server": 1.5}

    def test_integer_multiplier_reaches_the_score(self):
        content = "## Severity Multipliers\n- **DMZ Server**: 2\n"
        with patch(
            "threat_analysis.severity_calculator_module._load_scoring_config",
            return_value={},
        ):
            calc = SeverityCalculator(markdown_content=content)
            unmatched = calc.calculate_score("Tampering", "Unlisted Host")
            boosted = calc.calculate_score("Tampering", "DMZ Server")
        assert boosted == pytest.approx(unmatched + 2.0)


# ---------------------------------------------------------------------------
# Severity multipliers parse like the DSL parser (float()), or warn
# ---------------------------------------------------------------------------

class TestSeverityMultiplierParsingMatchesDsl:
    """The DSL parser reads multipliers with float(). The scoring calculator used
    a narrower regex and silently dropped negative values, "2." and ".5": the
    model validated but the target scored as if it had no multiplier."""

    @pytest.mark.parametrize("raw, expected", [
        ("2", 2.0), ("1.5", 1.5), ("-0.5", -0.5), ("2.", 2.0), (".5", 0.5), ("+1", 1.0),
    ])
    def test_values_float_accepts_are_parsed(self, raw, expected):
        parsed = SeverityCalculator._parse_severity_multipliers(
            f"## Severity Multipliers\n- **DMZ Server**: {raw}\n"
        )
        assert parsed == {"DMZ Server": expected}

    def test_negative_multiplier_lowers_the_score(self):
        content = "## Severity Multipliers\n- **Sandbox**: -1.0\n"
        with patch("threat_analysis.severity_calculator_module._load_scoring_config", return_value={}):
            calc = SeverityCalculator(markdown_content=content)
            plain = calc.calculate_score("Tampering", "Unlisted Host")
            lowered = calc.calculate_score("Tampering", "Sandbox")
        assert lowered == pytest.approx(plain - 1.0)

    @pytest.mark.parametrize("raw", ["high", "nan", "inf", "1.5 critical"])
    def test_malformed_value_is_skipped_with_a_warning(self, raw, caplog):
        with caplog.at_level("WARNING"):
            parsed = SeverityCalculator._parse_severity_multipliers(
                f"## Severity Multipliers\n- **DMZ Server**: {raw}\n- **DB**: 2\n"
            )
        assert parsed == {"DB": 2.0}
        assert any("DMZ Server" in r.getMessage() for r in caplog.records)

    def test_windows_line_endings_and_extra_spaces(self):
        content = "## Severity Multipliers  \r\n-  **DMZ Server**:   2.5\r\n## Next\r\n"
        # "-  **" (two spaces) is not an item for the DSL parser either.
        assert SeverityCalculator._parse_severity_multipliers(content) == {}
        content = "## Severity Multipliers  \r\n- **DMZ Server**:   2.5\r\n## Next\r\n"
        assert SeverityCalculator._parse_severity_multipliers(content) == {"DMZ Server": 2.5}

    def test_section_stops_at_next_heading(self):
        content = "## Severity Multipliers\n- **A**: 1\n## Custom Mitre Mapping\n- **B**: 2\n"
        assert SeverityCalculator._parse_severity_multipliers(content) == {"A": 1.0}

    def test_dsl_parser_rejects_non_finite_values(self):
        from threat_analysis.core.model_parser import ModelParser
        parser = ModelParser.__new__(ModelParser)
        parser.threat_model = MagicMock()
        parser._parse_severity_multiplier("DMZ Server", "nan")
        parser._parse_severity_multiplier("DB", "2")
        parser.threat_model.add_severity_multiplier.assert_called_once_with("DB", 2.0)
