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


"""Model content the parser used to drop without a word, and `secopstm validate`
agreeing with the analysis about what a model contains."""

import logging
import textwrap

import pytest

from threat_analysis.core.dsl_lines import strip_line_comment
from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.severity_calculator_module import SeverityCalculator
from threat_analysis.validate import _parse_model_md, validate_model_dir

SERVERS = (
    "- **Web**: boundary=DMZ, type=web-server\n"
    "- **DB**: boundary=DMZ, type=database"
)
FLOWS = (
    "- **F1**: from=User, to=Web, protocol=HTTPS\n"
    "- **F2**: from=Web, to=DB, protocol=SQL"
)


def model(servers=SERVERS, flows=FLOWS):
    return (
        "# Threat Model: T\n\n"
        "## Boundaries\n- **Internet**: isTrusted=False\n- **DMZ**: isTrusted=False\n\n"
        "## Actors\n- **User**: boundary=Internet\n\n"
        f"## Servers\n{servers}\n\n"
        f"## Dataflows\n{flows}\n"
    )


def parse(md):
    tm = ThreatModel("t", "t")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(md)
    return tm


def server(tm, name):
    return next(s for s in tm.servers if s["name"] == name)


def boundary_of(tm, name):
    b = server(tm, name)["boundary"]
    return getattr(b, "name", b)


def names(items):
    return sorted(x["name"] if isinstance(x, dict) else x.name for x in items)


# Text that is not an element no longer ends the section it sits in.
@pytest.mark.parametrize("filler", [
    "Flows of the main path:",
    "<!-- main path -->",
    "> TODO: review",
    "### Main path",
    "| a | b |\n|---|---|",
])
def test_text_between_header_and_items_keeps_the_section(filler):
    md = model(servers=f"{filler}\n{SERVERS}", flows=f"{filler}\n{FLOWS}")
    tm = parse(md)
    assert names(tm.servers) == ["DB", "Web"]
    assert names(tm.dataflows) == ["F1", "F2"]
    v = _parse_model_md(md)
    assert sorted(v.servers) == ["DB", "Web"]
    assert sorted(v.dataflows) == ["F1", "F2"]


@pytest.mark.parametrize("line", [
    "* **Web**: boundary=DMZ, type=web-server",
    "- **Web:** boundary=DMZ, type=web-server",
])
def test_markdown_variants_of_an_element_line_are_read(line):
    md = model(servers=line + "\n- **DB**: boundary=DMZ, type=database")
    tm = parse(md)
    assert boundary_of(tm, "Web") == "DMZ"
    assert names(tm.dataflows) == ["F1", "F2"]
    assert "Web" in _parse_model_md(md).servers


@pytest.mark.parametrize("header", ["## Dataflow", "## Data flows", "## dataflow"])
def test_near_miss_section_header_is_reported(header, caplog):
    md = model().replace("## Dataflows", header)
    with caplog.at_level(logging.WARNING):
        tm = parse(md)
    assert tm.dataflows == []
    assert any("did you mean '## Dataflows'" in r.message for r in caplog.records)
    assert any("Dataflows" in m for m in _parse_model_md(md).diagnostics.messages())


def test_section_header_case_and_spacing_are_tolerated():
    md = model().replace("## Servers", "##  servers")
    assert names(parse(md).servers) == ["DB", "Web"]


def test_header_with_a_suffix_is_reported(caplog):
    md = model().replace("## Servers", "## Servers (DMZ)")
    with caplog.at_level(logging.WARNING):
        parse(md)
    assert any("did you mean '## Servers'" in r.message for r in caplog.records)


def test_list_item_that_is_not_an_element_is_reported(caplog):
    md = model(servers=SERVERS + "\n- Web: boundary=DMZ")
    with caplog.at_level(logging.WARNING):
        parse(md)
    assert any("is not an element" in r.message for r in caplog.records)


def test_url_in_a_quoted_value_keeps_the_rest_of_the_line():
    md = model(servers=(
        '- **Web**: description="see https://example.org", boundary=DMZ, type=web-server\n'
        "- **DB**: boundary=DMZ, type=database"
    ))
    tm = parse(md)
    assert boundary_of(tm, "Web") == "DMZ"
    assert server(tm, "Web")["description"] == "see https://example.org"
    assert _parse_model_md(md).servers["Web"]["boundary"] == "DMZ"


@pytest.mark.parametrize("text, expected", [
    ('a=1 // note', 'a=1 '),
    ('a=1, // note', 'a=1, '),
    ('// whole line', ''),
    ('url=https://x.org, b=2', 'url=https://x.org, b=2'),
    ('d="a // b", b=2 // tail', 'd="a // b", b=2 '),
    ('a=1\n  // second line\nb=2', 'a=1\n  \nb=2'),
])
def test_strip_line_comment(text, expected):
    assert strip_line_comment(text) == expected


def test_misspelt_structural_key_is_reported(caplog):
    md = model(servers=SERVERS.replace("boundary=DMZ, type=web", "bondary=DMZ, type=web"))
    with caplog.at_level(logging.WARNING):
        parse(md)
    assert any("'bondary'" in r.message and "'boundary'" in r.message for r in caplog.records)
    assert ("bondary", "boundary") in [(k, s) for _, _, k, s in _parse_model_md(md).suspicious_keys]


def test_ordinary_keys_are_not_reported():
    md = model(flows=FLOWS.replace("protocol=HTTPS", "protocol=HTTPS, is_encrypted=True, port=443, bidirectional=True"))
    assert _parse_model_md(md).suspicious_keys == []


def _write(tmp_path, md):
    (tmp_path / "model.md").write_text(md, encoding="utf-8")
    return str(tmp_path)


def test_validate_fails_on_what_the_analysis_would_skip(tmp_path, capsys):
    md = model().replace("## Dataflows", "## Dataflow")
    failures, _ = validate_model_dir(_write(tmp_path, md))
    assert failures >= 1
    assert "did you mean '## Dataflows'" in capsys.readouterr().out


def test_validate_counts_what_the_analysis_reads(tmp_path, capsys):
    # The analysis reads both flows despite the comment; so does validate.
    md = model(flows="<!-- main path -->\n" + FLOWS)
    validate_model_dir(_write(tmp_path, md), verbose=True)
    assert "2 dataflows" in capsys.readouterr().out


def test_validate_still_finds_duplicate_names(tmp_path, capsys):
    md = model(servers=SERVERS + "\n- **Web**: boundary=Internet, type=database")
    validate_model_dir(_write(tmp_path, md))
    assert "duplicate element name 'Web'" in capsys.readouterr().out


def test_severity_calculator_reads_the_same_item_syntax():
    content = textwrap.dedent("""\
        ## Severity Multipliers
        - **Web:** 2.0
        * **DB**: 1.5
        """)
    assert SeverityCalculator._parse_severity_multipliers(content) == {"Web": 2.0, "DB": 1.5}
