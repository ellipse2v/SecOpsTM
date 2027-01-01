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

"""SecOpsTM threat model validator.

Validates model.md and related YAML files for completeness and consistency.

Usage (via CLI):
    secopstm validate --model-dir path/to/project/

Usage (programmatic):
    from threat_analysis.validate import validate_model_dir
    failures, warnings = validate_model_dir("path/to/project/")

Checks:
    - DSL enum values (Boundary, Actor, Server, Data, Dataflow)
    - Reference integrity (boundary=, from=, to=)
    - Element name uniqueness
    - Dataflow endpoint constraints (no direct Boundary connections)
    - Unused boundary detection
    - BOM file correspondence
    - YAML syntax validity
    - submodel path existence (multi-subsystem mode)
    - Protocol Styles and Severity Multipliers
    - English-only output files
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
import yaml
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from threat_analysis.core.bom_loader import (
    _compact_asset_key,
    _normalize_asset_key as _normalize_bom_key,
)
from threat_analysis.core.dsl_constants import (
    DSL_ENUMS,
    FLOW_KEY_ALIASES,
    SEVERITY_MULTIPLIER_MIN,
    SEVERITY_MULTIPLIER_MAX,
)
from threat_analysis.core.dsl_lines import (
    SectionDiagnostics,
    iter_section_items,
    strip_line_comment,
    suspicious_keys,
)
from threat_analysis.core.ot_model import (
    OtModelError,
    normalize_purdue_level,
    normalize_security_level,
    sl_a_without_sl_t_warning,
    unquoted_sl_vector_errors,
)
from threat_analysis.utils import resolve_model_relative_path

# Project-wide asset type registry (also read by AssetTechniqueMapper and
# config_generator). Types declared there are valid Server.type values.
_GLOBAL_ASSET_TYPES_YAML = Path(__file__).resolve().parent / "config" / "asset_types_community.yaml"


def _load_registry_types(path: Path) -> set:
    """Return the asset type keys declared in a registry file, or an empty set."""
    try:
        data = yaml.safe_load(path.read_text(encoding='utf-8'))
    except (OSError, yaml.YAMLError):
        return set()
    types = data.get('asset_types') if isinstance(data, dict) else None
    return set(types.keys()) if isinstance(types, dict) else set()


def _canonical_type(server_type: Any) -> str:
    return str(server_type).strip().lower().replace('_', '-')


_CJK_RE = re.compile(r'[一-鿿㐀-䶿]')


@dataclass
class ValidationResult:
    passed: bool
    message: str
    file: str = ""
    line: int = 0
    section: str = ""


@dataclass
class ParsedModel:
    boundaries: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    actors: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    servers: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    data_objects: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    dataflows: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    protocol_styles: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    severity_multipliers: Dict[str, float] = field(default_factory=dict)
    # (name, raw value) of multiplier items whose value float() refused
    severity_multiplier_errors: List[Tuple[str, str]] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    submodels: List[str] = field(default_factory=list)
    conduits: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    # Every element in file order, duplicates included: (section title, name, line)
    elements: List[Tuple[str, str, int]] = field(default_factory=list)
    # Lines the analysis skips: unknown headers, list items that are not elements
    diagnostics: SectionDiagnostics = field(default_factory=SectionDiagnostics)
    # (line, element, key, suggestion) for keys that look like a misspelt structural key
    suspicious_keys: List[Tuple[int, str, str, str]] = field(default_factory=list)
    # Unquoted sl_t / sl_a vectors the comma splitter would otherwise truncate
    ot_errors: List[str] = field(default_factory=list)


def _parse_key_value_params(params_str: str) -> Dict[str, Any]:
    """Parse a DSL key=value parameter string into a dict."""
    params: Dict[str, Any] = {}
    cleaned = strip_line_comment(params_str)
    normalised = cleaned.replace('\n', ',').replace('\r', ',')
    pattern = re.compile(
        r'([\w_]+)\s*=\s*'
        r'('
        r'"[^"]*"'
        r'|'
        r'\[[^\]]*\]'
        r'|'
        r'[^,]+'
        r')'
    )
    for key, value_str in pattern.findall(normalised):
        key = key.strip()
        value_str = value_str.strip()
        if value_str.startswith('"') and value_str.endswith('"'):
            value: Any = value_str[1:-1]
        elif value_str.startswith('[') and value_str.endswith(']'):
            value = [i.strip().strip('"').strip("'")
                     for i in value_str[1:-1].split(',') if i.strip()]
        elif value_str.lower() == 'true':
            value = True
        elif value_str.lower() == 'false':
            value = False
        else:
            try:
                value = ast.literal_eval(value_str)
            except (ValueError, SyntaxError):
                value = value_str
        if key.lower() in ('istrusted', 'is_trusted'):
            key = 'isTrusted'
        elif key.lower() in ('isfilled', 'is_filled'):
            key = 'isFilled'
        elif key.lower() in ('businessvalue', 'business_value'):
            key = 'businessValue'
        else:
            key = FLOW_KEY_ALIASES.get(key.lower(), key)
        params[key] = value
    return params


def _parse_model_md(content: str) -> ParsedModel:
    """Parse model.md content into a ParsedModel.

    The sections are walked with the analysis parser's own reader
    (dsl_lines.iter_section_items): a separate, more tolerant reader here used
    to validate models whose sections the analysis silently dropped.
    """
    model = ParsedModel()
    lines = content.splitlines()
    targets = {
        '## Boundaries': model.boundaries,
        '## Actors': model.actors,
        '## Servers': model.servers,
        '## Data': model.data_objects,
        '## Dataflows': model.dataflows,
        '## Conduits': model.conduits,
        '## Protocol Styles': model.protocol_styles,
    }
    for item in iter_section_items(
        lines, (*targets, '## Severity Multipliers'), model.diagnostics,
    ):
        model.elements.append((item.section, item.name, item.line_no))
        if item.section == '## Severity Multipliers':
            raw = item.params.strip()
            try:
                model.severity_multipliers[item.name] = float(raw)
            except ValueError:
                # The analysis reads the value with float() too and skips what it
                # refuses, so the target scores unweighted; record it as an error
                # instead of letting the model validate (_check_severity_multipliers).
                model.severity_multiplier_errors.append((item.name, raw))
            continue
        params = _parse_key_value_params(item.params)
        for key, suggestion in suspicious_keys(params.keys()):
            model.suspicious_keys.append((item.line_no, item.name, key, suggestion))
        if item.section in ("## Boundaries", "## Conduits"):
            kind = "Boundary" if item.section == "## Boundaries" else "Conduit"
            model.ot_errors.extend(
                unquoted_sl_vector_errors(item.params, f"{kind} '{item.name}'", item.line_no)
            )
        targets[item.section][item.name] = params

    # The section bodies, for the ## Context block below.
    section_re = re.compile(r'^## (.+)$', re.MULTILINE)
    sections: Dict[str, str] = {}
    matches = list(section_re.finditer(content))
    for i, m in enumerate(matches):
        title = m.group(1).strip()
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(content)
        sections[title] = content[start:end]

    for body_line in sections.get('Context', '').splitlines():
        m = re.match(r'^-?\s*([A-Za-z_][A-Za-z0-9_]*)[\s=:]+(.+)$', body_line.strip())
        if m:
            model.context[m.group(1).strip()] = m.group(2).strip().strip('"').strip("'")

    for props in model.servers.values():
        sm = props.get('submodel')
        if sm and isinstance(sm, str):
            model.submodels.append(sm)

    return model


class ThreatModelValidator:
    """Validates a SecOpsTM threat model directory."""

    def __init__(self, model_dir: str, verbose: bool = False) -> None:
        self.model_dir = Path(model_dir)
        self.verbose = verbose
        self.results: List[ValidationResult] = []
        self.warnings: List[str] = []
        self._model: Optional[ParsedModel] = None
        self._model_content: str = ""
        self._model_file: Path = Path()
        self._custom_server_types: set = set()
        self._registry_types: set = _load_registry_types(_GLOBAL_ASSET_TYPES_YAML)

    def _ok(self, message: str, **kw: Any) -> None:
        self.results.append(ValidationResult(passed=True, message=message, **kw))
        if self.verbose:
            print(f"  ✓ {message}")

    def _fail(self, message: str, **kw: Any) -> None:
        self.results.append(ValidationResult(passed=False, message=message, **kw))
        print(f"  ✗ {message}")

    def _warn(self, message: str) -> None:
        self.warnings.append(message)
        print(f"  ⚠ {message}")

    def _load_model(self) -> bool:
        model_file = self.model_dir / 'model.md'
        if not model_file.exists():
            model_file = self.model_dir / 'main.md'
        if not model_file.exists():
            self._fail(f"model.md (or main.md) not found in {self.model_dir}")
            return False
        self._model_content = model_file.read_text(encoding='utf-8')
        self._model_file = model_file
        self._model = _parse_model_md(self._model_content)
        self._ok(
            f"Loaded {model_file.name}: "
            f"{len(self._model.boundaries)} boundaries, "
            f"{len(self._model.actors)} actors, "
            f"{len(self._model.servers)} servers, "
            f"{len(self._model.dataflows)} dataflows"
        )
        return True

    def _load_custom_types(self) -> None:
        config_file = self.model_dir / 'config' / 'asset_types_community.yaml'
        if not config_file.exists():
            return
        try:
            data = yaml.safe_load(config_file.read_text(encoding='utf-8'))
            if isinstance(data, dict) and 'asset_types' in data:
                types = data['asset_types']
                if isinstance(types, dict):
                    self._custom_server_types.update(types.keys())
                    self._ok(f"Loaded {len(self._custom_server_types)} custom asset types")
                else:
                    self._fail("config/asset_types_community.yaml: 'asset_types' must be a dict, not a list")
            else:
                self._fail("config/asset_types_community.yaml: missing 'asset_types' root key")
        except yaml.YAMLError as exc:
            self._fail(f"config/asset_types_community.yaml: YAML parse error — {exc}")

    def _check_enum(self, element: str, name: str, props: Dict[str, Any]) -> None:
        for key, value in props.items():
            enum_key = f"{element}.{key}"
            if enum_key not in DSL_ENUMS:
                continue
            # Server.type validation is handled by _check_server_type (custom types awareness)
            if enum_key == "Server.type":
                continue
            valid = DSL_ENUMS[enum_key]
            if valid == [True, False] and isinstance(value, str):
                value = value.lower() == 'true'
            if value not in valid:
                self._fail(
                    f"{element} '{name}': invalid {key}={value!r} (valid: {valid})",
                    section=element,
                )

    def _check_server_type(self, name: str, props: Dict[str, Any]) -> None:
        server_type = props.get('type', 'default')
        valid_types = (
            set(DSL_ENUMS['Server.type'])
            | self._registry_types
            | self._custom_server_types
        )
        # "web_server" and "web-server" name the same type: the diagram layer
        # uses underscores, the registry uses hyphens.
        canonical = {_canonical_type(t) for t in valid_types}
        if _canonical_type(server_type) not in canonical:
            self._fail(
                f"Server '{name}': type={server_type!r} not in standard types and "
                f"not defined in an asset_types_community.yaml registry",
                section="Servers",
            )

    def _check_references(self) -> None:
        if self._model is None:
            raise RuntimeError("model not loaded")
        m = self._model
        all_nodes = set(m.actors) | set(m.servers)
        boundary_names = set(m.boundaries)

        for element_type, elements in (("Actor", m.actors), ("Server", m.servers)):
            for name, props in elements.items():
                boundary_ref = props.get('boundary')
                if boundary_ref and boundary_ref not in boundary_names:
                    self._fail(
                        f"{element_type} '{name}': boundary={boundary_ref!r} not defined",
                        section=element_type,
                    )

        for df_name, props in m.dataflows.items():
            from_ref = props.get('from')
            to_ref = props.get('to')
            if from_ref and from_ref not in all_nodes:
                self._fail(
                    f"Dataflow '{df_name}': from={from_ref!r} not found "
                    f"(boundaries are not valid endpoints)",
                    section="Dataflows",
                )
            if to_ref and to_ref not in all_nodes:
                self._fail(
                    f"Dataflow '{df_name}': to={to_ref!r} not found",
                    section="Dataflows",
                )

    def _check_bom(self) -> None:
        if self._model is None:
            raise RuntimeError("model not loaded")
        bom_dir = self.model_dir / 'BOM'
        context_bom = self._model.context.get('bom_directory')
        if context_bom:
            # Same confinement as the analysis (resolve_model_relative_path): the model
            # is untrusted and must not make the validator list folders outside it.
            resolved = resolve_model_relative_path(context_bom, str(self.model_dir / 'model.md'))
            if resolved is None:
                self._fail(f"bom_directory {context_bom!r} points outside the model directory", section="BOM")
                return
            bom_dir = resolved
        # A server with submodel= stands for a whole sub-model: its components
        # carry their own BOM files in the sub-model directory.
        bom_servers = [
            name for name, props in self._model.servers.items()
            if not props.get('submodel')
        ]
        if not bom_dir.exists():
            if bom_servers:
                self._fail(f"BOM directory not found: {bom_dir}")
            return
        # Collect normalised keys for all BOM file stems (YAML + CycloneDX JSON)
        existing_bom: set = set()
        for f in bom_dir.iterdir():
            name_lower = f.name.lower()
            if name_lower.endswith('.cdx.json'):
                stem = f.name[: -len('.cdx.json')]
            elif name_lower.endswith(('.yaml', '.yml', '.json')):
                stem = f.stem
            else:
                continue
            existing_bom.add(_compact_asset_key(stem))
        for server_name in bom_servers:
            normalised = _normalize_bom_key(server_name)
            if _compact_asset_key(server_name) not in existing_bom:
                self._fail(
                    f"Server '{server_name}': no BOM file found "
                    f"(expected BOM/{normalised}.yaml)",
                    section="BOM",
                )

    def _check_yaml_files(self) -> None:
        for yaml_file in self.model_dir.rglob('*.yaml'):
            if '.tm-raw' in yaml_file.parts:
                continue
            try:
                yaml.safe_load(yaml_file.read_text(encoding='utf-8'))
            except yaml.YAMLError as exc:
                self._fail(f"YAML error in {yaml_file.relative_to(self.model_dir)}: {exc}")

    def _check_submodel_paths(self) -> None:
        if self._model is None:
            raise RuntimeError("model not loaded")
        for sm_path in self._model.submodels:
            resolved = (self.model_dir / sm_path).resolve()
            if not resolved.exists():
                self._fail(f"submodel path does not exist: {sm_path}")

    def _check_english(self) -> None:
        if not self._model_content:
            return
        for i, line in enumerate(self._model_content.splitlines(), 1):
            if _CJK_RE.search(line):
                self._fail(
                    f"model.md line {i}: non-English characters detected — "
                    f"output files must be in English",
                    file=str(self._model_file),
                    line=i,
                )
                break

    def _check_ot_attributes(self) -> None:
        """Validate optional IEC 62443 zone and conduit attributes.

        Models that omit these attributes produce no new failures or warnings.
        A dataflow may name a conduit that is not listed in ## Conduits.
        """
        if self._model is None:
            raise RuntimeError("model not loaded")
        m = self._model

        for message in m.ot_errors:
            self._fail(message, section="OT")

        for name, props in m.boundaries.items():
            if "purdue_level" in props:
                try:
                    normalize_purdue_level(props.get("purdue_level"))
                except OtModelError as exc:
                    self._fail(f"Boundary '{name}': {exc}", section="Boundaries")
            sl_t = None
            sl_a = None
            if "sl_t" in props:
                try:
                    sl_t = normalize_security_level(props.get("sl_t"), "sl_t")
                except OtModelError as exc:
                    self._fail(f"Boundary '{name}': {exc}", section="Boundaries")
            if "sl_a" in props:
                try:
                    sl_a = normalize_security_level(props.get("sl_a"), "sl_a")
                except OtModelError as exc:
                    self._fail(f"Boundary '{name}': {exc}", section="Boundaries")
            warning = sl_a_without_sl_t_warning(f"Boundary '{name}'", sl_t, sl_a)
            if warning:
                self._warn(warning)

        for name, props in m.conduits.items():
            sl_t = None
            sl_a = None
            if "sl_t" in props:
                try:
                    sl_t = normalize_security_level(props.get("sl_t"), "sl_t")
                except OtModelError as exc:
                    self._fail(f"Conduit '{name}': {exc}", section="Conduits")
            if "sl_a" in props:
                try:
                    sl_a = normalize_security_level(props.get("sl_a"), "sl_a")
                except OtModelError as exc:
                    self._fail(f"Conduit '{name}': {exc}", section="Conduits")
            warning = sl_a_without_sl_t_warning(f"Conduit '{name}'", sl_t, sl_a)
            if warning:
                self._warn(warning)

    def _check_severity_multipliers(self) -> None:
        if self._model is None:
            raise RuntimeError("model not loaded")
        for name, raw in self._model.severity_multiplier_errors:
            self._fail(
                f"Severity multiplier '{name}': value {raw!r} is not a number "
                f"(the analysis ignores it and scores the target unweighted)"
            )
        for name, value in self._model.severity_multipliers.items():
            if not (SEVERITY_MULTIPLIER_MIN <= value <= SEVERITY_MULTIPLIER_MAX):
                self._fail(
                    f"Severity multiplier '{name}': value {value} out of range "
                    f"[{SEVERITY_MULTIPLIER_MIN}, {SEVERITY_MULTIPLIER_MAX}]"
                )

    def _check_unused_boundaries(self) -> None:
        """Flag boundaries defined in ## Boundaries but not referenced by any actor or server."""
        if self._model is None:
            raise RuntimeError("model not loaded")
        m = self._model
        used: set = set()
        for props in (*m.actors.values(), *m.servers.values()):
            b = props.get('boundary')
            if isinstance(b, str):
                used.add(b.lower())
        for boundary_name in m.boundaries:
            if boundary_name.lower() not in used:
                self._fail(
                    f"Boundary '{boundary_name}': defined but not used by any actor or server",
                    section="Boundaries",
                )

    def _check_name_uniqueness(self) -> None:
        """Detect duplicate element names within each DSL section."""
        if self._model is None:
            raise RuntimeError("model not loaded")
        seen: set = set()
        for section, name, _line in self._model.elements:
            if (section, name) in seen:
                title = section[3:]
                self._fail(
                    f"## {title}: duplicate element name '{name}'",
                    section=title,
                )
            seen.add((section, name))

    def _check_skipped_lines(self) -> None:
        """Flag what the analysis would skip without a word: a header that
        misses a DSL section title, a list item that is not an element, a key
        that misses a structural key (boundary, from, to, protocol...)."""
        if self._model is None:
            raise RuntimeError("model not loaded")
        for message in self._model.diagnostics.messages():
            self._fail(message, file=str(self._model_file))
        for line, name, key, suggestion in self._model.suspicious_keys:
            self._fail(
                f"line {line}: '{name}' has an unknown key '{key}' "
                f"(did you mean '{suggestion}'?)",
                file=str(self._model_file), line=line,
            )

    def _run_check(self, fn: Any, ok_message: str) -> None:
        """Run a check; record a passing result if it introduced no failures."""
        failures_before = sum(1 for r in self.results if not r.passed)
        fn()
        if sum(1 for r in self.results if not r.passed) == failures_before:
            self._ok(ok_message)

    def run(self) -> Tuple[int, int]:
        """Run all checks. Returns (failure_count, warning_count)."""
        print(f"\nValidating: {self.model_dir}\n")
        self.warnings = []
        if not self._load_model():
            return (1, 0)
        self._load_custom_types()
        if self._model is None:
            raise RuntimeError("model not loaded")
        m = self._model
        self._run_check(
            lambda: [self._check_enum('Boundary', n, p) for n, p in m.boundaries.items()],
            f"Boundary enum values OK ({len(m.boundaries)} boundaries)",
        )
        self._run_check(
            lambda: [self._check_enum('Actor', n, p) for n, p in m.actors.items()],
            f"Actor enum values OK ({len(m.actors)} actors)",
        )
        self._run_check(
            lambda: [
                (self._check_enum('Server', n, p), self._check_server_type(n, p))
                for n, p in m.servers.items()
            ],
            f"Server enum values and types OK ({len(m.servers)} servers)",
        )
        self._run_check(
            lambda: [self._check_enum('Data', n, p) for n, p in m.data_objects.items()],
            f"Data enum values OK ({len(m.data_objects)} data objects)",
        )
        self._run_check(
            lambda: [self._check_enum('Dataflow', n, p) for n, p in m.dataflows.items()],
            f"Dataflow enum values OK ({len(m.dataflows)} dataflows)",
        )
        self._run_check(self._check_unused_boundaries, "No unused boundaries")
        self._run_check(self._check_name_uniqueness, "Element names unique")
        self._run_check(self._check_skipped_lines, "No ignored sections, items or keys")
        self._run_check(self._check_references, "Reference integrity OK")
        self._run_check(self._check_bom, "BOM correspondence OK")
        self._run_check(self._check_yaml_files, "YAML syntax OK")
        self._run_check(self._check_submodel_paths, "Submodel paths OK")
        self._run_check(self._check_english, "English-only content OK")
        self._run_check(self._check_severity_multipliers, "Severity multipliers OK")
        self._run_check(self._check_ot_attributes, "OT zone and conduit attributes OK")
        failures = sum(1 for r in self.results if not r.passed)
        passed = sum(1 for r in self.results if r.passed)
        total = failures + passed
        print(f"\n{'─'*50}")
        print(f"Results: {passed}/{total} checks passed, {failures} failure(s)")
        return (failures, len(self.warnings))


def validate_model_dir(model_dir: str, verbose: bool = False) -> Tuple[int, int]:
    """Validate a threat model directory. Returns (failure_count, warning_count)."""
    validator = ThreatModelValidator(model_dir, verbose=verbose)
    return validator.run()


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for `secopstm validate`."""
    parser = argparse.ArgumentParser(
        prog="secopstm validate",
        description="Validate a SecOpsTM threat model directory.",
    )
    parser.add_argument(
        "--model-dir",
        required=True,
        metavar="DIR",
        help="Path to the threat model directory containing model.md (or main.md).",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show passing checks in addition to failures.",
    )
    args = parser.parse_args(argv)
    failures, _ = validate_model_dir(args.model_dir, verbose=args.verbose)
    return 1 if failures > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
