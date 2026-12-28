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

"""Load and validate the SL-A control mapping, and estimate SL-A from declared controls.

The estimate is a pure function for later reporting. This module does not emit
findings or change threat generation.
"""

from __future__ import annotations

import logging
from functools import cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional

import yaml

from threat_analysis.core.ot_model import (
    FR_COUNT,
    FR_ORDER,
    SL_MAX,
    SL_MIN,
    SecurityLevel,
    declared_value,
    is_declared,
)

logger = logging.getLogger(__name__)

_DEFAULT_MAPPING_PATH = Path(__file__).resolve().parents[1] / "config" / "sl_a_mapping.yaml"
_VALID_SOURCES = frozenset({"model", "bom"})
_VALID_MODEL_ELEMENTS = frozenset({"server", "dataflow", "boundary", "conduit"})


class SlaMappingError(ValueError):
    """Raised when the SL-A mapping YAML is missing or invalid."""


def _as_match_key(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
        return lowered
    return value


def _validate_contribution(control_name: str, match_key: Any, contrib: Any) -> Dict[str, int]:
    if not isinstance(contrib, dict) or not contrib:
        raise SlaMappingError(
            f"control '{control_name}' match {match_key!r}: contribution must be a non-empty mapping of FR to level"
        )
    cleaned: Dict[str, int] = {}
    for fr, level in contrib.items():
        fr_name = str(fr).strip().upper()
        if fr_name not in FR_ORDER:
            raise SlaMappingError(
                f"control '{control_name}' match {match_key!r}: unknown foundational requirement {fr!r}"
            )
        if isinstance(level, bool) or not isinstance(level, int) or level < SL_MIN or level > SL_MAX:
            raise SlaMappingError(
                f"control '{control_name}' match {match_key!r}: {fr_name} must be an integer 0-4, got {level!r}"
            )
        cleaned[fr_name] = level
    return cleaned


def validate_sl_a_mapping(data: Any) -> Dict[str, Any]:
    """Validate a parsed mapping document and return a normalised copy."""
    if not isinstance(data, dict):
        raise SlaMappingError("SL-A mapping must be a YAML mapping")

    requirements = data.get("foundational_requirements")
    if list(requirements or []) != list(FR_ORDER):
        raise SlaMappingError(
            "foundational_requirements must be exactly "
            f"{list(FR_ORDER)} in that order"
        )

    controls = data.get("controls")
    if not isinstance(controls, dict) or not controls:
        raise SlaMappingError("controls must be a non-empty mapping")

    normalised_controls: Dict[str, Any] = {}
    for name, spec in controls.items():
        if not isinstance(spec, dict):
            raise SlaMappingError(f"control '{name}' must be a mapping")
        source = str(spec.get("source", "")).strip().lower()
        if source not in _VALID_SOURCES:
            raise SlaMappingError(
                f"control '{name}': source must be 'model' or 'bom', got {spec.get('source')!r}"
            )
        attribute = spec.get("attribute")
        if not isinstance(attribute, str) or not attribute.strip():
            raise SlaMappingError(f"control '{name}': attribute is required")

        element = spec.get("element")
        if source == "model":
            if not isinstance(element, str) or element.strip().lower() not in _VALID_MODEL_ELEMENTS:
                raise SlaMappingError(
                    f"control '{name}': model controls need element in {sorted(_VALID_MODEL_ELEMENTS)}"
                )
            element = element.strip().lower()
        elif element is not None:
            element = str(element).strip().lower()

        aliases = spec.get("aliases") or []
        if aliases and not isinstance(aliases, list):
            raise SlaMappingError(f"control '{name}': aliases must be a list")

        match = spec.get("match")
        if not isinstance(match, dict) or not match:
            raise SlaMappingError(f"control '{name}': match must be a non-empty mapping")

        normalised_match = {
            _as_match_key(key): _validate_contribution(str(name), key, contrib)
            for key, contrib in match.items()
        }
        normalised_controls[str(name)] = {
            "source": source,
            "element": element,
            "attribute": attribute.strip(),
            "aliases": [str(alias) for alias in aliases],
            "description": spec.get("description", ""),
            "match": normalised_match,
        }

    return {
        "foundational_requirements": list(FR_ORDER),
        "controls": normalised_controls,
    }


def load_sl_a_mapping(path: Optional[Path] = None) -> Dict[str, Any]:
    """Load and validate the SL-A mapping YAML."""
    mapping_path = Path(path) if path is not None else _DEFAULT_MAPPING_PATH
    try:
        raw = yaml.safe_load(mapping_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SlaMappingError(f"cannot read SL-A mapping {mapping_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise SlaMappingError(f"invalid YAML in SL-A mapping {mapping_path}: {exc}") from exc
    return validate_sl_a_mapping(raw)


@cache
def default_sl_a_mapping() -> Dict[str, Any]:
    """Cached loader for the bundled mapping file."""
    return load_sl_a_mapping()


def _lookup_match(spec: Mapping[str, Any], value: Any) -> Optional[Dict[str, int]]:
    if value is None:
        return None
    return spec["match"].get(_as_match_key(value))


def _apply_contribution(estimate: List[int], contrib: Mapping[str, int]) -> None:
    for index, fr_name in enumerate(FR_ORDER):
        if fr_name in contrib:
            estimate[index] = max(estimate[index], contrib[fr_name])


def _bom_for_server(bom_by_server: Optional[Mapping[str, Any]], server_name: str) -> Optional[Mapping[str, Any]]:
    if not bom_by_server:
        return None
    if server_name in bom_by_server:
        return bom_by_server[server_name]
    lowered = server_name.lower()
    for key, value in bom_by_server.items():
        if str(key).lower() == lowered:
            return value
    return None


def estimate_sl_a(
    servers: Iterable[Mapping[str, Any]],
    dataflows: Iterable[Any] = (),
    bom_by_server: Optional[Mapping[str, Any]] = None,
    mapping: Optional[Mapping[str, Any]] = None,
) -> SecurityLevel:
    """Estimate SL-A from explicitly declared controls.

    ``servers`` are ThreatModel server-info dicts. ``dataflows`` are pytm
    Dataflow objects. BOM records are optional and keyed by server name.
    Defaults that the engine would otherwise assume are ignored. An unset
    ``mfa_enabled`` is False and does not count as MFA being present.
    """
    spec = mapping if mapping is not None else default_sl_a_mapping()
    estimate = [0] * FR_COUNT
    server_list = list(servers)

    for control in spec["controls"].values():
        source = control["source"]
        attribute = control["attribute"]
        aliases = tuple(control.get("aliases") or ())

        if source == "model" and control.get("element") == "server":
            for server in server_list:
                if not is_declared(server, attribute, *aliases):
                    continue
                contrib = _lookup_match(control, declared_value(server, attribute, *aliases))
                if contrib:
                    _apply_contribution(estimate, contrib)

        elif source == "model" and control.get("element") == "dataflow":
            for flow in dataflows:
                if not is_declared(flow, attribute, *aliases):
                    continue
                contrib = _lookup_match(control, declared_value(flow, attribute, *aliases))
                if contrib:
                    _apply_contribution(estimate, contrib)

        elif source == "bom":
            for server in server_list:
                bom = _bom_for_server(bom_by_server, str(server.get("name", "")))
                if not bom:
                    continue
                # BOM files only contain fields the author wrote; a missing key is undeclared.
                if attribute not in bom and not any(alias in bom for alias in aliases):
                    continue
                value = bom.get(attribute)
                if value is None:
                    for alias in aliases:
                        if alias in bom:
                            value = bom[alias]
                            break
                contrib = _lookup_match(control, value)
                if contrib:
                    _apply_contribution(estimate, contrib)

    return tuple(estimate)  # type: ignore[return-value]
