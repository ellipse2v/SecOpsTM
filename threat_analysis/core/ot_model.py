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

"""IEC 62443-3-2 zone and conduit helpers for the SecOpsTM model.

Zones are boundaries that declare ``sl_t`` or ``purdue_level``. Security levels
are stored as a 7-tuple over the foundational requirements
(IAC, UC, SI, DC, RDF, TRE, RA). All OT attributes are optional: a model that
omits them keeps the previous behaviour.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, List, Optional, Sequence, Tuple, Union

from threat_analysis.core.dsl_lines import strip_line_comment

# Standard IEC 62443 foundational-requirement order.
FR_ORDER: Tuple[str, ...] = ("IAC", "UC", "SI", "DC", "RDF", "TRE", "RA")
FR_COUNT: int = len(FR_ORDER)

# Purdue levels accepted on a boundary. 3.5 is the ICS DMZ.
PURDUE_LEVELS: Tuple[Union[int, float], ...] = (0, 1, 2, 3, 3.5, 4, 5)
PURDUE_INTEGER_LEVELS: Tuple[int, ...] = (0, 1, 2, 3, 4, 5)

SL_MIN: int = 0
SL_MAX: int = 4

SecurityLevel = Tuple[int, int, int, int, int, int, int]
PurdueLevel = Union[int, float]

# Keys that describe how an element was loaded, not a control the author declared.
_NON_CONTROL_KEYS: frozenset = frozenset({
    "declared_properties",
    "inherited_from",
    "inherited_via",
    "inherited_relayed",
    "boundary",
    "object",
    "name",
    "business_value",
    "original_name",
    "color",
})


class OtModelError(ValueError):
    """Raised when an OT attribute cannot be normalised."""


def declared_property_names(kwargs: dict) -> frozenset:
    """Return the attribute names the author actually wrote."""
    explicit = kwargs.get("declared_properties")
    if explicit is not None:
        return frozenset(explicit)
    return frozenset(k for k in kwargs if k not in _NON_CONTROL_KEYS)


def is_declared(element: Any, attribute: str, *aliases: str) -> bool:
    """True when ``attribute`` (or an alias) was written in the model or BOM.

    An unset ``mfa_enabled`` defaults to False: MFA is never assumed, and
    SL-A estimation must only credit explicit declarations.
    """
    names = (attribute,) + aliases
    declared = _declared_set(element)
    if declared is None:
        return False
    declared_lower = {str(item).lower() for item in declared}
    return any(name.lower() in declared_lower for name in names)


def declared_value(element: Any, attribute: str, *aliases: str) -> Any:
    """Return the declared value of ``attribute``, or ``None`` if it was defaulted."""
    if not is_declared(element, attribute, *aliases):
        return None
    for name in (attribute,) + aliases:
        if isinstance(element, dict):
            if name in element:
                return element[name]
            for key, value in element.items():
                if str(key).lower() == name.lower():
                    return value
        elif hasattr(element, name):
            return getattr(element, name)
    return None


def _declared_set(element: Any) -> Optional[Iterable[Any]]:
    if element is None:
        return None
    if isinstance(element, dict):
        declared = element.get("declared_properties")
        if declared is not None:
            return declared
        return [k for k in element if k not in _NON_CONTROL_KEYS]
    declared = getattr(element, "declared_properties", None)
    if declared is not None:
        return declared
    return None


def normalize_purdue_level(value: Any) -> Optional[PurdueLevel]:
    """Normalise a Purdue level to a canonical int or ``3.5``.

    Accepts numeric and string forms (``3.5``, ``"3.5"``, ``3``, ``"3"``).
    ``None`` stays ``None``. Anything outside the allowed set raises
    :class:`OtModelError`.
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise OtModelError(
            f"invalid purdue_level={value!r} (allowed: {list(PURDUE_LEVELS)})"
        )

    raw = value
    if isinstance(value, str):
        text = value.strip().strip('"').strip("'")
        if not text:
            return None
        try:
            raw = float(text) if "." in text else int(text)
        except ValueError as exc:
            raise OtModelError(
                f"invalid purdue_level={value!r} (allowed: {list(PURDUE_LEVELS)})"
            ) from exc

    if isinstance(raw, float):
        if raw == 3.5:
            return 3.5
        if raw.is_integer() and int(raw) in PURDUE_INTEGER_LEVELS:
            return int(raw)
        raise OtModelError(
            f"invalid purdue_level={value!r} (allowed: {list(PURDUE_LEVELS)})"
        )

    if isinstance(raw, int):
        if raw in PURDUE_INTEGER_LEVELS:
            return raw
        raise OtModelError(
            f"invalid purdue_level={value!r} (allowed: {list(PURDUE_LEVELS)})"
        )

    raise OtModelError(
        f"invalid purdue_level={value!r} (allowed: {list(PURDUE_LEVELS)})"
    )


def normalize_security_level(value: Any, field_name: str = "sl_t") -> Optional[SecurityLevel]:
    """Normalise a security level to a 7-tuple of ints in ``0..4``.

    Accepts a scalar (``2`` or ``"2"``), a list (``[3,3,3,2,2,2,3]``), or the
    quoted alias (``"3,3,3,2,2,2,3"``). A scalar ``n`` becomes ``(n,) * 7``.
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise OtModelError(
            f"invalid {field_name}={value!r} (expected an integer 0-4 or a 7-value vector)"
        )

    if isinstance(value, str):
        text = value.strip().strip('"').strip("'")
        if not text:
            return None
        if "," in text:
            parts = [part.strip() for part in text.split(",")]
            return _vector_from_parts(parts, field_name, value)
        return _scalar_to_vector(_parse_sl_int(text, field_name, value))

    if isinstance(value, (list, tuple)):
        return _vector_from_parts(list(value), field_name, value)

    if isinstance(value, (int, float)):
        return _scalar_to_vector(_parse_sl_int(value, field_name, value))

    raise OtModelError(
        f"invalid {field_name}={value!r} (expected an integer 0-4 or a 7-value vector)"
    )


def _vector_from_parts(parts: Sequence[Any], field_name: str, original: Any) -> SecurityLevel:
    if len(parts) != FR_COUNT:
        raise OtModelError(
            f"invalid {field_name}={original!r}: vector must have exactly "
            f"{FR_COUNT} entries ({', '.join(FR_ORDER)}), got {len(parts)}"
        )
    values = tuple(_parse_sl_int(part, field_name, original) for part in parts)
    return values  # type: ignore[return-value]


def _scalar_to_vector(level: int) -> SecurityLevel:
    return (level, level, level, level, level, level, level)


def _parse_sl_int(value: Any, field_name: str, original: Any) -> int:
    if isinstance(value, bool) or value is None or value == "":
        raise OtModelError(
            f"invalid {field_name}={original!r}: each value must be an integer 0-4"
        )
    if isinstance(value, str):
        text = value.strip().strip('"').strip("'")
        try:
            if "." in text:
                as_float = float(text)
                if not as_float.is_integer():
                    raise OtModelError(
                        f"invalid {field_name}={original!r}: each value must be an integer 0-4"
                    )
                value = int(as_float)
            else:
                value = int(text)
        except ValueError as exc:
            raise OtModelError(
                f"invalid {field_name}={original!r}: each value must be an integer 0-4"
            ) from exc
    elif isinstance(value, float):
        if not value.is_integer():
            raise OtModelError(
                f"invalid {field_name}={original!r}: each value must be an integer 0-4"
            )
        value = int(value)
    elif not isinstance(value, int):
        raise OtModelError(
            f"invalid {field_name}={original!r}: each value must be an integer 0-4"
        )

    if value < SL_MIN or value > SL_MAX:
        raise OtModelError(
            f"invalid {field_name}={original!r}: each value must be an integer 0-4"
        )
    return value


def normalize_zone_owner(value: Any) -> Optional[str]:
    """Return a stripped owner string, or ``None`` when unset."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def boundary_is_zone(boundary: Any) -> bool:
    """A boundary is a zone when ``sl_t`` or ``purdue_level`` is set.

    ``boundary`` may be a SecOpsBoundary, a boundary-info dict, or any object
    exposing those attributes. PR 2 uses this to decide which crossings need
    a declared conduit.
    """
    if boundary is None:
        return False
    if isinstance(boundary, dict):
        inner = boundary.get("boundary", boundary)
        sl_t = boundary.get("sl_t", getattr(inner, "sl_t", None))
        purdue = boundary.get("purdue_level", getattr(inner, "purdue_level", None))
        return sl_t is not None or purdue is not None
    return getattr(boundary, "sl_t", None) is not None or getattr(boundary, "purdue_level", None) is not None


def apply_ot_boundary_attrs(target: Any, props: dict, errors: list, owner_label: str) -> None:
    """Normalise OT attributes onto ``target`` and ``props``.

    Invalid values append a message to ``errors`` and leave the attribute unset
    so a later validator pass can still report the original problem.
    """
    purdue_raw = props.get("purdue_level", getattr(target, "purdue_level", None))
    sl_t_raw = props.get("sl_t", getattr(target, "sl_t", None))
    sl_a_raw = props.get("sl_a", getattr(target, "sl_a", None))
    owner_raw = props.get("zone_owner", getattr(target, "zone_owner", None))

    try:
        purdue = normalize_purdue_level(purdue_raw) if "purdue_level" in props or purdue_raw is not None else None
    except OtModelError as exc:
        errors.append(f"{owner_label}: {exc}")
        purdue = None

    try:
        sl_t = normalize_security_level(sl_t_raw, "sl_t") if "sl_t" in props or sl_t_raw is not None else None
    except OtModelError as exc:
        errors.append(f"{owner_label}: {exc}")
        sl_t = None

    try:
        sl_a = normalize_security_level(sl_a_raw, "sl_a") if "sl_a" in props or sl_a_raw is not None else None
    except OtModelError as exc:
        errors.append(f"{owner_label}: {exc}")
        sl_a = None

    owner = normalize_zone_owner(owner_raw)

    for obj in (target, props):
        if obj is None:
            continue
        if isinstance(obj, dict):
            obj["purdue_level"] = purdue
            obj["sl_t"] = sl_t
            obj["sl_a"] = sl_a
            obj["zone_owner"] = owner
        else:
            obj.purdue_level = purdue
            obj.sl_t = sl_t
            obj.sl_a = sl_a
            obj.zone_owner = owner


_SL_KEY_RE = re.compile(r"^([A-Za-z_][\w_]*)\s*=\s*(.*)$", re.DOTALL)


def _split_dsl_tokens(params_str: str) -> List[str]:
    """Split a DSL attribute string on commas outside quotes and brackets."""
    cleaned = strip_line_comment(params_str).replace("\n", ",").replace("\r", ",")
    tokens: List[str] = []
    buf: List[str] = []
    in_quotes = False
    depth = 0
    for ch in cleaned:
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
        elif not in_quotes and ch == "[":
            depth += 1
            buf.append(ch)
        elif not in_quotes and ch == "]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and not in_quotes and depth == 0:
            token = "".join(buf).strip()
            if token:
                tokens.append(token)
            buf = []
        else:
            buf.append(ch)
    token = "".join(buf).strip()
    if token:
        tokens.append(token)
    return tokens


def unquoted_sl_vector_errors(
    params_str: str,
    owner_label: str,
    line_no: Optional[int] = None,
) -> List[str]:
    """Errors for ``sl_t`` / ``sl_a`` written as bare comma-separated tokens.

    The DSL splits attributes on commas, so ``sl_t=3,3,3,2,2,2,3`` keeps only
    the first number and drops the rest. That form is invalid: a vector must
    be a list or a quoted string.
    """
    errors: List[str] = []
    tokens = _split_dsl_tokens(params_str)
    i = 0
    while i < len(tokens):
        match = _SL_KEY_RE.match(tokens[i])
        if not match:
            i += 1
            continue
        key, value = match.group(1), match.group(2).strip()
        field = key.lower()
        if field not in ("sl_t", "sl_a") or value.startswith('"') or value.startswith("["):
            i += 1
            continue
        bare: List[str] = []
        j = i + 1
        while j < len(tokens) and not _SL_KEY_RE.match(tokens[j]):
            bare.append(tokens[j])
            j += 1
        if bare:
            written = ",".join([value] + bare)
            where = owner_label if line_no is None else f"{owner_label} line {line_no}"
            errors.append(
                f"{where}: unquoted {field}={written} is not valid; "
                f'use {field}=[{written}] or {field}="{written}"'
            )
            i = j
            continue
        i += 1
    return errors


def drop_unquoted_sl_fields(params: dict, params_str: str) -> None:
    """Remove truncated ``sl_t`` / ``sl_a`` values left by an unquoted vector."""
    for message in unquoted_sl_vector_errors(params_str, "element"):
        for field in ("sl_t", "sl_a"):
            if f"unquoted {field}=" in message:
                params.pop(field, None)


def sl_a_without_sl_t_warning(owner_label: str, sl_t: Any, sl_a: Any) -> Optional[str]:
    """Warning text when SL-A is stated without a target, else ``None``."""
    if sl_a is not None and sl_t is None:
        return f"{owner_label}: sl_a is set without sl_t"
    return None
