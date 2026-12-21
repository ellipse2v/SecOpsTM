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

"""Grounding check for LLM-generated per-component STRIDE threats.

The debate evaluation (docs/evaluation.md) showed an LLM's self-reported numeric
score does not reproduce and should not be trusted. The same applies to a
generated threat's ``confidence`` field. This module derives a confidence from
what the threat actually gets right about the modelled component, and flags the
claims it cannot have grounded (a CVE in a STRIDE threat — the STRIDE prompt is
never given CVE data; a technology the component's tags contradict).

Pure, offline, no LLM. Consumed by ``AIService._apply_threats_to_element``.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

from threat_analysis.core.stride_constants import STRIDE_CATEGORIES

# Confidence is reported on a fixed grid, not a free 0.0–1.0 float. One step per signal:
# a threshold of 0.75 keeps three signals or more, a threshold of 0.7 keeps two.
_CONF_GRID = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{3,7}\b", re.IGNORECASE)
# Anything CVE-shaped whose digits are not digits (CVE-2023-XXXX, CVE-YYYY-NNNN), and
# ATT&CK ids with the same defect (T1XXX). No real identifier can match.
_PLACEHOLDER_RE = re.compile(
    r"\bCVE-(?!\d{4}-\d{4,7}\b)[0-9A-Z?#*]+-[0-9A-Z?#*]+|\bT1[0-9]{0,3}X{1,3}\b",
    re.IGNORECASE,
)
_PLACEHOLDER_TEXT = "[unverified identifier removed]"

# A title that claims no encryption over a description that says there is some.
_NO_ENCRYPTION_RE = re.compile(r"\b(?:unencrypted|plain-?text|clear-?text|non-encrypted)\b")
_ENCRYPTED_RE = re.compile(
    r"(?<!not )(?<!un)(?<!non-)\b(?:encrypted|ipsec|tls)\b(?! (?:is|are) (?:not|absent|missing|disabled))"
)
_CAPEC_RE = re.compile(r"^CAPEC-\d+$", re.IGNORECASE)

# Cross-domain technology keywords. If the component's tags name one stack and the
# threat text is clearly about a different one, that is a grounding violation
# (the STRIDE system prompt explicitly forbids extrapolating stacks).
_TECH_DOMAINS: Dict[str, tuple] = {
    "kubernetes": ("kubernetes", "k8s", "kubectl", "kube-", "helm chart", "kubelet"),
    "docker": ("docker", "dockerfile", "container escape", "container runtime"),
    "aws": ("aws ", "s3 bucket", "iam role", "lambda function", " ec2", "cloudtrail", "sts assume"),
    "azure": (" azure", "entra id", "azure ad", "managed identity"),
    "gcp": ("gcp ", "google cloud", " gke", "gcs bucket"),
    "windows-ad": ("active directory", "kerberos", "ntlm", "domain controller", "group policy"),
}

# protocols the grounding block can name, used for the "real connected protocol" signal
_PROTOCOLS = ("https", "http", "ssh", "sql", "grpc", "amqp", "ldap", "smb", "rdp", "mqtt", "dns", "ftp")

# Defects an LLM likes to assume. The model has to mention them, otherwise they are invented.
_INVENTED_DEFECTS = (
    ("default credentials", re.compile(r"\b(?:factory[- ])?default (?:admin\w*|account|credential|password)|default\b.{0,20}\bcredentials")),
    ("hard-coded secrets", re.compile(r"\bhard-?coded\b")),
    ("plaintext storage", re.compile(r"\bstor(?:es?|ed|ing)\b.{0,60}\b(?:plain-?text|unencrypted|clear-?text)|\b(?:plain-?text|unencrypted)\b.{0,40}\b(?:secrets?|credentials|configuration files?|logs?)\b")),
    ("verbose errors or debug logs", re.compile(r"\b(?:debug (?:verbosity|logs?|mode)|stack traces?|verbose error|error (?:responses?|messages?) leak)")),
    ("absent controls", re.compile(r"\bno (?:authentication |security controls? )?declared\b|\bno declared\b")),
)

# "If the bucket is misconfigured...", "does not validate its input": true of any component of
# any system, so it says nothing about this one.
_HYPOTHETICAL_DEFECT_RE = re.compile(
    r"\b(?:if|when|unless)\b[^.]{0,140}\b(?:misconfigur\w*|lacks?|without|overly|excessive|does not|do not"
    r"|is not|are not|fails? to|too broad|broad|permissive|accidentally|leaked|not enforced|unvalidated|enabled)\b"
    r"|\bwithout (?:proper|sufficient|adequate|strict|mandatory)\b|\bmisconfigur|\bunvalidated\b"
    r"|\bno input validation\b|\b(?:does not|doesn't) (?:validate|sanitize|enforce|verify)\b"
)


@dataclass
class GroundingResult:
    confidence: float
    flags: List[str] = field(default_factory=list)
    signals: List[str] = field(default_factory=list)


def _snap(value: float) -> float:
    return round(max(_CONF_GRID[0], min(_CONF_GRID[-1], value)), 1)


def contains_placeholder(value: Any) -> bool:
    """True if any string inside ``value`` holds a placeholder identifier."""
    if isinstance(value, str):
        return _PLACEHOLDER_RE.search(value) is not None
    if isinstance(value, dict):
        return any(contains_placeholder(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(contains_placeholder(v) for v in value)
    return False


def cites_cve(value: Any) -> bool:
    """True if a threat cites a CVE: the LLM is given none, so it made it up."""
    return _CVE_RE.search(str(value)) is not None


def scrub_placeholders(value: Any) -> Any:
    """Copy of ``value`` with placeholder identifiers replaced, for prose worth keeping."""
    if isinstance(value, str):
        return _PLACEHOLDER_RE.sub(_PLACEHOLDER_TEXT, value)
    if isinstance(value, dict):
        return {k: scrub_placeholders(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_placeholders(v) for v in value]
    return value


def _component_facts(details: Dict[str, Any]) -> str:
    keys = ("description", "security_controls", "extra_properties", "inbound_flows",
            "outbound_flows", "technology_tags", "authentication")
    return " ".join(str(details.get(k) or "") for k in keys).lower()


def has_evidence(threat_json: Dict[str, Any], component_details: Dict[str, Any]) -> bool:
    """True if the threat's evidence names something this component is connected to."""
    evidence = str(threat_json.get("evidence") or "").lower()
    return any(
        re.search(rf"(?<!\w){re.escape(str(name).lower())}(?!\w)", evidence)
        for name in component_details.get("connected_names") or [] if name
    )


def score_grounding(threat_json: Dict[str, Any], component_details: Dict[str, Any]) -> GroundingResult:
    """Derive a grounded confidence + flags/signals for one generated threat."""
    text = " ".join(
        str(threat_json.get(k, "")) for k in ("title", "description", "attack_scenario")
    ).lower()
    flags: List[str] = []
    signals: List[str] = []

    # ── flags: claims the threat cannot have grounded ────────────────────────
    for cve in sorted({m.upper() for m in _CVE_RE.findall(text)}):
        flags.append(f"cites {cve} — per-component STRIDE analysis is not CVE-grounded")

    tags = str(component_details.get("technology_tags") or "").lower().strip()
    if tags and tags != "n/a":
        # the component declares a specific stack — a threat about a cloud /
        # orchestration domain whose name is nowhere in the tags is extrapolation,
        # which the STRIDE system prompt explicitly forbids. The component type counts
        # as part of its stack (a domain-controller is Active Directory), and tags are
        # compared with "-"/"_" as spaces ("active-directory" names "active directory").
        own_stack = re.sub(r"[-_]", " ", f"{tags} {component_details.get('type') or ''}".lower())
        for d, kws in _TECH_DOMAINS.items():
            if d in tags or any(k.strip() in own_stack for k in kws):
                continue  # the component genuinely is this
            if any(k in text for k in kws):
                flags.append(f"references {d} but component tech tags are '{tags}'")

    title = str(threat_json.get("title", "")).lower()
    body = " ".join(
        str(threat_json.get(k, "")) for k in ("description", "attack_scenario")
    ).lower()
    if _NO_ENCRYPTION_RE.search(title) and _ENCRYPTED_RE.search(body):
        flags.append("title claims no encryption but the text describes encryption")

    if str(threat_json.get("category", "")) not in STRIDE_CATEGORIES:
        flags.append(f"category '{threat_json.get('category')}' is not a STRIDE category")

    facts = _component_facts(component_details)
    for label, pattern in _INVENTED_DEFECTS:
        if pattern.search(text) and not pattern.search(facts):
            flags.append(f"assumes {label}, which the model does not state")

    if _HYPOTHETICAL_DEFECT_RE.search(f"{title}. {str(threat_json.get('description', '')).lower()}"):
        flags.append("rests on a hypothetical misconfiguration")

    if "connected_names" in component_details and not has_evidence(threat_json, component_details):
        flags.append("names no connected component, dataflow or data item of the model")

    # ── signals: facts about the modelled component the threat gets right ────
    if str(threat_json.get("category", "")) in STRIDE_CATEGORIES:
        signals.append("valid STRIDE category")

    if any(_CAPEC_RE.match(str(c)) for c in (threat_json.get("capec_ids") or [])):
        signals.append("cites a CAPEC id")

    # the candidate list is derived from this component's type and attributes, so a
    # technique taken from it ties the threat to the component, unlike a CAPEC id
    candidate_ids = set(component_details.get("attack_candidate_ids") or [])
    if candidate_ids & {str(i) for i in (threat_json.get("attack_ids") or [])}:
        signals.append("uses a candidate ATT&CK technique")

    controls = str(component_details.get("security_controls") or "").lower()
    for marker, kw in (("waf: no", "waf"), ("ids: no", "ids"), ("ips: no", "ips"),
                       ("mfa: no", "mfa")):
        if marker in controls and re.search(rf"\b{kw}\b", text):
            signals.append(f"targets a real control gap ({kw})")

    flows = (
        str(component_details.get("inbound_flows") or "")
        + " " + str(component_details.get("outbound_flows") or "")
    ).lower()
    if any(p in flows and p in text for p in _PROTOCOLS):
        signals.append("uses a real connected protocol")

    if component_details.get("is_public") and any(
        w in text for w in ("internet", "publicly", "public-facing", "exposed", "unauthenticated")
    ):
        signals.append("consistent with is_public")

    boundary = str(component_details.get("trust_boundary") or "").lower()
    if "untrusted" in boundary and any(w in text for w in ("untrusted", "lateral", "pivot", "boundary")):
        signals.append("consistent with the trust boundary")

    raw = 0.5 + 0.1 * min(len(set(signals)), 4) - 0.2 * len(flags)
    return GroundingResult(
        confidence=_snap(raw),
        flags=flags,
        signals=sorted(set(signals)),
    )
