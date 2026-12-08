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

"""Second-order threats: what a first threat makes possible next door.

A rule threat is about one element. Some of them hand the attacker something
reusable (technique grants in config/technique_states.yaml): credentials taken on a
server work on the servers it logs in to; an interception position on a flow lets the
attacker alter, not only read, that flow. This module turns those grants into
follow-on threats on the neighbouring element, marked "(Chained)", so the report
shows the step that an attack path would take next.

Same reasoning as the derivation rules of logic-based attack graphs (MulVAL, Ou et
al., USENIX Security 2005: a privilege on one host plus a trust relation gives a
privilege on the next) and as the state-driven planning of 2026 pentest agents
(PentestGPT v2, https://arxiv.org/abs/2602.17622).

Kept narrow on purpose (precision over recall, see tooling/eval/gold/threats.yaml):
  - credentials gained by a threat on server X + an authenticated flow X → server Y
    → Spoofing on Y with T1078 (Valid Accounts);
  - mitm gained on flow F by an interception (Information Disclosure) threat →
    Tampering on F with T1565.002, unless F already has a Tampering threat.
One chained threat per (source, target) pair.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List

from threat_analysis.core.technique_states import grants

CHAINED_PREFIX = "(Chained)"


# Too generic to start a chain: "insecure configuration may expose credentials"
# fires on most servers and would chain to every neighbour.
_WEAK_CAUSES = frozenset({"T1552"})


def _grants_of(threat: Dict[str, Any]) -> set:
    out: set = set()
    for tid in threat.get("attack_ids") or []:
        if str(tid).split(".")[0] not in _WEAK_CAUSES:
            out.update(grants(str(tid)))
    return out


def _name(element: Any) -> str:
    return str(getattr(element, "name", "") or "")


def second_order_threats(
    threats: List[Dict[str, Any]],
    servers: Iterable[Dict[str, Any]],
    dataflows: Iterable[Any],
    is_authenticated: Callable[[Any], bool],
) -> List[Dict[str, Any]]:
    """Follow-on threats (dicts without id) from the first-order ``threats``."""
    server_names = {s.get("name") for s in servers if isinstance(s, dict)}
    flows = list(dataflows)
    flow_names = {str(getattr(f, "name", "") or "") for f in flows}

    by_component: Dict[str, List[Dict[str, Any]]] = {}
    for t in threats:
        by_component.setdefault(t.get("component"), []).append(t)

    out: List[Dict[str, Any]] = []
    seen: set = set()

    # Credentials taken on a server, reused on the servers it authenticates to.
    for flow in flows:
        src, dst = _name(flow.source), _name(flow.sink)
        if src not in server_names or dst not in server_names or src == dst:
            continue
        if not is_authenticated(flow) or (src, dst) in seen:
            continue
        cause = next(
            (t for t in by_component.get(src, []) if "credentials" in _grants_of(t)), None
        )
        if cause is None:
            continue
        seen.add((src, dst))
        out.append({
            "component": dst,
            "description": (
                f"{CHAINED_PREFIX} Credentials obtained on {src} "
                f"({cause['description'].rstrip('.')}) are reused to authenticate to "
                f"{dst} over {getattr(flow, 'name', '') or 'its dataflow'}."
            ),
            "stride_category": "Spoofing",
            "impact": int(cause.get("impact", 3) or 3),
            "likelihood": max(1, int(cause.get("likelihood", 3) or 3) - 1),
            "mitigations": [
                "Use a different account for each connection between servers, valid only from its usual source",
                "Replace stored passwords with short-lived credentials or a managed identity",
            ],
            "capec_ids": [],
            "attack_ids": ["T1078"],
        })

    # Interception position on a flow → the attacker can also alter it.
    for flow_name in sorted(n for n in flow_names if n):
        flow_threats = by_component.get(flow_name, [])
        # Interception threats only (Information Disclosure on the channel): a
        # spoofing rule tagged T1557 says the flow lacks authentication, not that
        # someone sits on the path.
        cause = next((t for t in flow_threats if "mitm" in _grants_of(t)
                      and t.get("stride_category") == "Information Disclosure"), None)
        if cause is None or (flow_name, flow_name) in seen:
            continue
        if any(t.get("stride_category") == "Tampering" for t in flow_threats):
            continue
        seen.add((flow_name, flow_name))
        out.append({
            "component": flow_name,
            "description": (
                f"{CHAINED_PREFIX} An attacker in the middle of {flow_name} "
                f"({cause['description'].rstrip('.')}) can also modify the data in transit."
            ),
            "stride_category": "Tampering",
            "impact": int(cause.get("impact", 3) or 3),
            "likelihood": max(1, int(cause.get("likelihood", 3) or 3) - 1),
            "mitigations": [
                "Protect the integrity of the messages: authenticated encryption on the link, or signed messages",
            ],
            "capec_ids": [],
            "attack_ids": ["T1565.002"],
        })
    return out
