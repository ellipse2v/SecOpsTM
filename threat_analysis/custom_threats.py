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

from .threat_rules import THREAT_RULES
from typing import Dict, List
import logging
import re

_CLOUD = re.compile(r"\b(aws|amazon|azure|gcp|google cloud)\b", re.IGNORECASE)
_CLOUD_VM = re.compile(r"\b(ec2|vm|vms|virtual machines?|instances?|compute engine)\b", re.IGNORECASE)
_PASS_THROUGH = ("load-balancer", "cdn", "waf", "firewall")
# Dataflow protocols by medium, compared without punctuation ("Wi-Fi" -> "wifi").
_WIFI = frozenset({"wifi", "wlan"})
_RADIO = frozenset({
    "rf", "radio", "vhf", "uhf", "hf", "satcom", "adsb", "ais", "acars", "cpdlc", "bluetooth", "ble",
    "zigbee", "zwave", "lora", "lorawan", "cellular", "4g", "5g", "lte",
})
# Carried by radio between two zones, by a wire inside one.
_RADIO_BETWEEN_ZONES = frozenset({"mavlink", "ccsds"})
_GNSS = frozenset({"gnss", "gps", "galileo", "glonass", "sbas"})
_SOFTWARE = re.compile(r"firmware|software|update|package", re.IGNORECASE)
# "file" and "inprocess": a process reading its own disk or memory, which no one intercepts.
_LOCAL = frozenset({"local", "console", "keyboard", "inperson", "file", "inprocess", "ipc", "loopback"})
# Servers whose job is to keep data (integrity=critical is about what they hold).
_DATA_STORES = frozenset({
    "database", "sql", "nosql", "file-server", "object-storage", "backup", "repository", "cache",
    "message-broker", "data-warehouse", "data-lakehouse", "data-historian", "historian", "s3-bucket",
    "container-registry",
})
_WEB_SOURCES = ("web-server", "app-server", "faas", "client-browser", "mobile-application")

class RuleBasedThreatGenerator:
    """
    A class to generate threats for a given threat model based on a set of expressive rules.
    The engine can handle nested property checks (e.g., 'source.boundary.isTrusted').
    """
    def __init__(self, threat_model):
        self.threat_model = threat_model
        self.threats = []
        self.id_counter = 1
        # P3: pre-split universal rules (conditions={}) from conditional rules so the
        # inner loop never calls _matches() for the always-true case.
        self._rules_universal: Dict[str, list] = {}
        self._rules_conditional: Dict[str, list] = {}
        for key, rule_list in THREAT_RULES.items():
            universal = [r for r in rule_list if not r.get("conditions")]
            conditional = [r for r in rule_list if r.get("conditions")]
            self._rules_universal[key] = universal
            self._rules_conditional[key] = conditional
        # A dataflow's source/sink is a pytm object, but the DSL attributes (type, boundary,
        # ...) live in the server/actor props dict. Map one to the other so conditions like
        # 'sink.type' resolve.
        self._props_by_element = {
            id(props["object"]): props
            for props in list(getattr(threat_model, "servers", []) or []) + list(getattr(threat_model, "actors", []) or [])
            if isinstance(props, dict) and props.get("object") is not None
        }

        self._actor_ids = {
            id(a["object"]) for a in getattr(threat_model, "actors", []) or []
            if isinstance(a, dict) and a.get("object") is not None
        }

    def _add_threat(self, component_name, description, stride_category, impact, likelihood, mitigations=None, capec_ids=None, attack_ids=None):
        threat = {
            "id": self.id_counter,
            "component": component_name,
            "description": description,
            "stride_category": stride_category,
            "impact": impact,
            "likelihood": likelihood,
            "mitigations": mitigations or [],
            "capec_ids": capec_ids or [],
            "attack_ids": attack_ids or [],
        }
        self.threats.append(threat)
        self.id_counter += 1

    def _lookup(self, value, part):
        """Reads one attribute from a props dict (falling back to its pytm object) or an object."""
        if isinstance(value, dict):
            found = value.get(part)
            if found is None and value.get("object") is not None:
                found = getattr(value["object"], part, None)
        else:
            found = getattr(value, part, None)
        return self._props_by_element.get(id(found), found)

    def _get_property(self, component, key):
        """Gets a property from a component, handling dot notation for nested objects.

        A set or list on the path (a dataflow's DataSet) yields the list of each item's value.
        """
        value = component
        parts = key.split('.')
        try:
            for i, part in enumerate(parts):
                if isinstance(value, (set, frozenset, list, tuple)):
                    rest = '.'.join(parts[i:])
                    values = [self._get_property(item, rest) for item in value]
                    return [v for v in values if v is not None] or None
                value = self._lookup(value, part)
                if value is None:
                    return None
        except AttributeError:
            return None
        return value

    @staticmethod
    def _normalize(value):
        """Lowercases strings and treats '_' and '-' as equivalent, like `secopstm validate`."""
        if hasattr(value, 'name') and not isinstance(value, (str, dict)):
            value = value.name
        if isinstance(value, str):
            return value.strip().lower().replace('_', '-')
        return value

    def _is_authenticated(self, flow) -> bool:
        """A flow is authenticated if is_authenticated=True or it declares an authentication method."""
        if self._get_property(flow, 'is_authenticated') is True:
            return True
        method = self._get_property(flow, 'authentication')
        return isinstance(method, str) and method.strip().lower() not in ('', 'none')

    def _is_cloud_managed(self, server) -> bool:
        """A service whose host and network the cloud provider runs (not a virtual machine)."""
        if self._normalize(self._get_property(server, 'machine')) in ('saas', 'serverless'):
            return True
        text = f"{self._get_property(server, 'name')} {self._get_property(server, 'description')}"
        return bool(_CLOUD.search(text)) and not _CLOUD_VM.search(text)

    def _is_fed_by_web_app(self, server) -> bool:
        """A web application, or a browser or actor directly, sends data to this server."""
        return any(
            id(flow.source) in self._actor_ids
            or self._normalize(self._get_property(flow, 'source.type')) in _WEB_SOURCES
            for flow in self._flows_into(server)
        )

    def _is_exposed(self, server, _seen=()) -> bool:
        """Declared internet_facing, or called by an actor or browser of an untrusted boundary,
        directly or through a load balancer, CDN, WAF or firewall."""
        declared = self._get_property(server, 'internet_facing')
        if isinstance(declared, (bool, str)) and declared != '':
            return self._normalize(declared) in (True, 'true')
        for flow in self._flows_into(server):
            if getattr(flow, 'relayed', False):
                continue  # actor's data forwarded by another component (sub-model inheritance)
            source_type = self._normalize(self._get_property(flow, 'source.type'))
            if id(flow.source) in self._actor_ids or source_type in ('client-browser', 'mobile-application'):
                boundary = self._get_property(flow, 'source.inBoundary')
                if boundary is not None and not getattr(boundary, 'isTrusted', False):
                    return True
            elif source_type in _PASS_THROUGH and id(flow.source) not in _seen:
                proxy = self._props_by_element.get(id(flow.source))
                if proxy and self._is_exposed(proxy, (*_seen, id(flow.source))):
                    return True
        return False

    def _flows_into(self, server):
        target = server.get('object') if isinstance(server, dict) else server
        return [f for f in self.threat_model.dataflows if target is not None and f.sink is target]

    def _sends_logs(self, server) -> bool:
        """A dataflow links this server to a SIEM or monitoring system, or carries syslog from it."""
        target = server.get('object') if isinstance(server, dict) else server
        collectors = ('siem', 'monitoring', 'log-server')
        for flow in self.threat_model.dataflows:
            if flow.source is target and (
                self._normalize(self._get_property(flow, 'sink.type')) in collectors
                or self._normalize(self._get_property(flow, 'protocol')) == 'syslog'
            ):
                return True
            if flow.sink is target and self._normalize(self._get_property(flow, 'source.type')) in collectors:
                return True
        return False

    def _protocol_words(self, flow) -> set:
        protocol = str(self._get_property(flow, 'protocol') or '').lower()
        return {re.sub(r'[^a-z0-9]', '', w) for w in re.split(r'[\s/,+()]+', protocol)}

    def _open_feed(self, flow):
        """'asterix' or 'nmea' for a surveillance or navigation feed that nothing protects."""
        if self._get_property(flow, 'is_encrypted') is True or self._is_authenticated(flow):
            return None
        words = self._protocol_words(flow)
        return next((f for f in ('asterix', 'nmea') if any(w.startswith(f) for w in words)), None)

    def _medium(self, flow) -> str:
        """What carries the flow, from its protocol: gnss, wifi, radio, local or network."""
        words = self._protocol_words(flow)
        if words & _GNSS:
            return 'gnss'
        if words & _WIFI or any(w.startswith('80211') for w in words):
            return 'wifi'
        if words & _RADIO:
            return 'radio'
        if words & _RADIO_BETWEEN_ZONES:
            source, sink = (self._get_property(flow, f'{end}.inBoundary') for end in ('source', 'sink'))
            if source is not sink:
                return 'radio'
        return 'local' if words & _LOCAL else 'network'

    @staticmethod
    def _link_ends(flow) -> frozenset:
        """The two ends of a flow. A sub-model end counts with the component the flow names
        in it (to_component= / from_component=): the ADS-B and multilateration receptions
        of an aircraft by the ground segment are two radio links, not one."""
        return frozenset((
            (id(flow.source), str(getattr(flow, 'from_component', '') or '').strip().lower()),
            (id(flow.sink), str(getattr(flow, 'to_component', '') or '').strip().lower()),
        ))

    def _is_first_of_link(self, flow) -> bool:
        """First flow between its two ends on this medium: a link is jammed once, not per direction."""
        ends, medium = self._link_ends(flow), self._medium(flow)
        for other in self.threat_model.dataflows:
            if self._link_ends(other) == ends and self._medium(other) == medium:
                return other is flow
        return True

    def _carries_private_data(self, flow) -> bool:
        """The flow declares at least one data item that is not PUBLIC."""
        return any(self._normalize(c) != 'public' for c in self._get_property(flow, 'data.classification') or [])

    def _zone_props(self, server) -> dict:
        """The DSL attributes of the boundary holding the server ({} when none)."""
        boundary = self._get_property(server, 'inBoundary') if not isinstance(server, dict) else \
            getattr(server.get('object'), 'inBoundary', None)
        for props in (getattr(self.threat_model, 'boundaries', {}) or {}).values():
            if isinstance(props, dict) and props.get('boundary') is boundary and boundary is not None:
                return props
        return {}

    def _data_flag(self, flow, *flags) -> bool:
        """One of the flow's data items declares one of these boolean flags (isPII...)."""
        for flag in flags:
            values = self._get_property(flow, f'data.{flag}') or []
            values = values if isinstance(values, list) else [values]
            if any(self._normalize(v) in (True, 'true') for v in values):
                return True
        return False

    def _carries_secrets(self, flow) -> bool:
        """The flow carries passwords, keys or tokens: data type credentials/secret, or a
        data item declaring isPassword, isCryptographicKey or isCredentials."""
        types = self._get_property(flow, 'data.type') or []
        types = types if isinstance(types, list) else [types]
        if any(self._normalize(t) in ('credentials', 'secret') for t in types):
            return True
        return self._data_flag(flow, 'isPassword', 'isCryptographicKey', 'isCredentials')

    def _stored_data(self, server, flag) -> List[str]:
        """Names of the data items listing this server in storage_location and declaring flag."""
        def compact(text) -> str:  # "Primary DB", "PrimaryDB" and '"Primary DB"' are one name
            return re.sub(r'[^a-z0-9]', '', str(text).lower())

        name = compact(self._get_property(server, 'name') or '')
        found = []
        for data in (getattr(self.threat_model, 'data_objects', {}) or {}).values():
            places = getattr(data, 'storage_location', None) or []
            places = [places] if isinstance(places, str) else places
            if name and name in {compact(p) for p in places} \
                    and self._normalize(getattr(data, flag, False)) in (True, 'true'):
                found.append(str(data.name))
        return found

    def _carries_software(self, flow) -> bool:
        """The flow carries a data item named as software (firmware, software, update, package)."""
        names = self._get_property(flow, 'data.name') or []
        names = names if isinstance(names, list) else [names]
        return any(_SOFTWARE.search(str(n)) for n in names)

    def _is_excluded(self, component, unless) -> bool:
        options = unless if isinstance(unless, list) else [unless]
        return any(o and self._matches(component, o) for o in options)

    def _matches(self, component, conditions):
        """
        Checks if a component's properties match the given conditions, supporting dot notation
        and special computed conditions.
        """
        if not conditions:
            return True

        for key, expected_value in conditions.items():
            # Handle special computed conditions first
            if key == 'crosses_trust_boundary':
                source_boundary = self._get_property(component, 'source.inBoundary')
                sink_boundary = self._get_property(component, 'sink.inBoundary')
                if not source_boundary or not sink_boundary:
                    return False # Cannot determine if boundaries are crossed
                
                is_crossing = source_boundary.isTrusted != sink_boundary.isTrusted
                if is_crossing != expected_value:
                    return False
                continue # Move to the next condition

            if key == 'contains_sensitive_data':
                classifications = self._get_property(component, 'data.classification') or []
                has_sensitive = any(
                    self._normalize(c) in ('secret', 'top-secret', 'sensitive')
                    for c in classifications
                ) or self._data_flag(component, 'isPII', 'isConfidentialityCritical')
                if has_sensitive != expected_value:
                    return False
                continue # Move to the next condition

            if key == 'carries_secrets':
                if self._carries_secrets(component) != expected_value:
                    return False
                continue

            if key == 'integrity_critical_data':
                if self._data_flag(component, 'isIntegrityCritical') != expected_value:
                    return False
                continue

            if key.startswith('zone.'):
                # An attribute of the boundary the server sits in (segmentation=none...)
                zone = self._zone_props(component)
                if self._normalize(zone.get(key[5:])) != self._normalize(expected_value):
                    return False
                continue

            if key == 'data_store':
                is_store = self._normalize(self._get_property(component, 'type')) in _DATA_STORES
                if is_store != expected_value:
                    return False
                continue

            if key == 'stores_personal_data':
                if bool(self._stored_data(component, 'isPII')) != expected_value:
                    return False
                continue

            if key == 'cloud_managed':
                if self._is_cloud_managed(component) != expected_value:
                    return False
                continue

            if key == 'exposed':
                if self._is_exposed(component) != expected_value:
                    return False
                continue

            if key == 'logs_collected':
                if self._sends_logs(component) != expected_value:
                    return False
                continue

            if key == 'mentions':
                # The model says the feature exists: a regular expression over the name and
                # description (an XML parser, a redirect endpoint, TOTP, a smart contract...).
                text = f"{self._get_property(component, 'name') or ''} {self._get_property(component, 'description') or ''}"
                if bool(re.search(expected_value, text, re.IGNORECASE)) is not True:
                    return False
                continue

            if key == 'fed_by_web_app':
                if self._is_fed_by_web_app(component) != expected_value:
                    return False
                continue

            if key == 'medium':
                if self._medium(component) != expected_value:
                    return False
                continue

            if key == 'open_feed':
                if self._open_feed(component) != expected_value:
                    return False
                continue

            if key == 'first_of_link':
                if self._is_first_of_link(component) != expected_value:
                    return False
                continue

            if key == 'carries_software':
                if self._carries_software(component) != expected_value:
                    return False
                continue

            if key == 'private_data':
                if self._carries_private_data(component) != expected_value:
                    return False
                continue

            if key == 'is_authenticated':
                if self._is_authenticated(component) != expected_value:
                    return False
                continue

            if key in ('source_boundary', 'sink_boundary'):
                # The name of the boundary the flow's source/sink sits in (None: outside any)
                boundary = self._get_property(component, key.split('_')[0] + '.inBoundary')
                prop_value = getattr(boundary, 'name', None) if boundary is not None else None
            else:
                # Handle direct property lookups
                prop_value = self._get_property(component, key)
            expected = self._normalize(expected_value)
            if isinstance(prop_value, list):
                # Several values (one per data item): match if any of them does
                if not any(self._normalize(v) == expected for v in prop_value):
                    return False
            elif self._normalize(prop_value) != expected:
                return False
        return True

    def _apply_rules(self, component, key: str, fmt_kwargs: dict, component_name: str) -> None:
        """Applies all matching rules (universal + conditional) for one component.

        The generic server rules (patching, hardening, privilege escalation, logging) only
        apply to a server no type-specific rule covers: they produced the same four threats
        on every server and drowned the report.
        """
        matched = [r for r in self._rules_conditional[key] if self._matches(component, r["conditions"])]
        has_type_rule = key == "servers" and any("type" in r["conditions"] for r in matched)
        rules = ([] if has_type_rule else self._rules_universal[key]) + matched
        # "unless": the rule is skipped when these conditions match (e.g. an actor
        # declared with authenticity=none is the adversary, not a user to phish).
        # A list means "any of these".
        rules = [r for r in rules if not self._is_excluded(component, r.get("unless"))]
        for rule in rules:
            for tpl in rule["threats"]:
                desc = tpl["description"].format(**fmt_kwargs)
                self._add_threat(component_name, desc, **{k: v for k, v in tpl.items() if k != 'description'})

    def generate_threats(self):
        """
        Generates all threats for the threat model by applying rules to each component.
        """
        for server_info in self.threat_model.servers:
            if server_info.get('submodel'):
                # The server stands for a whole sub-model whose own components get their
                # threats there: rules on the box itself repeated them under its name.
                continue
            self._apply_rules(server_info, "servers", {"name": server_info['name']}, server_info['name'])

        for flow in self.threat_model.dataflows:
            # The component must be the dataflow's own name: ThreatModel resolves it with
            # get_element_by_name(), and a made-up "Flow from A to B" label resolved to
            # nothing, so every dataflow rule threat was silently dropped.
            self._apply_rules(
                flow, "dataflows",
                {"source": _end_label(flow, "from"), "sink": _end_label(flow, "to")},
                str(getattr(flow, "name", "") or f"Flow from {flow.source.name} to {flow.sink.name}"),
            )

        for actor_info in self.threat_model.actors:
            self._apply_rules(actor_info, "actors", {"name": actor_info['name']}, actor_info['name'])

        # Follow-on threats from what the first ones give the attacker (credentials,
        # interception position): core/second_order_threats.py.
        from threat_analysis.core.second_order_threats import second_order_threats
        for t in second_order_threats(
            list(self.threats), self.threat_model.servers, self.threat_model.dataflows,
            self._is_authenticated,
        ):
            self._add_threat(t.pop("component"), t.pop("description"), **t)

        return self.threats

class _Label:
    """Stands for a flow end in a threat description ({source.name}, {sink.name})."""

    def __init__(self, name: str):
        self.name = name


def _end_label(flow, end: str):
    """The flow end, or "Component (Sub-model server)" when the flow names the component
    of a sub-model it reaches (to_component=) or leaves from (from_component=)."""
    element = flow.source if end == "from" else flow.sink
    path = [p.strip() for p in str(getattr(flow, f"{end}_component", "") or "").split("/") if p.strip()]
    if not path:
        return element
    return _Label(f"{path[-1]} ({element.name})")


def get_custom_threats(threat_model):
    """
    Generates a list of threats based on the components in the threat model.
    """
    generator = RuleBasedThreatGenerator(threat_model)
    return generator.generate_threats()
