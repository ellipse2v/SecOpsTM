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

"""THREAT_RULES against a model built by the real DSL parser.

The MagicMock-based tests in test_custom_threats.py answer any attribute, so they could not
catch rules whose conditions never resolve on real pytm objects (sink.type, DataSet, ...).
"""

import pytest

from threat_analysis.core.model_parser import ModelParser
from threat_analysis.core.models_module import ThreatModel
from threat_analysis.core.stride_constants import STRIDE_CATEGORIES
from threat_analysis.custom_threats import RuleBasedThreatGenerator, get_custom_threats
from threat_analysis.threat_rules import THREAT_RULES

# One component per rule condition. Types use '_' on purpose where rules use '-'.
FIXTURE_DSL = """# System Model: Rule Coverage

## Boundaries
- **DMZ**: isTrusted=False
- **Internal**: isTrusted=True
- **Flat LAN**: isTrusted=True, segmentation=none

## Actors
- **Attacker**: authenticity=credentials, isTrusted=False
- **Operator**: boundary="Internal", authenticity=two-factor, isTrusted=True
- **Identity Admin**: boundary="Internal", authenticity=two-factor, providesAuthentication=True, privilege=admin
- **Integrator**: boundary="Internal", authenticity=two-factor, affiliation=contractor
- **Vendor Support**: boundary="Internal", authenticity=two-factor, affiliation=supplier

## Servers
- **Public Portal**: boundary="DMZ", type="web_server", internet_facing=True, credentials_stored=True
- **Public App**: boundary="DMZ", type="app_server", internet_facing=True, credentials_stored=True, description="Parses XML and YAML uploads and ZIP archives, evaluates orders with eval in a vm sandbox, redirect endpoint, Prometheus metrics, directory listing of /ftp, legacy API v1, coupon codes, TOTP 2FA, passkeys, OAuth login, JWT sessions, security questions, Ethereum wallet"
- **Public Function**: boundary="DMZ", type=faas, internet_facing=True, credentials_stored=True, description="Parses XML and YAML uploads and ZIP archives, evaluates orders with eval in a vm sandbox, redirect endpoint, Prometheus metrics, directory listing of /ftp, legacy API v1, coupon codes, TOTP 2FA, passkeys, OAuth login, JWT sessions, security questions, Ethereum wallet"
- **User Browser**: boundary="DMZ", type="client_browser"
- **Upload Share**: boundary="Internal", type="file_server"
- **Card Gateway**: boundary="DMZ", type="payment_gateway"
- **Support Bot**: boundary="DMZ", type="llm_app"
- **Edge LB**: boundary="DMZ", type="load_balancer"
- **Edge Firewall**: boundary="DMZ", type=firewall, waf=False, ids=False, ips=False
- **Public API**: boundary="DMZ", type="api_gateway"
- **Jump Host**: boundary="DMZ", type=bastion
- **Core Switch**: boundary="DMZ", type=switch
- **Assets Bucket**: boundary="DMZ", type=s3-bucket, is_public=True
- **Image Registry**: boundary="DMZ", type="docker_registry"
- **Orders DB**: boundary="Internal", type=database, database_type=sql, encryption=none, confidentiality=critical, redundant=False, availability=critical
- **Login Service**: boundary="Internal", type=auth-server, mfa_enabled=False, auth_protocol=ldap, machine=container
- **Directory**: boundary="Internal", type="domain_controller"
- **Admin Console**: boundary="Internal", type=management-server, can_pivot=True, has_management_interface=True, is_public=True, machine=serverless
- **Source Repo**: boundary="Internal", type=git-repo
- **Sensor**: boundary="Internal", type=iot-device
- **Site Gateway**: boundary="Internal", type=iot-gateway
- **Site Router**: boundary="Internal", type=router
- **Billing App**: boundary="Internal", type=app-service
- **Shipping App**: boundary="Internal", type=app-service
- **Web Front**: boundary="DMZ", type="web_server"
- **Resize Function**: boundary="Internal", type=faas
- **Event Bus**: boundary="Internal", type="message_broker"
- **Resolver**: boundary="DMZ", type=dns
- **Log Collector**: boundary="Internal", type=siem
- **Metrics**: boundary="Internal", type=monitoring
- **Office PC**: boundary="Internal", type=workstation
- **Mail Relay**: boundary="DMZ", type="mail_server"
- **Control Server**: boundary="Internal", type=scada
- **Field RTU**: boundary="Internal", type=rtu
- **Feeder Relay**: boundary="Internal", type=ied
- **Pump PLC**: boundary="Internal", type=plc
- **Serial Gateway**: boundary="Internal", type="serial_gateway"
- **Historian**: boundary="Internal", type="data_historian"
- **Engineering PC**: boundary="Internal", type="engineering_workstation"
- **OT Jump Host**: boundary="Internal", type="ot_jump_host"
- **Control UPS**: boundary="Internal", type=ups
- **Cloud Roles**: boundary="Internal", type=iam
- **Login Provider**: boundary="Internal", type="identity_provider"
- **Vault**: boundary="Internal", type="secrets_manager"
- **Key Service**: boundary="Internal", type=pki
- **Media Store**: boundary="Internal", type="object_storage"
- **Build Server**: boundary="Internal", type=cicd
- **Code Host**: boundary="Internal", type=repository
- **Container Images**: boundary="Internal", type="container_registry"
- **Edge Cache**: boundary="DMZ", type=cdn
- **Web Filter**: boundary="DMZ", type=waf
- **Warehouse**: boundary="Internal", type="data_warehouse"
- **Lakehouse**: boundary="Internal", type="data_lakehouse"
- **Dashboards**: boundary="Internal", type="bi_tools"
- **Query Engine**: boundary="Internal", type="analytics_engine"
- **Nightly Load**: boundary="Internal", type="etl_tools"
- **App Cluster**: boundary="Internal", type="kubernetes_cluster"
- **Staff VPN**: boundary="DMZ", type="vpn_gateway"
- **Backup Vault**: boundary="Internal", type=backup
- **Feature Shop**: boundary="DMZ", type="web_server", internet_facing=True, description="Parses XML and YAML uploads and ZIP archives, evaluates orders with eval in a vm sandbox, redirect endpoint, Prometheus metrics, directory listing of /ftp, legacy API v1, coupon codes, TOTP 2FA, passkeys, OAuth login, JWT sessions, security questions, Ethereum wallet"
- **Feature API**: boundary="DMZ", type="api_gateway", internet_facing=True, description="Parses XML and YAML uploads and ZIP archives, evaluates orders with eval in a vm sandbox, redirect endpoint, Prometheus metrics, directory listing of /ftp, legacy API v1, coupon codes, TOTP 2FA, passkeys, OAuth login, JWT sessions, security questions, Ethereum wallet"
- **Accounts DB**: boundary="Internal", type=database, description="Users with password hashes"
- **Gyro**: boundary="Internal", type=sensor
- **Surveillance Radar**: boundary="Internal", type=radar
- **Field Phone**: boundary="DMZ", type=mobile
- **Flight Bag**: boundary="Internal", type=tablet
- **Crew Phone**: boundary="DMZ", type=smartphone
- **Alert Unit**: boundary="Internal", type=avionics
- **User DB**: boundary="Internal", type=database, credentials_stored=True
- **Legacy Portal**: boundary="DMZ", internet_facing=True, patch_level=outdated
- **Legacy Host**: boundary="Internal", patch_level=outdated, detection_level=none
- **Ledger DB**: boundary="Internal", type=database, integrity=critical, internet_facing=True
- **File Store**: boundary="Flat LAN", backup=none, default_credentials=True, shared_accounts=True
- **Office Host**: boundary="Internal", backup=online, edr=False, firmware_signed=False, secure_boot=False

## Data
- **DB Password**: type=credentials, classification=SECRET
- **Signing Key**: type=secret, classification=TOP_SECRET
- **Work Order**: classification=RESTRICTED
- **Firmware Image**: classification=RESTRICTED
- **Customer Records**: classification=RESTRICTED, isPII=True, storage_location=["Legacy Host"]
- **Embedded Key**: classification=SECRET, credentialsLife=HARDCODED
- **Service Account**: classification=SECRET, credentialsLife=LONG
- **Admin Password**: classification=SECRET, credentialsLife=MANUAL
- **Setpoints**: classification=RESTRICTED, isIntegrityCritical=True

## Dataflows
- **Manage Site Gateway**: from="Admin Console", to="Site Gateway", protocol=SSH
- **Manage Sensor**: from="Admin Console", to="Sensor", protocol=SSH
- **Manage Site Router**: from="Admin Console", to="Site Router", protocol=SSH
- **Manage Core Switch**: from="Admin Console", to="Core Switch", protocol=SSH
- **Manage Edge Firewall**: from="Admin Console", to="Edge Firewall", protocol=SSH
- **Internet To Edge**: from="Attacker", to="Edge LB", protocol=HTTP, authentication=none
- **Edge To DB**: from="Edge LB", to="Orders DB", protocol=FTP, data="DB Password", authentication=none, authorization=none, readonly=False, vpn=False, ip_filtered=False
- **Repo To Registry**: from="Source Repo", to="Image Registry", protocol=HTTPS, data="Signing Key"
- **Sensor To Billing**: from="Sensor", to="Billing App", protocol=MQTT
- **Billing To Shipping**: from="Billing App", to="Shipping App", protocol=HTTP
- **Shipping To DB**: from="Shipping App", to="Orders DB", protocol=TCP, authentication=credentials, is_encrypted=False
- **Operator To Console**: from="Operator", to="Admin Console", protocol=SSH, authentication=two-factor, is_encrypted=True
- **Console To Directory**: from="Admin Console", to="Directory", protocol=HTTPS, authentication=token, is_encrypted=True
- **Billing To Logs**: from="Billing App", to="Log Collector", protocol=SYSLOG
- **Poll Modbus**: from="Control Server", to="Pump PLC", protocol=Modbus
- **Poll DNP3**: from="Control Server", to="Field RTU", protocol=DNP3
- **Poll IEC104**: from="Control Server", to="Field RTU", protocol=IEC-104
- **Poll IEC101**: from="Serial Gateway", to="Field RTU", protocol=IEC-101
- **Relay GOOSE**: from="Field RTU", to="Feeder Relay", protocol=IEC-61850
- **Historian Feed**: from="Control Server", to="Historian", protocol=OPC-DA
- **Serial Link**: from="Serial Gateway", to="Feeder Relay", protocol=Serial
- **Save Upload**: from="Public App", to="Upload Share", protocol=SMB
- **Radio Link**: from="Field RTU", to="Control Server", protocol=RF, data="Work Order", is_encrypted=False
- **Wifi Link**: from="Office PC", to="Historian", protocol=WiFi, data="Work Order", is_encrypted=False
- **Clock Signal**: from="Resolver", to="Metrics", protocol=GNSS
- **Radar Feed**: from="Sensor", to="Control Server", protocol=ASTERIX
- **Compass Feed**: from="Sensor", to="Historian", protocol="NMEA 0183"
- **Alert Display**: from="Alert Unit", to="Operator", protocol=local
- **Graph Queries**: from="Web Front", to="Billing App", protocol=GraphQL, is_encrypted=True
- **VPN To SCADA**: from="Staff VPN", to="Control Server", protocol=RDP, is_encrypted=True
- **VPN To Engineering**: from="Staff VPN", to="Engineering PC", protocol=RDP, is_encrypted=True
- **VPN To Historian**: from="Staff VPN", to="Historian", protocol=HTTPS, is_encrypted=True
- **VPN To OT Jump**: from="Staff VPN", to="OT Jump Host", protocol=RDP, is_encrypted=True
- **Firmware Push**: from="Build Server", to="Pump PLC", protocol=HTTPS, data="Firmware Image", is_encrypted=True
- **Key In Image**: from="Legacy Host", to="Orders DB", protocol=HTTPS, data="Embedded Key"
- **Service Login**: from="Legacy Host", to="Directory", protocol=LDAPS, data="Service Account"
- **Admin Login**: from="Operator", to="Legacy Host", protocol=SSH, data="Admin Password"
- **Setpoint Write**: from="Legacy Host", to="Pump PLC", protocol=HTTPS, data="Setpoints"
- **Unsigned Command**: from="Office Host", to="File Store", protocol=TCP, integrity_protected=False
"""

_SECTIONS = {"servers": "servers", "dataflows": "dataflows", "actors": "actors"}


@pytest.fixture(scope="module")
def model() -> ThreatModel:
    tm = ThreatModel("Rule Coverage", "THREAT_RULES coverage fixture")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(FIXTURE_DSL)
    return tm


def _flow(tm: ThreatModel, name: str):
    return next(f for f in tm.dataflows if f.name == name)


def _rule_ids():
    return [
        (section, i)
        for section, rules in THREAT_RULES.items()
        for i, rule in enumerate(rules)
    ]


@pytest.mark.parametrize("section,index", _rule_ids(), ids=lambda v: str(v))
def test_every_rule_fires_on_the_fixture(model, section, index):
    rule = THREAT_RULES[section][index]
    generator = RuleBasedThreatGenerator(model)
    components = getattr(model, _SECTIONS[section])
    assert any(generator._matches(c, rule["conditions"]) for c in components), (
        f"{section}[{index}] {rule['conditions']} matches no component of the fixture"
    )


@pytest.mark.parametrize("section,index", _rule_ids(), ids=lambda v: str(v))
def test_every_rule_uses_a_stride_category(section, index):
    # A non-STRIDE category is dropped by ThreatModel._group_threats() (Kerberoasting was).
    for threat in THREAT_RULES[section][index]["threats"]:
        assert threat["stride_category"] in STRIDE_CATEGORIES


def test_sink_type_resolves_from_the_server_props(model):
    generator = RuleBasedThreatGenerator(model)
    assert generator._matches(_flow(model, "Edge To DB"), {"sink.type": "database"})
    assert not generator._matches(_flow(model, "Sensor To Billing"), {"sink.type": "database"})


def test_source_boundary_trust_resolves(model):
    generator = RuleBasedThreatGenerator(model)
    flow = _flow(model, "Edge To DB")
    assert generator._matches(flow, {"source.boundary.isTrusted": False, "sink.boundary.isTrusted": True})


def test_underscore_and_hyphen_types_are_equivalent(model):
    generator = RuleBasedThreatGenerator(model)
    lb = next(s for s in model.servers if s["name"] == "Edge LB")
    assert generator._matches(lb, {"type": "load-balancer"})


def test_sensitive_data_is_read_from_the_dataset(model):
    generator = RuleBasedThreatGenerator(model)
    assert generator._matches(_flow(model, "Edge To DB"), {"contains_sensitive_data": True})
    assert generator._matches(_flow(model, "Sensor To Billing"), {"contains_sensitive_data": False})


def test_declared_authentication_counts_as_authenticated(model):
    generator = RuleBasedThreatGenerator(model)
    assert generator._matches(_flow(model, "Shipping To DB"), {"is_authenticated": True})
    assert generator._matches(_flow(model, "Internet To Edge"), {"is_authenticated": False})
    assert generator._matches(_flow(model, "Sensor To Billing"), {"is_authenticated": False})


def _spoofing_threats(model, flow_name):
    return [
        t["description"] for t in get_custom_threats(model)
        if t["component"] == flow_name and t["stride_category"] == "Spoofing"
    ]


def test_weak_authentication_keeps_a_spoofing_threat(model):
    # Declaring an authentication method drops "lack of authentication", but a
    # single-factor or token flow can still be spoofed with stolen secrets.
    assert any("single-factor" in d for d in _spoofing_threats(model, "Shipping To DB"))
    assert any("token" in d for d in _spoofing_threats(model, "Console To Directory"))
    assert not any("lack of authentication" in d for d in _spoofing_threats(model, "Shipping To DB"))


def test_two_factor_flow_has_no_spoofing_threat(model):
    assert _spoofing_threats(model, "Operator To Console") == []


def test_kerberoasting_survives_grouping(model):
    model.threats_raw = model._apply_custom_threats()
    grouped = [t for threats in model._group_threats().values() for t, _ in threats]
    assert any("Kerberoasting" in getattr(t, "description", "") for t in grouped)


def test_unauthenticated_database_flow_threat_is_generated(model):
    threats = get_custom_threats(model)
    assert any(
        t["component"] == "Edge To DB" and "Unauthenticated data flow" in t["description"]
        for t in threats
    )
    assert not any(
        t["component"] == "Shipping To DB" and "Unauthenticated data flow" in t["description"]
        for t in threats
    )


@pytest.fixture(scope="module")
def mitre_mapping(model):
    return model.mitre_mapper


@pytest.mark.parametrize("section,index", _rule_ids(), ids=lambda v: str(v))
def test_every_rule_threat_maps_to_its_explicit_attack_ids(mitre_mapping, section, index):
    # Each ID must exist in the ATT&CK corpus and fit the STRIDE category, otherwise
    # map_threat_to_mitre() silently drops it.
    for threat in THREAT_RULES[section][index]["threats"]:
        assert threat.get("attack_ids"), f"{threat['description'][:60]!r} has no attack_ids"
        techniques = mitre_mapping.map_threat_to_mitre(threat)["techniques"]
        assert [t["id"] for t in techniques] == threat["attack_ids"]


def test_attack_ids_win_over_capec_word_overlap(mitre_mapping):
    # The CAPEC path mapped SQL injection to T1195 Supply Chain Compromise.
    sqli = {
        "description": "SQL injection vulnerability on Orders DB allowing command execution",
        "stride_category": "Tampering",
        "attack_ids": ["T1190"],
    }
    assert [t["id"] for t in mitre_mapping.map_threat_to_mitre(sqli)["techniques"]] == ["T1190"]


def test_attack_ids_reach_the_custom_threat(model):
    sqli = [
        t for t, _ in model._apply_custom_threats()
        if t.description.startswith("SQL injection")
    ]
    assert sqli and sqli[0].attack_ids == ["T1190", "T1565.001"]


def _threats_on(model, component):
    return [t["description"] for t in get_custom_threats(model) if t["component"] == component]


def test_generic_server_threats_skip_servers_with_a_type_rule(model):
    assert not any(d.startswith("Unpatched OS") for d in _threats_on(model, "Orders DB"))
    assert any(d.startswith("Unauthorized access to sensitive data") for d in _threats_on(model, "Orders DB"))


def test_generic_server_threats_cover_untyped_servers():
    tm = ThreatModel("Generic", "untyped server")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(
        "# System Model: Generic\n\n## Servers\n- **Box**: machine=physical\n"
    )
    descriptions = _threats_on(tm, "Box")
    assert len(descriptions) == 1 and descriptions[0].startswith("Unpatched software")


def _parse(dsl):
    tm = ThreatModel("Evidence", "")
    ModelParser(tm, tm.mitre_mapper).parse_markdown("# System Model: Evidence\n\n" + dsl)
    return tm


def test_managed_services_get_no_host_or_layer2_threat():
    tm = _parse("""## Servers
- **NAT Gateway**: type=switch, description="AWS NAT gateway"
- **Batch Job**: machine=serverless
- **Build Host**: description="AWS EC2 instance"
""")
    assert _threats_on(tm, "NAT Gateway") == []
    assert not any("Unpatched" in d for d in _threats_on(tm, "Batch Job"))
    assert any("Unpatched" in d for d in _threats_on(tm, "Build Host"))


def test_exposure_is_read_from_the_dataflows():
    tm = _parse("""## Boundaries
- **Net**: isTrusted=False
- **LAN**: isTrusted=True

## Actors
- **Visitor**: boundary="Net"

## Servers
- **Balancer**: boundary="LAN", type=load-balancer
- **Shop**: boundary="LAN", type=web-server
- **Intranet**: boundary="LAN", type=web-server
- **Closed**: boundary="LAN", type=web-server, internet_facing=False

## Dataflows
- **In**: from="Visitor", to="Balancer", protocol=HTTPS
- **Forward**: from="Balancer", to="Shop", protocol=HTTPS
- **Forward Closed**: from="Balancer", to="Closed", protocol=HTTPS
- **Internal**: from="Shop", to="Intranet", protocol=HTTPS
""")
    exposed = {n for n in ("Shop", "Intranet", "Closed") if any("Injection" in d for d in _threats_on(tm, n))}
    assert exposed == {"Shop"}


def test_unencrypted_credentials_flow_is_reported_once(model):
    hits = [d for d in _threats_on(model, "Shipping To DB") if "unencrypted" in d and "Chained" not in d]
    assert len(hits) == 1


def test_unspecified_authentication_is_not_a_spoofing_threat(model):
    assert not any("authentication" in d for d in _spoofing_threats(model, "Operator To Console"))
    assert not any("lack of authentication" in d or "without proper authentication" in d
                   for d in _spoofing_threats(model, "Billing To Shipping"))


def test_victim_threats_skip_an_actor_without_an_account():
    # An actor declared with authenticity=none is the adversary: it is not phished and
    # has no action to repudiate (bogus threats found by tooling/eval/threat_quality.py).
    dsl = """# System Model: Adversary actor

## Actors
- **Intruder**: authenticity=none, isTrusted=False
- **Clerk**: authenticity=credentials, isTrusted=True

## Servers
- **App**: type=app-service

## Dataflows
- **Use**: from="Clerk", to="App", protocol=HTTPS
"""
    tm = ThreatModel("Adversary actor", "unless fixture")
    ModelParser(tm, tm.mitre_mapper).parse_markdown(dsl)
    threats = RuleBasedThreatGenerator(tm).generate_threats()
    intruder = [t["description"] for t in threats if t["component"] == "Intruder"]
    clerk = [t["description"] for t in threats if t["component"] == "Clerk"]
    assert not any("Phishing" in d or "stolen account" in d for d in intruder)
    assert any("may attempt to inject" in d for d in intruder)
    assert any("Phishing" in d for d in clerk) and any("stolen account" in d for d in clerk)


def test_log_erasure_is_reported_only_when_no_collector_receives_the_logs():
    tm = _parse("""## Servers
- **DC Alone**: type=domain-controller
- **DC Logged**: type=domain-controller
- **Admin**: type=management-server
- **Collector**: type=siem
- **Modem**: type=iot-gateway

## Dataflows
- **Logs**: from="DC Logged", to="Collector", protocol=TCP
- **Admin Logs**: from="Admin", to="Collector", protocol=syslog
- **Manage**: from="Admin", to="Modem", protocol=TCP
""")
    assert any("clears its event logs" in d for d in _threats_on(tm, "DC Alone"))
    assert not any("clears its event logs" in d for d in _threats_on(tm, "DC Logged"))
    assert not any("erases the trace" in d for d in _threats_on(tm, "Admin"))
    assert any("overwrite the firmware" in d for d in _threats_on(tm, "Manage"))


def test_radio_and_gnss_links_get_their_own_threats():
    tm = _parse("""## Boundaries
- **Air**: isTrusted=True
- **Ground**: isTrusted=True

## Actors
- **Pilot**: boundary="Ground", isTrusted=True

## Servers
- **Drone**: boundary="Air", type=drone
- **Payload**: boundary="Air", type=drone
- **Station**: boundary="Ground", type=workstation
- **Sky**: type=satellite

## Data
- **Orders**: classification="RESTRICTED"
- **Beacon**: classification="PUBLIC"

## Dataflows
- **Up**: from="Station", to="Drone", protocol=MAVLink, data="Orders", is_encrypted=False
- **Down**: from="Drone", to="Station", protocol=MAVLink, data="Orders", is_encrypted=False
- **Bus**: from="Payload", to="Drone", protocol=MAVLink, is_encrypted=False
- **Open Beacon**: from="Payload", to="Station", protocol=RF, data="Beacon", is_encrypted=False
- **Safe Wifi**: from="Station", to="Payload", protocol="Wi-Fi", is_encrypted=True, is_authenticated=True
- **Fix**: from="Sky", to="Drone", protocol=GNSS, is_encrypted=False
- **Screen**: from="Pilot", to="Station", protocol=local, is_encrypted=False
""")
    up, down = _threats_on(tm, "Up"), _threats_on(tm, "Down")
    assert len(up) == 4 and any("jammed" in d for d in up) and any("Anyone in radio range" in d for d in up)
    assert any("altered over the air" in d for d in up)
    # The other direction can be forged too, but the link is jammed, altered and read only once.
    assert len(down) == 1 and "forged or replayed" in down[0]
    # Inside one zone MAVLink runs on a wire.
    assert not any("radio" in d for d in _threats_on(tm, "Bus"))
    beacon = _threats_on(tm, "Open Beacon")
    assert not any("Anyone in radio range" in d for d in beacon)
    # Public content, but the emissions still give the equipment away.
    assert any("detect, identify and follow" in d for d in beacon)
    assert len(_threats_on(tm, "Safe Wifi")) == 1 and "deauthentication" in _threats_on(tm, "Safe Wifi")[0]
    assert len(_threats_on(tm, "Fix")) == 3  # spoofed, drifted, jammed
    assert _threats_on(tm, "Screen") == []


def test_asterix_and_nmea_feeds_get_their_own_threats():
    tm = _parse("""## Servers
- **Radar**: type=radar
- **Display**: type=server

## Dataflows
- **Video**: from="Radar", to="Display", protocol="ASTERIX CAT-240", is_encrypted=False
- **Heading**: from="Radar", to="Display", protocol="NMEA 0183", authentication=none
- **Tunnel**: from="Radar", to="Display", protocol=ASTERIX, is_encrypted=True, is_authenticated=True
""")
    video, heading = _threats_on(tm, "Video"), _threats_on(tm, "Heading")
    assert len(video) == 4 and any("false targets" in d for d in video) and any("delete or move real targets" in d for d in video) and any("unusable" in d for d in video)
    assert len(heading) == 2 and any("Forged NMEA" in d for d in heading)
    # Own rules replace the generic ones, and a protected feed gets none of them.
    assert not any("Man-in-the-Middle" in d or "Chained" in d for d in video + heading)
    assert _threats_on(tm, "Tunnel") == []


def test_sensors_mobiles_avionics_displays_and_software_get_their_own_threats():
    tm = _parse("""## Actors
- **Crew**: isTrusted=True

## Servers
- **Gyro**: type=sensor
- **Bag**: type=tablet
- **Alerting**: type=avionics
- **Loader**: type=workstation
- **Unit**: type=avionics

## Data
- **Unit Software**: classification="RESTRICTED"
- **Plans**: classification="RESTRICTED"

## Dataflows
- **Alerts**: from="Alerting", to="Crew", protocol=local
- **Load**: from="Loader", to="Unit", protocol=Ethernet, data="Unit Software", is_encrypted=True
- **Plans Load**: from="Loader", to="Unit", protocol=Ethernet, data="Plans", is_encrypted=True
""")
    gyro = _threats_on(tm, "Gyro")
    assert any("physical signal" in d for d in gyro) and any("saturated by noise" in d for d in gyro)
    bag = _threats_on(tm, "Bag")
    assert any("wireless interfaces" in d for d in bag) and any("malicious or modified application" in d for d in bag)
    assert any("lost or stolen" in d for d in bag)
    assert any("false indications or alerts to Crew" in d for d in _threats_on(tm, "Alerts"))
    assert any("reverse engineered" in d for d in _threats_on(tm, "Load"))
    assert not any("reverse engineered" in d for d in _threats_on(tm, "Plans Load"))
    assert any("Social engineering of Crew" in d for d in _threats_on(tm, "Crew"))


def test_graphql_flows_and_password_databases_get_their_own_threats():
    tm = _parse("""## Servers
- **Front**: type=web-server
- **Graph API**: type=api-gateway
- **Users**: type=database, credentials_stored=True
- **Logs**: type=database

## Dataflows
- **Queries**: from="Front", to="Graph API", protocol=GraphQL, is_encrypted=True
- **Rest**: from="Front", to="Users", protocol=HTTPS, is_encrypted=True
""")
    queries = _threats_on(tm, "Queries")
    assert any("introspection" in d for d in queries) and any("Missing authorization" in d for d in queries)
    assert any("nested" in d for d in queries) and any("error messages" in d for d in queries)
    assert not any("introspection" in d for d in _threats_on(tm, "Rest"))
    assert any("unsalted hash" in d for d in _threats_on(tm, "Users"))
    assert not any("unsalted hash" in d for d in _threats_on(tm, "Logs"))


def test_intrusion_on_hosts_and_management_servers_names_its_techniques():
    tm = _parse("""## Servers
- **Office**: type=workstation
- **SCADA**: type=scada
- **VPN**: type=vpn-gateway, internet_facing=True
- **NMS**: type=management-server
- **Modem**: type=iot-gateway

## Dataflows
- **Remote**: from="VPN", to="SCADA", protocol=RDP, is_encrypted=True
- **Manage**: from="NMS", to="Modem", protocol=SSH, is_encrypted=True
""")

    descriptions = {name: _threats_on(tm, name) for name in ("Office", "SCADA", "VPN", "NMS", "Modem", "Remote", "Manage")}
    assert any("hides and persists" in d for d in descriptions["Office"])
    assert any("lists the other hosts" in d for d in descriptions["SCADA"])
    assert any("copies tools" in d for d in descriptions["SCADA"])
    assert any("access broker" in d for d in descriptions["VPN"])
    assert any("reads its inventory" in d for d in descriptions["NMS"])
    assert any("cannot log in" in d for d in descriptions["NMS"])
    assert any("backdoor or malicious firmware" in d for d in descriptions["Modem"])
    assert any("wipe its storage" in d for d in descriptions["Manage"])
    assert any("Remote access through VPN reaches control host SCADA" in d for d in descriptions["Remote"])
