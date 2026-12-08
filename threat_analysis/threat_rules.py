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

# -----------------------------------------------------------------------------
# Threat Rule Structure
# -----------------------------------------------------------------------------
# Each threat rule is a dictionary with the following keys:
#
# - "description": A string describing the threat.
#   - It can contain placeholders like {name}, {source.name}, {sink.name}
#     that will be formatted with the component's properties.
#
# - "stride_category": The STRIDE category of the threat.
#   - Must be one of: "Spoofing", "Tampering", "Repudiation",
#     "Information Disclosure", "Denial of Service", "Elevation of Privilege".
#
# - "impact": An integer from 1 to 5 representing the potential impact of the
#   threat.
#
# - "likelihood": An integer from 1 to 5 representing the likelihood of the
#   threat occurring.
#
# A rule (the dict that holds "conditions" and "threats") may also have "unless":
# conditions that, when they all match, skip the rule for that component.
#
# Example:
# {
#   "description": "SQL injection on {name}",
#   "stride_category": "Tampering",
#   "impact": 5,
#   "likelihood": 5
# }
# -----------------------------------------------------------------------------

from threat_analysis.cloud_service_rules import CLOUD_SERVICE_RULES
from threat_analysis.web_app_rules import WEB_APP_SERVER_RULES

# Flows the generic "in the middle" rules skip: radio links and ASTERIX/NMEA feeds have their own
# rules (_RADIO_FLOW_RULES, _FEED_RULES), and a user at a screen has no link to intercept.
_OWN_RULES = [{"medium": m} for m in ("radio", "wifi", "gnss", "local")] + [
    {"open_feed": f} for f in ("asterix", "nmea")]

THREAT_RULES = {
    "servers": [
        # Application layer (OWASP Top 10, API Top 10, LLM Top 10): see web_app_rules.py
        *WEB_APP_SERVER_RULES,
        # Identity, secrets, storage, delivery, data services: see cloud_service_rules.py
        *CLOUD_SERVICE_RULES,
        # Fallback for a server no type-specific rule covers. One threat, not a checklist,
        # and none on a managed service: its provider patches the host.
        {
            "conditions": {},
            "unless": [{"cloud_managed": True}, {"exposed": True}],
            "threats": [
                {
                    "description": "Unpatched software or weak configuration on {name} exploited to take control of it",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1210"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {},
            "unless": [{"cloud_managed": True}, {"exposed": False}],
            "threats": [
                {
                    "description": "Unpatched software or weak configuration on exposed server {name} exploited from outside to take control of it",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1190"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        # --- NEW RULES BASED ON GENERIC SERVER ATTRIBUTES ---
        {
            "conditions": {"machine": "container"},
            "threats": [
                {
                    "description": "Container escape vulnerability on {name}, allowing an attacker to gain access to the underlying host.",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1611"],
                    "impact": 5,
                    "likelihood": 3,
                    "capec_ids": ["CAPEC-585"]
                }
            ]
        },
        {
            "conditions": {"machine": "serverless"},
            "threats": [
                {
                    "description": "Event injection vulnerability in serverless workload {name}, leading to arbitrary code execution.",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1648", "T1059"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"redundant": False, "availability": "critical"},
            "threats": [
                {
                    "description": "Lack of redundancy for mission-critical server {name} creates a single point of failure, increasing Denial of Service risk.",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1499", "T1498"],
                    "impact": 5,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"encryption": "none", "confidentiality": "critical"},
            "threats": [
                {
                    "description": "Critical data-at-rest on server {name} is not encrypted, leading to severe information disclosure if compromised.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1005", "T1530"],
                    "impact": 5,
                    "likelihood": 5
                }
            ]
        },
        # --- TYPE-SPECIFIC THREATS (Original and New) ---
        {
            "conditions": {"type": "database"},
            "threats": [
                {
                    "description": "Unauthorized access to sensitive data stored in {name} leading to data breach",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1213"],
                    "impact": 5,
                    "likelihood": 4,
                    "capec_ids": ["CAPEC-1"]
                },
                {
                    "description": "Data corruption or tampering in {name} via unauthorized write access",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1565.001"],
                    "impact": 5,
                    "likelihood": 4
                },
                {
                    "description": "Denial of Service against {name} through resource-intensive queries or excessive connections",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1499.003", "T1499.002"],
                    "impact": 4,
                    "likelihood": 3,
                    "capec_ids": ["CAPEC-488", "CAPEC-115"]
                }
            ]
        },
        {
            "conditions": {"database_type": "sql"},
            "threats": [
                 {
                    "description": "SQL injection vulnerability on {name} allowing command execution or data manipulation",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1190", "T1565.001"],
                    "impact": 5,
                    "likelihood": 5
                }
            ]
        },
        {
            "conditions": {"type": "firewall"},
            "threats": [
                {
                    "description": "Firewall rule misconfiguration allowing unintended traffic to bypass {name} and reach internal networks",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1599", "T1133"],
                    "impact": 4,
                    "likelihood": 4
                },
                {
                    "description": "Vulnerability in the management interface of {name} leading to critical privilege escalation",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1190", "T1068"],
                    "impact": 5,
                    "likelihood": 5,
                    "capec_ids": ["CAPEC-51"]
                }
            ]
        },
        {
            "conditions": {"type": "firewall", "waf": False},
            "threats": [
                {
                    "description": "The firewall {name} lacks a Web Application Firewall (WAF), failing to protect against common web attacks like XSS and SQL Injection.",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1190"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"type": "firewall", "ids": False},
            "threats": [
                {
                    "description": "The firewall {name} lacks an Intrusion Detection System (IDS), preventing the detection of reconnaissance and attack patterns.",
                    "stride_category": "Repudiation",
                    "attack_ids": ["T1562.001"],
                    "impact": 3,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"type": "auth-server", "mfa_enabled": False},
            "threats": [
                {
                    "description": "The authentication server {name} does not enforce Multi-Factor Authentication (MFA), making it vulnerable to credential stuffing and phishing.",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1110", "T1078"],
                    "impact": 5,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"auth_protocol": "ldap"},
            "threats": [
                {
                    "description": "LDAP injection vulnerability in authentication server {name}, potentially allowing bypass of authentication controls.",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1190"],
                    "impact": 5,
                    "likelihood": 3
                }
            ]
        },
        # Other original rules...
        {
            "conditions": {"type": "load-balancer"},
            "threats": [
                {
                    "description": "Weak SSL/TLS configuration or ciphers used by {name} leading to information disclosure",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1557", "T1040"],
                    "impact": 3,
                    "likelihood": 3,
                    "capec_ids": ["CAPEC-17"]
                }
            ]
        },
        {
            "conditions": {"type": "switch"},
            "unless": {"cloud_managed": True},
            "threats": [
                {
                    "description": "VLAN hopping attack to gain access to unauthorized network segments through {name} for privilege escalation",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1599"],
                    "impact": 4,
                    "likelihood": 4
                },
                {
                    "description": "MAC flooding attack on {name} to force it into a hub-like state, enabling network sniffing and information disclosure",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"is_public": True},
            "threats": [
                {
                    "description": "Denial of Service (DoS) attack targeting the public-facing asset {name} causing service unavailability",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1498", "T1499"],
                    "impact": 5,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"can_pivot": True},
            "threats": [
                {
                    "description": "Lateral movement from {name} to other systems in the network for further compromise",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1021", "T1210", "T1570"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"has_management_interface": True},
            "threats": [
                {
                    "description": "Compromise of the management interface of {name} leading to critical system control",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1133", "T1078"],
                    "impact": 5,
                    "likelihood": 5
                },
                {
                    "description": "Authentication bypass on the management interface of {name}",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1556", "T1190"],
                    "impact": 5,
                    "likelihood": 4,
                    "capec_ids": ["CAPEC-115"]
                }
            ]
        },
        {
            "conditions": {"type": "api-gateway"},
            "threats": [
                {
                    "description": "Improper rate limiting on {name}, leading to Denial of Service.",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1499.003", "T1499.002"],
                    "impact": 4,
                    "likelihood": 4,
                    "capec_ids": ["CAPEC-601", "CAPEC-301"]
                },
                {
                    "description": "Weak or missing authentication on routes managed by {name}, allowing unauthorized access to backend services.",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1190", "T1078"],
                    "impact": 5,
                    "likelihood": 4
                },
                {
                    "description": "Stolen access token replayed against {name} to call the backend as its owner",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1550.001"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"type": "docker-registry"},
            "threats": [
                {
                    "description": "Use of vulnerable or untrusted base images in Docker Registry {name}, leading to supply chain compromise.",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1195.002", "T1525", "T1610"],
                    "impact": 5,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"type": "s3-bucket", "is_public": True},
            "threats": [
                {
                    "description": "Critical Information Disclosure: S3 Bucket {name} is publicly accessible.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1530"],
                    "impact": 5,
                    "likelihood": 5
                }
            ]
        },
        {
            "conditions": {"type": "domain-controller"},
            "threats": [
                {
                    "description": "Kerberoasting attack against Domain Controller {name} to extract service account credentials.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1558.003"],
                    "impact": 5,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"type": "workstation"},
            "threats": [
                {
                    "description": "Spearphishing attachment or link opened on workstation {name} runs attacker code with the user's rights.",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1566.001", "T1566.002", "T1204.002"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"type": "mail-server"},
            "threats": [
                {
                    "description": "Spoofed or look-alike sender mail accepted by {name} delivers phishing to internal users.",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1566.001", "T1566.002"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"type": "bastion"},
            "threats": [
                {
                    "description": "Lateral movement from bastion host {name} to other systems in the network for further compromise.",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1021.004", "T1021", "T1078"],
                    "impact": 4,
                    "likelihood": 4,
                    "capec_ids": ["CAPEC-555", "CAPEC-645"]
                }
            ]
        },
        {
            "conditions": {"type": "management-server"},
            "threats": [
                {
                    "description": "Lateral movement from management server {name} to other systems in the network for further compromise.",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1072", "T1021"],
                    "impact": 4,
                    "likelihood": 4,
                    "capec_ids": ["CAPEC-555", "CAPEC-645"]
                }
            ]
        },
        {
            "conditions": {"type": "web-server"},
            "threats": [
                {
                    "description": "Application-layer flood (HTTP requests or slow connections) exhausting web server {name}",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1499.002", "T1499.003"],
                    "impact": 3,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"type": "load-balancer"},
            "threats": [
                {
                    "description": "Volumetric network flood saturating load balancer {name} and every service behind it",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1498.001"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"type": "faas"},
            "threats": [
                {
                    "description": "Invocation flood on serverless function {name} exhausting its concurrency limit and driving up cost (denial of wallet)",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1499.003"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"type": "message-broker"},
            "threats": [
                {
                    "description": "Message flood or oversized messages filling the queues of broker {name}, stalling its consumers",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1499.003"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"type": "dns"},
            "threats": [
                {
                    "description": "Query flood or reflection amplification abusing DNS server {name}",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1498.002"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"type": "database"},
            "threats": [
                {
                    "description": "No audit trail of data changes in {name}, so modifications cannot be attributed to a user",
                    "stride_category": "Repudiation",
                    "attack_ids": ["T1562.001"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"type": "siem"},
            "threats": [
                {
                    "description": "Log deletion or tampering on {name} erases the evidence of an intrusion",
                    "stride_category": "Repudiation",
                    "attack_ids": ["T1070", "T1562.006"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"type": "monitoring"},
            "threats": [
                {
                    "description": "Log deletion or tampering on {name} erases the evidence of an intrusion",
                    "stride_category": "Repudiation",
                    "attack_ids": ["T1562.006"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        }
    ],
    "dataflows": [
        # Original Rules
        {
            "conditions": {"is_encrypted": False},
            # The sensitive-data and credentials rules below state the same fact more precisely.
            "unless": [{"contains_sensitive_data": True}, {"authentication": "credentials"}, {"data.type": "credentials"},
                       *_OWN_RULES],
            "threats": [
                {
                    "description": "Data interception on an unencrypted channel from {source.name} to {sink.name} (Man-in-the-Middle attack)",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1557"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"is_authenticated": False, "authentication": "none"},
            "unless": [{"crosses_trust_boundary": True}, *_OWN_RULES],
            "threats": [
                {
                    "description": "Spoofing of data from {source.name} to {sink.name} due to lack of authentication",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1557"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"contains_sensitive_data": True, "is_encrypted": False},
            "unless": [{"authentication": "credentials"}, {"data.type": "credentials"}, {"medium": "local"}],
            "threats": [
                {
                    "description": "Sensitive data transmitted in cleartext from {source.name} to {sink.name}, leading to critical information disclosure",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1557"],
                    "impact": 5,
                    "likelihood": 5
                }
            ]
        },
        {
            "conditions": {"crosses_trust_boundary": True, "is_authenticated": False, "authentication": "none"},
            "unless": _OWN_RULES,
            "threats": [
                {
                    "description": "Potential for spoofing attacks on data crossing trust boundaries from {source.name} to {sink.name} without proper authentication",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1557"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"source_boundary": "DMZ", "sink_boundary": "Internal"},
            "threats": [
                {
                    "description": "Insufficient traffic filtering between DMZ and internal network, allowing attacks from {source.name} to {sink.name}",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1021", "T1210"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"source_boundary": None, "sink_boundary": "DMZ"},
            "threats": [
                {
                    "description": "Insufficient inspection of inbound traffic from the internet to the DMZ, from {source.name} to {sink.name}",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1190"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"data.type": "credentials", "is_encrypted": False},
            "unless": {"authentication": "credentials"},
            "threats": [
                {
                    "description": "Critical Spoofing/Info Disclosure: Credentials for {sink.name} are sent unencrypted from {source.name}.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1552"],
                    "impact": 5,
                    "likelihood": 5
                }
            ]
        },
        {
            "conditions": {"sink.type": "database", "is_authenticated": False},
            "threats": [
                {
                    "description": "Critical Elevation of Privilege: Unauthenticated data flow from {source.name} is allowed to interact with a critical database {sink.name}.",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1210", "T1213"],
                    "impact": 5,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"protocol": "FTP"},
            "threats": [
                {
                    "description": "Information Disclosure: Insecure FTP protocol between {source.name} and {sink.name} exposes credentials.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1048.003"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"source.type": "git-repo", "data.type": "secret"},
            "threats": [
                {
                    "description": "Critical Information Disclosure: Secrets are being transferred from Git Repository {source.name}, likely indicating they are committed in source code.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1552.001", "T1213.003"],
                    "impact": 5,
                    "likelihood": 5
                }
            ]
        },
        {
            "conditions": {"sink.type": "docker-registry", "is_authenticated": False},
            "threats": [
                {
                    "description": "Tampering: Unauthenticated access to Docker Registry {sink.name} allows for potential image poisoning (Supply Chain Attack).",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1525", "T1195.002"],
                    "impact": 5,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"source.type": "iot-device", "is_authenticated": False},
            "threats": [
                {
                    "description": "Spoofing: IoT device {source.name} communicates with {sink.name} without authentication, allowing device impersonation.",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1036"],
                    "impact": 4,
                    "likelihood": 5
                }
            ]
        },
        {
            "conditions": {"source.type": "app-service", "sink.type": "app-service", "is_authenticated": False, "source.boundary.isTrusted": True, "sink.boundary.isTrusted": True},
            "threats": [
                {
                    "description": "Elevation of Privilege: Lack of authentication in East-West traffic between microservices ({source.name} to {sink.name}) inside a trusted zone breaks Zero Trust principles.",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1021", "T1210"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },

        # --- NEW RULES BASED ON DATAFLOW ATTRIBUTES ---
        {
            "conditions": {"authentication": "credentials", "is_encrypted": False},
            "threats": [
                {
                    "description": "Credentials in dataflow from {source.name} to {sink.name} are sent over an unencrypted channel.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1552"],
                    "impact": 5,
                    "likelihood": 5
                }
            ]
        },
        {
            "conditions": {"authentication": "credentials"},
            "threats": [
                {
                    "description": "Spoofing of {source.name} towards {sink.name} with stolen or guessed credentials (single-factor authentication)",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1078", "T1110"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"authentication": "token"},
            "threats": [
                {
                    "description": "Spoofing of {source.name} towards {sink.name} by replaying a stolen or leaked token",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1550.001"],
                    "impact": 3,
                    "likelihood": 2
                }
            ]
        },
        {
            "conditions": {"authorization": "none", "readonly": False},
            "threats": [
                {
                    "description": "Dataflow from {source.name} to {sink.name} allows write operations without any authorization specified, risking unauthorized tampering.",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1565.002"],
                    "impact": 4,
                    "likelihood": 3
                }
            ]
        },
        {
            "conditions": {"vpn": False, "source.boundary.isTrusted": False},
            "threats": [
                {
                    "description": "Dataflow from untrusted source {source.name} to {sink.name} does not use a VPN, exposing it to interception.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1557"],
                    "impact": 3,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"ip_filtered": False, "sink.boundary.isTrusted": True},
            "threats": [
                {
                    "description": "Dataflow from {source.name} to trusted component {sink.name} is not protected by IP filtering, allowing connections from any source.",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1133"],
                    "impact": 3,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"protocol": "syslog"},
            "threats": [
                {
                    "description": "Unsigned syslog from {source.name} to {sink.name}: forged or dropped log entries go unnoticed",
                    "stride_category": "Repudiation",
                    "attack_ids": ["T1562.006", "T1070"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        }
    ],
    "actors": [
        # Original Rules. An actor declared with authenticity=none has no account:
        # it is the adversary, not a user who can be phished or deny an action.
        {
            "conditions": {},
            "unless": {"authenticity": "none"},
            "threats": [
                {
                    "description": "Identity spoofing of the actor {name} with a stolen account",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1078"],
                    "impact": 3,
                    "likelihood": 3
                }
            ]
        },
        # Insiders: they hold rights worth phishing for or abusing.
        {
            "conditions": {"isTrusted": True},
            "unless": {"authenticity": "none"},
            "threats": [
                {
                    "description": "Phishing of {name} to obtain their access to the system",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1566"],
                    "impact": 4,
                    "likelihood": 3
                },
                {
                    "description": "Privilege abuse by actor {name} to gain unauthorized access or perform unauthorized actions",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1078"],
                    "impact": 4,
                    "likelihood": 3,
                    "capec_ids": ["CAPEC-122"]
                }
            ]
        },
        # --- NEW RULES BASED ON ACTOR ATTRIBUTES ---
        {
            "conditions": {"authenticity": "credentials"},
            "threats": [
                {
                    "description": "Actor {name} uses single-factor authentication (credentials only), increasing risk from phishing and credential stuffing.",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1110.004", "T1566"],
                    "impact": 4,
                    "likelihood": 4
                }
            ]
        },
        {
            "conditions": {"isTrusted": False},
            "threats": [
                {
                    "description": "Untrusted actor {name} may attempt to inject malicious data or exploit vulnerabilities in connected systems.",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1190", "T1059"],
                    "impact": 4,
                    "likelihood": 5
                }
            ]
        }
    ]
}

# -----------------------------------------------------------------------------
# OT / ICS rules (ATT&CK for ICS technique ids, T08xx)
# -----------------------------------------------------------------------------
# Built from the ATT&CK for ICS matrix (v17.1, threat_analysis/external_data/ics-attack.json)
# and the asset types of the OT section of config/asset_types_community.yaml.

def _ot(description, stride, attack_ids, impact=5, likelihood=3):
    return {"description": description, "stride_category": stride, "attack_ids": attack_ids,
            "impact": impact, "likelihood": likelihood}


_OT_SERVER_RULES = [
    {
        "conditions": {"type": "scada"},
        "threats": [
            _ot("An attacker with access to the HMI/SCADA {name} operates the process through its "
                "graphical interface (e.g. opens breakers by remote-controlling the operator console)",
                "Tampering", ["T0823", "T0831"], likelihood=4),
            _ot("Loss of view or control of the process: {name} is wiped, crashed or blocked from "
                "sending commands and receiving status", "Denial of Service",
                ["T0813", "T0815", "T0803", "T0804"]),
        ],
    },
    {
        "conditions": {"type": "rtu"},
        "threats": [
            _ot("Unauthorized command messages sent to {name} open or close the equipment it drives",
                "Tampering", ["T0855", "T0831"], likelihood=4),
            _ot("Malicious or corrupted firmware uploaded to {name} bricks it or hides changes",
                "Tampering", ["T0857", "T0839"]),
            _ot("{name} is restarted, shut down or flooded so that field equipment can no longer be "
                "controlled", "Denial of Service", ["T0816", "T0814", "T0827"]),
        ],
    },
    {
        "conditions": {"type": "ied"},
        "threats": [
            _ot("Protection relay {name} is put into a denial-of-service state so it no longer trips "
                "on faults", "Denial of Service", ["T0814", "T0816", "T0837"]),
            _ot("Unauthorized commands or setting changes on {name} (protection function disabled, "
                "breaker operated)", "Tampering", ["T0855", "T0838", "T0880"]),
        ],
    },
    {
        "conditions": {"type": "plc"},
        "threats": [
            _ot("Program download or modification on {name} changes the control logic",
                "Tampering", ["T0843", "T0821", "T0831"]),
            _ot("Unauthorized command messages to {name} drive the process outside safe bounds",
                "Tampering", ["T0855", "T0836"]),
            _ot("{name} is stopped, restarted or its response functions inhibited",
                "Denial of Service", ["T0816", "T0881", "T0814"]),
        ],
    },
    {
        "conditions": {"type": "serial-gateway"},
        "threats": [
            _ot("Malicious firmware written to serial-to-Ethernet gateway {name} cuts the link to the "
                "field devices until it is replaced on site", "Tampering", ["T0857", "T0839"], likelihood=4),
            _ot("Serial communication through {name} is blocked so commands and status no longer "
                "reach the field", "Denial of Service", ["T0805", "T0816", "T0826"]),
        ],
    },
    {
        "conditions": {"type": "data-historian"},
        "threats": [
            _ot("Remote exploitation of historian {name} gives a foothold that bridges the IT and "
                "control networks", "Elevation of Privilege", ["T0866", "T0886"], likelihood=4),
            _ot("Process data and network details collected from historian {name}",
                "Information Disclosure", ["T0811", "T0802"]),
        ],
    },
    {
        "conditions": {"type": "engineering-workstation"},
        "threats": [
            _ot("Scripts and command-line tools run on {name} to stage tools and operate the "
                "control system", "Tampering", ["T0807", "T0853", "T0867"], likelihood=4),
            _ot("Valid accounts and remote services reused from {name} to move through the control "
                "network", "Elevation of Privilege", ["T0859", "T0886", "T0812"]),
        ],
    },
    {
        "conditions": {"type": "ot-jump-host"},
        "threats": [
            _ot("Stolen credentials used through remote access {name} to enter the control network",
                "Spoofing", ["T0822", "T0859", "T0886"], likelihood=4),
        ],
    },
    {
        "conditions": {"type": "ups"},
        "threats": [
            _ot("UPS {name} is reconfigured or shut down through its management interface so that "
                "the control centre loses power during the attack", "Denial of Service",
                ["T0816", "T0826", "T0814"]),
        ],
    },
]

# Cleartext OT protocols: no authentication of the master, commands can be forged or blocked.
_OT_PROTOCOLS = ["Modbus", "DNP3", "IEC-104", "IEC-101", "IEC-61850", "OPC-DA", "Serial"]

_OT_FLOW_RULES = [
    {
        "conditions": {"protocol": proto, "is_authenticated": False},
        "threats": [
            _ot("Forged " + proto + " commands injected on the {source.name} to {sink.name} link (unauthenticated industrial protocol)",
                "Tampering", ["T0855", "T0830"], likelihood=4),
            _ot("Spoofed " + proto + " status reports on the {source.name} to {sink.name} link hide the attack from operators",
                "Spoofing", ["T0856", "T0830"]),
            _ot(proto + " traffic on the {source.name} to {sink.name} link sniffed to map the process and its devices",
                "Information Disclosure", ["T0842", "T0840"], impact=3),
            _ot("Commands or reports on the {source.name} to {sink.name} link blocked so the process can no longer be controlled",
                "Denial of Service", ["T0803", "T0804"]),
        ],
    }
    for proto in _OT_PROTOCOLS
]

THREAT_RULES["servers"].extend(_OT_SERVER_RULES)
THREAT_RULES["dataflows"].extend(_OT_FLOW_RULES)

# -----------------------------------------------------------------------------
# Radio links and satellite navigation: anyone in range can transmit, nobody sits "in the middle"
# -----------------------------------------------------------------------------

_JAMMING = {
    "radio": "The radio link between {source.name} and {sink.name} is jammed or saturated with false "
             "messages, so that genuine ones no longer get through",
    "wifi": "The Wi-Fi link between {source.name} and {sink.name} is cut with forged deauthentication "
            "frames or jamming",
}

_RADIO_FLOW_RULES = [
    rule
    for medium, jamming in _JAMMING.items()
    for rule in (
        {
            "conditions": {"medium": medium, "first_of_link": True},
            "threats": [_ot(jamming, "Denial of Service", ["T0814"], impact=4)],
        },
        {
            "conditions": {"medium": medium, "is_authenticated": False, "is_encrypted": False},
            "threats": [
                _ot("A nearby transmitter sends forged or replayed messages that {sink.name} accepts as coming "
                    "from {source.name}: the radio link does not authenticate its sender",
                    "Spoofing", ["T0860", "T0856"], impact=4, likelihood=4),
            ],
        },
        {
            # Sensitive data in cleartext has its own rule above.
            "conditions": {"medium": medium, "is_encrypted": False, "first_of_link": True, "private_data": True},
            "unless": {"contains_sensitive_data": True},
            "threats": [
                _ot("Anyone in radio range reads the unencrypted messages between {source.name} and {sink.name}",
                    "Information Disclosure", ["T0887"], impact=3, likelihood=4),
            ],
        },
    )
] + [
    {
        "conditions": {"medium": "gnss", "first_of_link": True},
        "threats": [
            _ot("Counterfeit satellite navigation signals give {sink.name} a false position or time",
                "Spoofing", ["T0856"], impact=4),
            _ot("Satellite navigation signals received by {sink.name} are jammed: position or time is lost",
                "Denial of Service", ["T0814"], impact=4),
        ],
    },
]

THREAT_RULES["dataflows"].extend(_RADIO_FLOW_RULES)

# -----------------------------------------------------------------------------
# ASTERIX (radar) and NMEA (navigation sensors): often multicast or broadcast, so any host of
# the network can read them and send its own messages, without sitting between the two ends
# -----------------------------------------------------------------------------

_FEED_RULES = [
    {
        "conditions": {"open_feed": "asterix"},
        "threats": [
            _ot("Any host of the network injects forged ASTERIX messages in the name of {source.name}: {sink.name} "
                "shows false targets or no longer shows real ones", "Spoofing", ["T0856"], likelihood=4),
            _ot("{sink.name} is made unusable by ASTERIX messages that flood it or fill its picture with false "
                "echoes", "Denial of Service", ["T0814", "T0815"], impact=4),
            _ot("Cleartext ASTERIX traffic from {source.name} to {sink.name} is read to follow what the radar sees",
                "Information Disclosure", ["T0842"], impact=3),
        ],
    },
    {
        "conditions": {"open_feed": "nmea"},
        "threats": [
            _ot("Forged NMEA sentences sent in the name of {source.name} give {sink.name} a false position, "
                "heading, speed or AIS target", "Spoofing", ["T0856"], impact=4, likelihood=4),
            _ot("Cleartext NMEA traffic from {source.name} to {sink.name} is read to follow the position and state "
                "of the vehicle", "Information Disclosure", ["T0842"], impact=3),
        ],
    },
]

THREAT_RULES["dataflows"].extend(_FEED_RULES)

# -----------------------------------------------------------------------------
# On-premises administration: what a compromised domain controller or management
# server gives an attacker
# -----------------------------------------------------------------------------

_ADMIN_SERVER_RULES = [
    {
        "conditions": {"type": "domain-controller"},
        "threats": [
            _ot("An attacker with administrator rights on {name} creates or alters domain accounts to keep "
                "their access", "Elevation of Privilege", ["T1098", "T1136.002"]),
            _ot("A group policy changed on {name} runs malware (wiper, ransomware) on every machine of the "
                "domain through a scheduled task", "Tampering", ["T1484.001", "T1053.005"]),
            _ot("The domain password database (ntds.dit) is copied from {name}", "Information Disclosure",
                ["T1003.003"]),
        ],
    },
    {
        "conditions": {"type": "domain-controller", "logs_collected": False},
        "threats": [
            _ot("An intruder on {name} clears its event logs and turns auditing off: the model shows no "
                "copy of these logs elsewhere", "Repudiation", ["T1070.001", "T1562.002"], impact=4),
        ],
    },
    {
        "conditions": {"type": "management-server", "logs_collected": False},
        "threats": [
            _ot("An intruder on {name} erases the trace of the commands sent to the systems it manages: "
                "the model shows no copy of its logs elsewhere", "Repudiation", ["T1070"], impact=4),
        ],
    },
]

# Equipment that a bad firmware or configuration puts out of service until someone replaces it.
_ADMIN_FLOW_RULES = [
    {
        "conditions": {"source.type": "management-server", "sink.type": sink},
        "threats": [
            _ot("An attacker on {source.name} uses its legitimate management channel to overwrite the "
                "firmware or memory of {sink.name} and put it out of service", "Denial of Service",
                ["T1495"]),
        ],
    }
    for sink in ("iot-gateway", "iot-device", "router", "switch", "firewall")
]

THREAT_RULES["servers"].extend(_ADMIN_SERVER_RULES)
THREAT_RULES["dataflows"].extend(_ADMIN_FLOW_RULES)
