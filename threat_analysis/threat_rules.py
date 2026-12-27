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
# - "mitigations": One or two concrete measures, shown in the reports.
#
# - "attack_ids": The ATT&CK techniques of the threat. "capec_ids" is optional: without it,
#   no CAPEC pattern is shown.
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
from threat_analysis.web_app_rules import GRAPHQL_FLOW_RULES, WEB_APP_SERVER_RULES
from threat_analysis.declared_attribute_rules import (
    ACTOR_ATTRIBUTE_RULES, FLOW_ATTRIBUTE_RULES, SERVER_ATTRIBUTE_RULES,
    NEW_ACTOR_RULES, NEW_FLOW_RULES, NEW_SERVER_RULES,
)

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
            # patch_level=outdated has its own, sharper threat; patched AND hardened needs none.
            "unless": [{"cloud_managed": True}, {"exposed": True}, {"patch_level": "outdated"},
                       {"patch_level": "current", "isHardened": True}],
            "threats": [
                {
                    "description": "Unpatched software or weak configuration on {name} exploited to take control of it",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1210"],
                    "impact": 4,
                    "likelihood": 3,
                    "mitigations": [
                        "Track the versions in use, apply security updates on a set schedule, and isolate what cannot be updated",
                        "Remove unused services and default accounts according to a hardening guide"
                    ]
                }
            ]
        },
        {
            "conditions": {},
            "unless": [{"cloud_managed": True}, {"exposed": False}, {"patch_level": "outdated"},
                       {"patch_level": "current", "isHardened": True}],
            "threats": [
                {
                    "description": "Unpatched software or weak configuration on exposed server {name} exploited from outside to take control of it",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1190"],
                    "impact": 4,
                    "likelihood": 4,
                    "mitigations": [
                        "Apply updates for exploited flaws within days, or filter the service until the update is possible",
                        "Expose only the necessary ports and keep administration off the Internet"
                    ]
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
                    "capec_ids": ["CAPEC-480"],
                    "mitigations": [
                        "Run the container unprivileged, with seccomp and without host mounts",
                        "Keep the kernel and container runtime up to date"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Validate each event against a schema before use",
                        "Give the function a role limited to its task"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Add a second instance on independent infrastructure with automatic failover",
                        "Test the failover and define a degraded mode"
                    ]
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
                    "likelihood": 5,
                    "mitigations": [
                        "Encrypt the disks or database with keys kept outside the server"
                    ]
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
                    "capec_ids": ["CAPEC-1"],
                    "mitigations": [
                        "Restrict database access to named service accounts with the least rights",
                        "Encrypt sensitive columns and alert on unusual reads"
                    ]
                },
                {
                    "description": "Data corruption or tampering in {name} via unauthorized write access",
                    "stride_category": "Tampering",
                    "attack_ids": ["T1565.001"],
                    "impact": 5,
                    "likelihood": 4,
                    "mitigations": [
                        "Limit write rights to the applications that need them and keep a history of changes",
                        "Keep backups that the database administrators cannot alter, and test restoration"
                    ]
                },
                {
                    "description": "Denial of Service against {name} through resource-intensive queries or excessive connections",
                    "stride_category": "Denial of Service",
                    "attack_ids": ["T1499.003", "T1499.002"],
                    "impact": 4,
                    "likelihood": 3,
                    "capec_ids": ["CAPEC-130"],
                    "mitigations": [
                        "Set time, memory and connection limits per account",
                        "Put a connection pool in front and watch slow queries"
                    ]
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
                    "likelihood": 5,
                     "mitigations": [
                         "Use parameterized queries in every client application",
                         "Disable command execution from SQL and remove administrator rights from application accounts"
                     ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Deny by default, and give each rule an owner and an expiry date",
                        "Test the filtering from each zone after every change"
                    ]
                },
                {
                    "description": "Vulnerability in the management interface of {name} leading to critical privilege escalation",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1190", "T1068"],
                    "impact": 5,
                    "likelihood": 5,
                    "capec_ids": ["CAPEC-233"],
                    "mitigations": [
                        "Open the management interface only to a dedicated administration network",
                        "Apply the vendor's fixes within days and require multi-factor authentication"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Filter web traffic with a WAF in front of the applications, and fix the flaws in the applications themselves"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Mirror the traffic to a network detection sensor and send its alerts to the monitoring team"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Enforce phishing-resistant multi-factor authentication, administrators first"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Escape user input in LDAP filters with the library's functions",
                        "Bind with a read-only account"
                    ]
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
                    "capec_ids": ["CAPEC-217"],
                    "mitigations": [
                        "Allow only TLS 1.2 and 1.3 with forward-secret ciphers, and check the configuration regularly"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Disable trunk negotiation on access ports and do not use the native VLAN",
                        "Filter between VLANs on a firewall"
                    ]
                },
                {
                    "description": "MAC flooding attack on {name} to force it into a hub-like state, enabling network sniffing and information disclosure",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040"],
                    "impact": 3,
                    "likelihood": 3,
                    "mitigations": [
                        "Limit MAC addresses per port (port security) or use 802.1X"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Put anti-DDoS protection and rate limiting in front of the service",
                        "Write and test a response procedure with the provider"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Block connections between this system and those it does not need to reach",
                        "Use separate administration accounts with different passwords on each system"
                    ]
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
                    "likelihood": 5,
                    "mitigations": [
                        "Reach the interface only through a bastion with multi-factor authentication",
                        "Replace default accounts and log administrator actions"
                    ]
                },
                {
                    "description": "Authentication bypass on the management interface of {name}",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1556", "T1190"],
                    "impact": 5,
                    "likelihood": 4,
                    "capec_ids": ["CAPEC-115"],
                    "mitigations": [
                        "Keep the interface off user and Internet networks",
                        "Apply the vendor's fixes and alert on new administrator accounts"
                    ]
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
                    "capec_ids": ["CAPEC-125"],
                    "mitigations": [
                        "Set quotas per client and per route, and limits on request size and duration"
                    ]
                },
                {
                    "description": "Weak or missing authentication on routes managed by {name}, allowing unauthorized access to backend services.",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1190", "T1078"],
                    "impact": 5,
                    "likelihood": 4,
                    "mitigations": [
                        "Refuse by default any route without an authentication policy",
                        "Make the backend services verify the caller's token too"
                    ]
                },
                {
                    "description": "Stolen access token replayed against {name} to call the backend as its owner",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1550.001"],
                    "impact": 4,
                    "likelihood": 3,
                    "mitigations": [
                        "Use short-lived tokens bound to the client (mTLS or DPoP)",
                        "Check audience and scope, and allow revocation"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Allow only signed images from approved bases",
                        "Scan images at build and rebuild them when a fix is published"
                    ]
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
                    "likelihood": 5,
                    "mitigations": [
                        "Turn on Block Public Access for the account and serve public files through a CDN"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Use group managed service accounts, or service passwords of at least 25 random characters",
                        "Disable RC4 and alert on bursts of service ticket requests"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Block macros and unsigned programs from the Internet and deploy an EDR",
                        "Work without local administrator rights"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Enforce DMARC, with SPF and DKIM, and flag external senders",
                        "Give users a one-click way to report a message"
                    ]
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
                    "capec_ids": ["CAPEC-555", "CAPEC-645"],
                    "mitigations": [
                        "Require multi-factor authentication for each session and record the sessions",
                        "Allow from the bastion only the administration flows that are needed"
                    ]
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
                    "capec_ids": ["CAPEC-555", "CAPEC-645"],
                    "mitigations": [
                        "Administer from dedicated workstations with a separate account per tier",
                        "Filter the management server's outgoing connections"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Limit requests and connection time per client, and cache at the edge"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Subscribe to upstream anti-DDoS filtering sized above the link's capacity"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Reserve a concurrency limit per function and throttle at the API gateway",
                        "Set a budget alert"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Set quotas on message size, queue length and rate per producer",
                        "Send unprocessable messages to a dead-letter queue"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Refuse recursion for outside clients and turn on response rate limiting",
                        "Serve the zone from several networks (anycast or secondary servers)"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Turn on the database audit log with named accounts and send it to another system"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Keep a write-once copy of the logs under separate administration",
                        "Alert when a source stops sending"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Keep a write-once copy of the logs under separate administration",
                        "Alert when a source stops sending"
                    ]
                }
            ]
        }
    ],
    "dataflows": [
        # Original Rules
        {
            "conditions": {"is_encrypted": False},
            # The sensitive-data and credentials rules below state the same fact more precisely.
            "unless": [{"contains_sensitive_data": True}, {"authentication": "credentials"}, {"carries_secrets": True},
                       *_OWN_RULES],
            "threats": [
                {
                    "description": "Data interception on an unencrypted channel from {source.name} to {sink.name} (Man-in-the-Middle attack)",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1557"],
                    "impact": 4,
                    "likelihood": 4,
                    "mitigations": [
                        "Encrypt the link with TLS 1.2 or later, or with a VPN when the protocol cannot be changed"
                    ]
                }
            ]
        },
        {
            "conditions": {"is_authenticated": False, "authentication": "none"},
            # integrity_protected=True: signed or MAC'd messages authenticate their sender.
            "unless": [{"crosses_trust_boundary": True}, {"integrity_protected": True}, *_OWN_RULES],
            "threats": [
                {
                    "description": "Spoofing of data from {source.name} to {sink.name} due to lack of authentication",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1557"],
                    "impact": 3,
                    "likelihood": 3,
                    "mitigations": [
                        "Authenticate the sender of each message (mutual TLS, signature or shared key)"
                    ]
                }
            ]
        },
        {
            "conditions": {"contains_sensitive_data": True, "is_encrypted": False},
            "unless": [{"authentication": "credentials"}, {"carries_secrets": True}, {"medium": "local"}],
            "threats": [
                {
                    "description": "Sensitive data transmitted in cleartext from {source.name} to {sink.name}, leading to critical information disclosure",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1557"],
                    "impact": 5,
                    "likelihood": 5,
                    "mitigations": [
                        "Encrypt the link (TLS 1.2 or later, WPA3 on Wi-Fi, VPN otherwise)",
                        "Encrypt or remove the sensitive fields before sending"
                    ]
                }
            ]
        },
        {
            "conditions": {"crosses_trust_boundary": True, "is_authenticated": False, "authentication": "none"},
            "unless": [{"integrity_protected": True}, *_OWN_RULES],
            "threats": [
                {
                    "description": "Potential for spoofing attacks on data crossing trust boundaries from {source.name} to {sink.name} without proper authentication",
                    "stride_category": "Spoofing",
                    "attack_ids": ["T1557"],
                    "impact": 4,
                    "likelihood": 4,
                    "mitigations": [
                        "Authenticate both ends at the boundary (mutual TLS or signed messages)",
                        "Accept only the expected sources and message formats"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Allow from the DMZ only the listed flows, through a firewall with logging",
                        "Reverse the flow where possible, so that the internal network opens the connection"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "End inbound connections on a reverse proxy that inspects the requests"
                    ]
                }
            ]
        },
        {
            # Passwords, keys or tokens: data type credentials/secret, isPassword,
            # isCryptographicKey or isCredentials on a data item.
            "conditions": {"carries_secrets": True, "is_encrypted": False},
            "unless": {"authentication": "credentials"},
            "threats": [
                {
                    "description": "Critical Spoofing/Info Disclosure: Credentials for {sink.name} are sent unencrypted from {source.name}.",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1040", "T1552"],
                    "impact": 5,
                    "likelihood": 5,
                    "mitigations": [
                        "Encrypt the link and change the credentials already exposed"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Require a named service account for each client of the database",
                        "Accept connections only from the application servers"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Replace FTP with SFTP or FTPS and change the passwords already used"
                    ]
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
                    "likelihood": 5,
                    "mitigations": [
                        "Revoke the exposed secrets, then move them to a vault",
                        "Block secrets at commit time with a scanner"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Require authentication, with separate rights to read and to publish",
                        "Verify image signatures at deployment"
                    ]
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
                    "likelihood": 5,
                    "mitigations": [
                        "Give each device its own certificate or key and reject unknown devices"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Turn on mutual TLS between services (service mesh) with an explicit allow policy"
                    ]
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
                    "likelihood": 5,
                    "mitigations": [
                        "Encrypt the link and change the credentials already exposed"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Add a second factor, or a client certificate for machine accounts",
                        "Alert on connections from an unusual place or at an unusual time"
                    ]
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
                    "likelihood": 2,
                    "mitigations": [
                        "Shorten the token's life and bind it to the client (mTLS or DPoP)"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Check the sender's rights on the receiving side for each write operation"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Carry this flow in a VPN, or use TLS with mutual authentication"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Accept only the expected source addresses, in addition to authentication"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Send syslog over TLS with client certificates (RFC 5425)",
                        "Alert when a source goes silent"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Require multi-factor authentication and alert on unusual sign-ins"
                    ]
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
                    "likelihood": 3,
                    "mitigations": [
                        "Use phishing-resistant authentication (FIDO2 key or passkey)",
                        "Train users to report suspicious messages"
                    ]
                },
                {
                    "description": "Social engineering of {name} (fake support call, recruiter, conference contact) "
                                   "to learn how the system is built and run, before an attack",
                    "stride_category": "Information Disclosure",
                    "attack_ids": ["T1598", "T1589"],
                    "impact": 2,
                    "likelihood": 3,
                    "mitigations": [
                        "Tell staff which information about the system is not public, and how to check who is asking",
                        "Limit what is published about the architecture, suppliers and staff"
                    ]
                },
                {
                    "description": "Privilege abuse by actor {name} to gain unauthorized access or perform unauthorized actions",
                    "stride_category": "Elevation of Privilege",
                    "attack_ids": ["T1078"],
                    "impact": 4,
                    "likelihood": 3,
                    "capec_ids": ["CAPEC-122"],
                    "mitigations": [
                        "Limit rights to the role and review them regularly",
                        "Log sensitive actions and require a second person for the most critical ones"
                    ]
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
                    "likelihood": 4,
                    "mitigations": [
                        "Add a second factor, preferably a FIDO2 key or passkey"
                    ]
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
                    "likelihood": 5,
                    "mitigations": [
                        "Validate all input from this actor and filter it at the boundary",
                        "Limit what it can reach to the published services"
                    ]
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

def _ot(description, stride, attack_ids, impact=5, likelihood=3, mitigations=(), capec_ids=()):
    return {"description": description, "stride_category": stride, "attack_ids": attack_ids,
            "impact": impact, "likelihood": likelihood, "mitigations": list(mitigations),
            "capec_ids": list(capec_ids)}


_OT_SERVER_RULES = [
    {
        "conditions": {"type": "scada"},
        "threats": [
            _ot("An attacker with access to the HMI/SCADA {name} operates the process through its "
                "graphical interface (e.g. opens breakers by remote-controlling the operator console)",
                "Tampering", ["T0823", "T0831"], likelihood=4,
                mitigations=["Keep remote access to operator consoles closed by default, and open it on request with multi-factor authentication",
                             "Require a confirmation at the console for critical commands"]),
            _ot("Loss of view or control of the process: {name} is wiped, crashed or blocked from "
                "sending commands and receiving status", "Denial of Service",
                ["T0813", "T0815", "T0803", "T0804", "T0828", "T1485"],
                mitigations=["Keep offline images of the station and rehearse its restoration",
                             "Keep a backup console and a manual operating procedure"]),
        ],
    },
    {
        "conditions": {"type": "rtu"},
        "threats": [
            _ot("Unauthorized command messages sent to {name} open or close the equipment it drives",
                "Tampering", ["T0855", "T0831"], likelihood=4,
                mitigations=["Accept commands only from the declared masters (allowlist or OT firewall)",
                             "Use the authenticated version of the protocol where the equipment supports it"]),
            _ot("Malicious or corrupted firmware uploaded to {name} bricks it or hides changes",
                "Tampering", ["T0857", "T0839"],
                mitigations=["Accept only firmware signed by the manufacturer and lock remote updates outside maintenance",
                             "Keep spare units and a reference copy of the firmware"]),
            _ot("{name} is restarted, shut down or flooded so that field equipment can no longer be "
                "controlled", "Denial of Service", ["T0816", "T0814", "T0827"],
                mitigations=["Limit who can reach the device with an OT firewall",
                             "Plan local manual control and a watchdog that restarts the device safely"]),
        ],
    },
    {
        "conditions": {"type": "ied"},
        "threats": [
            _ot("Protection relay {name} is put into a denial-of-service state so it no longer trips "
                "on faults", "Denial of Service", ["T0814", "T0816", "T0837"],
                mitigations=["Isolate protection relays in their own zone and block their maintenance ports",
                             "Add independent backup protection and monitor each relay's health"]),
            _ot("Unauthorized commands or setting changes on {name} (protection function disabled, "
                "breaker operated)", "Tampering", ["T0855", "T0838", "T0880"],
                mitigations=["Require a password and a local switch to change settings",
                             "Compare the settings with an approved reference regularly"]),
        ],
    },
    {
        "conditions": {"type": "plc"},
        "threats": [
            _ot("Program download or modification on {name} changes the control logic",
                "Tampering", ["T0843", "T0821", "T0831"],
                mitigations=["Leave the controller's key switch in RUN and protect its program with a password",
                             "Compare the running program with the approved version"]),
            _ot("Unauthorized command messages to {name} drive the process outside safe bounds",
                "Tampering", ["T0855", "T0836"],
                mitigations=["Check commands and limits in the controller itself",
                             "Keep safety functions on an independent system"]),
            _ot("{name} is stopped, restarted or its response functions inhibited",
                "Denial of Service", ["T0816", "T0881", "T0814"],
                mitigations=["Block stop and restart commands from anything but the engineering workstation",
                             "Define a safe state on loss of the controller"]),
        ],
    },
    {
        "conditions": {"type": "serial-gateway"},
        "threats": [
            _ot("Malicious firmware written to serial-to-Ethernet gateway {name} cuts the link to the "
                "field devices until it is replaced on site", "Tampering", ["T0857", "T0839"], likelihood=4,
                mitigations=["Change default passwords and block firmware updates from the operational network",
                             "Keep configured spare gateways on site"]),
            _ot("Serial communication through {name} is blocked so commands and status no longer "
                "reach the field", "Denial of Service", ["T0805", "T0816", "T0826"],
                mitigations=["Monitor the link and alert on silence",
                             "Plan a second path or local operation of the equipment"]),
        ],
    },
    {
        "conditions": {"type": "data-historian"},
        "threats": [
            _ot("Remote exploitation of historian {name} gives a foothold that bridges the IT and "
                "control networks", "Elevation of Privilege", ["T0866", "T0886"], likelihood=4,
                mitigations=["Place the historian in a DMZ, with data pushed one way from the control network",
                             "Apply its updates and forbid connections from it to the control network"]),
            _ot("Process data and network details collected from historian {name}",
                "Information Disclosure", ["T0811", "T0802"],
                mitigations=["Limit read access to named accounts and needed tags",
                             "Remove network diagrams and configurations from the historian"]),
        ],
    },
    {
        "conditions": {"type": "engineering-workstation"},
        "threats": [
            _ot("Scripts and command-line tools run on {name} to stage tools and operate the "
                "control system", "Tampering", ["T0807", "T0853", "T0867"], likelihood=4,
                mitigations=["Allow only approved programs (application allowlisting)",
                             "Do not use this workstation for e-mail or web browsing"]),
            _ot("Valid accounts and remote services reused from {name} to move through the control "
                "network", "Elevation of Privilege", ["T0859", "T0886", "T0812"],
                mitigations=["Use accounts separate from the office domain, different for each zone",
                             "Filter remote services between zones"]),
        ],
    },
    {
        "conditions": {"type": "ot-jump-host"},
        "threats": [
            _ot("Stolen credentials used through remote access {name} to enter the control network",
                "Spoofing", ["T0822", "T0859", "T0886"], likelihood=4,
                mitigations=["Require multi-factor authentication and open each session on request for a limited time",
                             "Record the sessions and cut inactive ones"]),
        ],
    },
    {
        "conditions": {"type": "ups"},
        "threats": [
            _ot("UPS {name} is reconfigured or shut down through its management interface so that "
                "the control centre loses power during the attack", "Denial of Service",
                ["T0816", "T0826", "T0814"],
                mitigations=["Put the management card on an isolated network, change its default password and disable remote shutdown"]),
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
                "Tampering", ["T0855", "T0830"], likelihood=4,
                mitigations=["Accept commands only from the declared masters (OT firewall that understands the protocol)",
                             "Use the secure version of the protocol, or an authenticated tunnel between sites"]),
            _ot("Spoofed " + proto + " status reports on the {source.name} to {sink.name} link hide the attack from operators",
                "Spoofing", ["T0856", "T0830"],
                mitigations=["Compare reports with an independent measurement and alert on differences",
                             "Isolate the link and authenticate its two ends (tunnel or secure version of the protocol)"]),
            _ot(proto + " traffic on the {source.name} to {sink.name} link sniffed to map the process and its devices",
                "Information Disclosure", ["T0842", "T0840"], impact=3,
                mitigations=["Isolate the control network and encrypt the links that leave the site"]),
            _ot("Commands or reports on the {source.name} to {sink.name} link blocked so the process can no longer be controlled",
                "Denial of Service", ["T0803", "T0804"],
                mitigations=["Monitor the link and alert on loss of communication",
                             "Plan a second path and a local operating procedure"]),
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
    "radio": ("The radio link between {source.name} and {sink.name} is jammed or saturated with false "
              "messages, so that genuine ones no longer get through",
              "CAPEC-601",
              ["Plan an independent second means (other frequency, other link) and a procedure for loss of signal",
               "Monitor the spectrum or signal quality and have a way to locate and report the interference"]),
    "wifi": ("The Wi-Fi link between {source.name} and {sink.name} is cut with forged deauthentication "
             "frames or jamming",
             "CAPEC-604",
             ["Require protected management frames (802.11w, mandatory in WPA3)",
              "Use a cable, or plan a second link, for what must not stop"]),
}

_RADIO_FLOW_RULES = [
    rule
    for medium, (jamming, capec, fallback) in _JAMMING.items()
    for rule in (
        {
            "conditions": {"medium": medium, "first_of_link": True},
            "threats": [_ot(jamming, "Denial of Service", ["T0814"], impact=4, capec_ids=[capec],
                            mitigations=fallback)],
        },
        {
            "conditions": {"medium": medium, "is_authenticated": False, "is_encrypted": False},
            "threats": [
                _ot("A nearby transmitter sends forged or replayed messages that {sink.name} accepts as coming "
                    "from {source.name}: the radio link does not authenticate its sender",
                    "Spoofing", ["T0860", "T0856"], impact=4, likelihood=4,
                    mitigations=["Authenticate messages at protocol level where a standard allows it, or else cross-check them with an independent source",
                                 "Reject implausible or repeated messages and alert the operator"]),
            ],
        },
        {
            "conditions": {"medium": medium, "is_authenticated": False, "is_encrypted": False, "first_of_link": True},
            "threats": [
                _ot("Messages between {source.name} and {sink.name} are altered over the air (a stronger signal "
                    "overshadows a frame, or flips some of its bits): {sink.name} acts on modified content",
                    "Tampering", ["T0830"], impact=4,
                    mitigations=["Authenticate messages at protocol level where a standard allows it, or else check them against an independent source",
                                 "Reject implausible changes (position jumps, impossible values) and alert the operator"]),
            ],
        },
        {
            # The emissions themselves give away who is there, even when they carry nothing private.
            "conditions": {"medium": medium, "is_encrypted": False, "first_of_link": True},
            "unless": {"private_data": True},
            "threats": [
                _ot("The emissions between {source.name} and {sink.name} are received by anyone in range, who uses "
                    "them to detect, identify and follow the equipment that sends them",
                    "Information Disclosure", ["T0887"], impact=2, likelihood=4,
                    mitigations=["Limit emissions to what operations need, and assume that what is sent in clear is public"]),
            ],
        },
        {
            # Sensitive data in cleartext has its own rule above.
            "conditions": {"medium": medium, "is_encrypted": False, "first_of_link": True, "private_data": True},
            "unless": {"contains_sensitive_data": True},
            "threats": [
                _ot("Anyone in radio range reads the unencrypted messages between {source.name} and {sink.name}",
                    "Information Disclosure", ["T0887"], impact=3, likelihood=4,
                    mitigations=["Encrypt the link where the standard allows it, or else keep sensitive data off it"]),
            ],
        },
    )
] + [
    {
        "conditions": {"medium": "gnss", "first_of_link": True},
        "threats": [
            _ot("Counterfeit satellite navigation signals give {sink.name} a false position or time",
                "Spoofing", ["T0856"], impact=4, capec_ids=["CAPEC-628"],
                mitigations=["Cross-check position and time with independent sources (inertial, radio navigation aids, local clock) and alert on differences",
                             "Use a multi-constellation receiver with spoofing detection and, where available, Galileo OSNMA"]),
            _ot("Interference or a slowly drifting counterfeit signal degrades the position or time of {sink.name} "
                "without an alarm: the systems that use it display or act on wrong values",
                "Tampering", ["T0832"], impact=4, capec_ids=["CAPEC-628"],
                mitigations=["Monitor the integrity of position and time (RAIM, comparison with inertial or a local clock) and alert on drift",
                             "Show the crew or operator which source the position comes from and its estimated quality"]),
            _ot("Satellite navigation signals received by {sink.name} are jammed: position or time is lost",
                "Denial of Service", ["T0814"], impact=4, capec_ids=["CAPEC-601"],
                mitigations=["Keep an alternative means of navigation and a holdover clock, with a tested procedure",
                             "Use an antenna that rejects interference and alert on loss of signal quality"]),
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
                "shows false targets", "Spoofing", ["T0856"], likelihood=4,
                mitigations=["Carry the feed on a dedicated network or an authenticated tunnel, and accept only declared sources",
                             "Correlate tracks from several sensors and flag those seen by only one"]),
            _ot("Crafted ASTERIX messages sent in the name of {source.name} delete or move real targets in the "
                "picture of {sink.name}", "Tampering", ["T0832"], impact=4,
                mitigations=["Carry the feed on a dedicated network or an authenticated tunnel, and accept only declared sources",
                             "Compare the picture with a second sensor and alert when a track disappears from one only"]),
            _ot("{sink.name} is made unusable by ASTERIX messages that flood it or fill its picture with false "
                "echoes", "Denial of Service", ["T0814", "T0815"], impact=4,
                mitigations=["Limit the rate per source and filter unexpected senders before the display system",
                             "Keep an independent fallback display"]),
            _ot("Cleartext ASTERIX traffic from {source.name} to {sink.name} is read to follow what the radar sees",
                "Information Disclosure", ["T0842"], impact=3,
                mitigations=["Encrypt the feed between sites (IPsec) and isolate it from other networks"]),
        ],
    },
    {
        "conditions": {"open_feed": "nmea"},
        "threats": [
            _ot("Forged NMEA sentences sent in the name of {source.name} give {sink.name} a false position, "
                "heading, speed or AIS target", "Spoofing", ["T0856"], impact=4, likelihood=4,
                mitigations=["Separate the navigation network from the other on-board networks with a filtering gateway (IEC 61162-460)",
                             "Compare position, heading and speed between independent sensors"]),
            _ot("Cleartext NMEA traffic from {source.name} to {sink.name} is read to follow the position and state "
                "of the vehicle", "Information Disclosure", ["T0842"], impact=3,
                mitigations=["Keep the navigation network closed to other equipment and encrypt what leaves the vehicle"]),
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
                "their access", "Elevation of Privilege", ["T1098", "T1136.002"],
                mitigations=["Give administrator rights for a limited time, from dedicated workstations",
                             "Alert on new accounts and on changes to privileged groups"]),
            _ot("A group policy changed on {name} runs malware (wiper, ransomware) on every machine of the "
                "domain through a scheduled task", "Tampering", ["T1484.001", "T1053.005"],
                mitigations=["Limit who can edit group policies and alert on each change",
                             "Keep an offline backup of the directory and rehearse its restoration"]),
            _ot("The domain password database (ntds.dit) is copied from {name}", "Information Disclosure",
                ["T1003.003"],
                mitigations=["Administer domain controllers only from dedicated workstations and protect their backups",
                             "Alert on volume shadow copies and on replication requests from other machines"]),
        ],
    },
    {
        "conditions": {"type": "domain-controller", "logs_collected": False},
        "threats": [
            _ot("An intruder on {name} clears its event logs and turns auditing off: the model shows no "
                "copy of these logs elsewhere", "Repudiation", ["T1070.001", "T1562.002"], impact=4,
                mitigations=["Forward the event logs at once to a collector that domain administrators cannot change"]),
        ],
    },
    {
        "conditions": {"type": "management-server"},
        "threats": [
            _ot("An intruder on {name} reads its inventory: every managed device, its version, its "
                "configuration and its connections, which tells them what to hit and how",
                "Information Disclosure", ["T1082", "T1049", "T1018"], impact=3,
                mitigations=["Restrict who can read the inventory and alert on bulk exports"]),
            _ot("An intruder on {name} changes or deletes the administrator accounts so that defenders "
                "cannot log in to stop the attack", "Denial of Service", ["T1531"], impact=4,
                mitigations=["Keep a break-glass account outside the managed directory, tested regularly"]),
        ],
    },
    {
        "conditions": {"type": "management-server", "logs_collected": False},
        "threats": [
            _ot("An intruder on {name} erases the trace of the commands sent to the systems it manages: "
                "the model shows no copy of its logs elsewhere", "Repudiation", ["T1070"], impact=4,
                mitigations=["Forward the administration logs at once to a separate system"]),
        ],
    },
]

# Equipment that a bad firmware or configuration puts out of service until someone replaces it.
_ADMIN_FLOW_RULES = [
    {
        "conditions": {"source.type": "management-server", "sink.type": sink},
        "threats": [
            _ot("An attacker on {source.name} uses its legitimate management channel to overwrite the "
                "firmware or memory of {sink.name}, wipe its storage, stop its services and reboot it out "
                "of service", "Denial of Service",
                ["T1495", "T1561.001", "T1485", "T1489", "T1529"],
                mitigations=["Require a second person's approval for mass firmware or configuration changes, and roll out in stages",
                             "Accept only signed firmware and keep a local recovery method"]),
        ],
    }
    for sink in ("iot-gateway", "iot-device", "router", "switch", "firewall")
]

THREAT_RULES["servers"].extend(_ADMIN_SERVER_RULES)
THREAT_RULES["dataflows"].extend(_ADMIN_FLOW_RULES)

# -----------------------------------------------------------------------------
# Sensors, mobile devices, avionics displays, radars and the software they receive
# -----------------------------------------------------------------------------

_DEVICE_SERVER_RULES = [
    {
        # Transduction attacks: the sensor measures what an attacker makes it measure.
        "conditions": {"type": "sensor"},
        "threats": [
            _ot("A physical signal (sound, light, electromagnetic or radio) aimed at {name} makes it measure "
                "false values that the systems relying on it accept", "Spoofing", ["T0856"], impact=4,
                mitigations=["Cross-check the measurement with another sensor of a different kind and reject outliers",
                             "Shield and filter the sensor (acoustic damping, optical filters, input filtering)"]),
            _ot("{name} is saturated by noise (acoustic resonance, jamming, glare) and stops giving usable "
                "measurements", "Denial of Service", ["T0814"], impact=4,
                mitigations=["Detect a saturated or frozen sensor and switch to a degraded mode that does without it"]),
        ],
    },
] + [
    {
        "conditions": {"type": t},
        "threats": [
            _ot("{name} is delivered with a backdoor or malicious firmware planted by a supplier, an integrator "
                "or during transport", "Tampering", ["T1195.002", "T1195.003", "T1542.001"],
                mitigations=["Buy from vetted suppliers, check firmware signatures and hashes on receipt and at each update",
                             "Inspect and test equipment before it joins the network, and keep it isolated from what it does not need"]),
        ],
    }
    for t in ("radar", "iot-gateway", "iot-device")
] + [
    {
        "conditions": {"type": t},
        "threats": [
            _ot("{name} is taken over through one of its wireless interfaces (Wi-Fi, Bluetooth, cellular) and "
                "controlled remotely", "Tampering", ["T1210"],
                mitigations=["Turn off the wireless interfaces that operations do not need, and keep the device patched",
                             "Manage the device (MDM) and alert when it joins an unknown network or pairs with an unknown device"]),
            _ot("A malicious or modified application is installed on {name} (side-loading, removable media, fake "
                "update or a user who is tricked)", "Tampering", ["T1204.002", "T1091"],
                mitigations=["Allow only signed applications from a managed store, and block removable media",
                             "Check the integrity of the critical applications at start-up"]),
            _ot("A flaw in an application or the system of {name} is exploited to gain its rights and change "
                "the data its applications use (plans, settings, calculations)", "Elevation of Privilege",
                ["T1068"],
                mitigations=["Keep the system and applications up to date, and retire devices that no longer get updates"]),
            _ot("Documents and data stored on {name} are read by a malicious application, or after the device "
                "is lost or stolen", "Information Disclosure", ["T1005"],
                mitigations=["Encrypt the device, lock it automatically and be able to wipe it remotely",
                             "Separate the professional applications and data from the rest (work profile)"]),
        ],
    }
    for t in ("mobile", "tablet", "smartphone")
]

_DEVICE_FLOW_RULES = [
    {
        # An avionics unit that shows its result to the crew: false inputs become false alerts.
        "conditions": {"source.type": "avionics", "medium": "local"},
        "threats": [
            _ot("Forged data reaching {source.name} makes it show false indications or alerts to {sink.name}, "
                "who may act on them", "Spoofing", ["T0856"], impact=4,
                mitigations=["Check incoming data for plausibility and against a second source before alerting",
                             "Train crews on procedures that confirm an alert with independent indications"]),
        ],
    },
    {
        "conditions": {"carries_software": True},
        "threats": [
            _ot("The software sent by {source.name} is copied and reverse engineered to find keys, passwords and "
                "flaws to exploit", "Information Disclosure", ["T1592.002"], impact=3,
                mitigations=["Keep no secrets (keys, passwords) in the software, and encrypt firmware images",
                             "Give access to downloads only to identified customers and devices"]),
        ],
    },
]

THREAT_RULES["servers"].extend(_DEVICE_SERVER_RULES)
THREAT_RULES["dataflows"].extend(_DEVICE_FLOW_RULES)
THREAT_RULES["dataflows"].extend(GRAPHQL_FLOW_RULES)

# -----------------------------------------------------------------------------
# What an intruder does once on a Windows host or a control server: hide, persist, call home,
# look around and spread. Enterprise ids, plus their ATT&CK for ICS twins on control hosts.
# -----------------------------------------------------------------------------

_HOST_MALWARE_IDS = ["T1055", "T1218.011", "T1543.003", "T1112", "T1036", "T1027", "T1554",
                     "T1056.001", "T1071.001", "T1105"]
_OT_HOSTS = ("scada", "engineering-workstation", "data-historian", "ot-jump-host")

_INTRUSION_SERVER_RULES = [
    {
        "conditions": {"type": "workstation"},
        "threats": [
            _ot("Malware on {name} hides and persists (injected into legitimate processes, run through "
                "system binaries such as rundll32, installed as a service, disguised file names), records "
                "keystrokes and downloads more tools from its operator over web protocols",
                "Tampering", _HOST_MALWARE_IDS, impact=4, likelihood=4,
                mitigations=["Deploy an EDR that blocks process injection and proxy execution, and alert on new services",
                             "Filter outbound web traffic through an authenticated proxy"]),
        ],
    },
] + [
    {
        "conditions": {"type": t},
        "threats": [
            _ot("Malware on control host {name} hides and persists (disguised as a legitimate service or "
                "binary, started at boot, run through system binaries) and reaches its operator through "
                "common ports, tunnels or internal proxies", "Tampering",
                _HOST_MALWARE_IDS + ["T1095", "T1572", "T0849", "T0894", "T0895", "T0884", "T0885"],
                impact=5,
                mitigations=["Allow only approved programs on control hosts (application allowlisting) and alert on new services",
                             "Block every outbound connection from the control network except to declared destinations"]),
            _ot("From {name}, the intruder lists the other hosts and field devices of the control network "
                "(scans, directory and configuration queries) to choose the next targets",
                "Information Disclosure", ["T1018", "T0846"], impact=3,
                mitigations=["Alert on scans and unusual directory queries from control hosts"]),
            _ot("From {name}, the intruder copies tools to other control hosts and runs them through remote "
                "services, admin shares or WMI", "Elevation of Privilege",
                ["T1570", "T1047", "T1021", "T0867", "T0886"], impact=5,
                mitigations=["Filter remote services between control hosts to what operations need",
                             "Alert on new executables copied between hosts"]),
        ],
    }
    for t in _OT_HOSTS
]

_REMOTE_ACCESS_FLOW_RULES = [
    {
        "conditions": {"source.type": "vpn-gateway", "sink.type": t},
        "threats": [
            _ot("Remote access through {source.name} reaches control host {sink.name} with valid accounts: "
                "whoever holds stolen credentials operates the control network from outside",
                "Spoofing", ["T1133", "T0822", "T0859", "T0886"], impact=5, likelihood=4,
                mitigations=["End remote access in a DMZ jump host with multi-factor authentication, never directly on control hosts",
                             "Open remote access on request for a limited time and record the sessions"]),
        ],
    }
    for t in _OT_HOSTS
]

THREAT_RULES["servers"].extend(_INTRUSION_SERVER_RULES)
THREAT_RULES["dataflows"].extend(_REMOTE_ACCESS_FLOW_RULES)

# A database that holds passwords or keys: how they are stored decides what a dump gives away.
THREAT_RULES["servers"].append({
    "conditions": {"type": "database", "credentials_stored": True},
    "threats": [
        _ot("Passwords, PINs and card or key data kept in {name} are stored in plaintext or with a fast "
            "unsalted hash, and the database is not encrypted at rest: any dump (SQL injection, backup, "
            "stolen disk) gives them away", "Information Disclosure", ["T1552.001", "T1213"], impact=5,
            capec_ids=["CAPEC-37"],
            mitigations=["Hash passwords and PINs with a slow salted algorithm (Argon2id, bcrypt) and tokenize card numbers",
                         "Encrypt the database and its backups at rest, with keys kept outside the database host"]),
    ],
})

# Security attributes of the DSL that no rule read before (patch_level, isPII, ...):
# see declared_attribute_rules.py.
THREAT_RULES["servers"].extend(SERVER_ATTRIBUTE_RULES)
THREAT_RULES["dataflows"].extend(FLOW_ATTRIBUTE_RULES)
THREAT_RULES["actors"].extend(ACTOR_ATTRIBUTE_RULES)

# Security facts the DSL could not state before (privilege, backups, default credentials,
# EDR, firmware signing, message integrity, zone segmentation).
THREAT_RULES["servers"].extend(NEW_SERVER_RULES)
THREAT_RULES["dataflows"].extend(NEW_FLOW_RULES)
THREAT_RULES["actors"].extend(NEW_ACTOR_RULES)
