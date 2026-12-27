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


"""Rules for the security attributes the DSL documents but no rule used to read.

docs/dsl-syntax.md lists patch_level, isHardened, integrity, detection_level, ips on
servers, providesAuthentication on actors, and isPII, isPassword, isCryptographicKey,
isIntegrityCritical, credentialsLife and storage_location on data. Declaring them changed
nothing in the threat list. Each rule below fires only on a declared value, never on a
default: an attribute the model does not state adds no threat.
"""


def _t(description, stride, attack_ids, impact=4, likelihood=3, mitigations=(), capec_ids=()):
    return {"description": description, "stride_category": stride, "attack_ids": list(attack_ids),
            "impact": impact, "likelihood": likelihood, "mitigations": list(mitigations),
            "capec_ids": list(capec_ids)}


SERVER_ATTRIBUTE_RULES = [
    # patch_level=outdated replaces the generic "unpatched or weak configuration" fallback
    # (threat_rules.py), which also no longer fires on a server declared patched AND hardened.
    {
        "conditions": {"patch_level": "outdated", "exposed": True},
        "threats": [
            _t("Known vulnerabilities left unpatched on exposed server {name} are exploited from outside "
               "with public exploit code", "Elevation of Privilege", ["T1190"], impact=5, likelihood=5,
               mitigations=["Patch the exposed services first, within days for flaws in the CISA KEV catalogue",
                            "Filter or take the service off the Internet until it is patched"]),
        ],
    },
    {
        "conditions": {"patch_level": "outdated", "exposed": False},
        "threats": [
            _t("Known vulnerabilities left unpatched on {name} let an attacker already inside the network "
               "take control of it", "Elevation of Privilege", ["T1210"], impact=5, likelihood=4,
               mitigations=["Patch on a set schedule and isolate what cannot be updated",
                            "Restrict which hosts can reach its services"]),
        ],
    },
    {
        # Data stores only: on every server of a template it repeated one line 11 times.
        "conditions": {"integrity": "critical", "data_store": True},
        "threats": [
            _t("Unauthorized change to the data held by {name}, whose integrity is critical, goes "
               "unnoticed and drives wrong decisions", "Tampering", ["T1565.001"], impact=5,
               mitigations=["Restrict write access to the accounts that need it and log every change",
                            "Sign or checksum critical records and verify them before use"]),
        ],
    },
    {
        "conditions": {"detection_level": "none"},
        "threats": [
            _t("Intrusion on {name} goes unnoticed: no monitoring records or alerts on what an attacker "
               "does there", "Repudiation", ["T1562", "T1070"], impact=3, likelihood=4,
               mitigations=["Send the host's security logs to a central collector and alert on them",
                            "Install endpoint detection where the platform allows it"]),
        ],
    },
    {
        "conditions": {"type": "firewall", "ips": False},
        "threats": [
            _t("Firewall {name} has no intrusion prevention: exploits aimed at the services it lets "
               "through reach them unchecked", "Elevation of Privilege", ["T1190", "T1210"],
               mitigations=["Enable intrusion prevention signatures on the allowed services",
                            "Allow only the ports and sources each service needs"]),
        ],
    },
    {
        "conditions": {"stores_personal_data": True},
        "threats": [
            _t("Bulk theft of the personal data stored in {name}: a data breach to notify to the "
               "regulator and to the people concerned", "Information Disclosure", ["T1005", "T1213"],
               impact=5, likelihood=3,
               mitigations=["Keep only the personal data needed, and pseudonymize what analytics use",
                            "Alert on bulk reads and exports of personal data"]),
        ],
    },
]

FLOW_ATTRIBUTE_RULES = [
    {
        "conditions": {"data.credentialsLife": "hardcoded"},
        "threats": [
            _t("Credentials {source.name} uses toward {sink.name} are hard-coded: anyone holding its code, "
               "image or firmware extracts and reuses them", "Information Disclosure",
               ["T1552.001"], impact=5, likelihood=4, capec_ids=["CAPEC-191"],
               mitigations=["Load credentials at run time from a secrets manager, never from code or images",
                            "Rotate the credentials already shipped"]),
        ],
    },
    {
        "conditions": {"data.credentialsLife": "long"},
        "threats": [
            _t("Long-lived credentials between {source.name} and {sink.name}: a stolen copy keeps "
               "working for months", "Spoofing", ["T1078"], impact=4, likelihood=3,
               mitigations=["Use short-lived tokens or rotate the credentials automatically",
                            "Bind them to the calling host or workload"]),
        ],
    },
    {
        "conditions": {"data.credentialsLife": "manual"},
        "threats": [
            _t("Credentials between {source.name} and {sink.name} are rotated by hand, so rarely: a stolen "
               "copy keeps working", "Spoofing", ["T1078"], impact=4, likelihood=3,
               mitigations=["Automate rotation", "Alert on use from an unexpected host"]),
        ],
    },
    {
        "conditions": {"integrity_critical_data": True, "is_authenticated": False},
        "threats": [
            _t("Integrity-critical data from {source.name} to {sink.name} is not authenticated: an attacker "
               "on the path alters it and {sink.name} acts on false values", "Tampering",
               ["T1565.002"], impact=5, likelihood=3,
               mitigations=["Sign the messages or use an authenticated channel (mutual TLS)",
                            "Check values against plausible ranges before acting on them"]),
        ],
    },
]

ACTOR_ATTRIBUTE_RULES = [
    {
        "conditions": {"providesAuthentication": True},
        "threats": [
            _t("{name} vouches for the identity of other elements: whoever takes over {name} issues or "
               "approves identities and gets into everything that trusts it", "Spoofing",
               ["T1556", "T1606"], impact=5, likelihood=3,
               mitigations=["Protect the authenticating role with phishing-resistant MFA and a separate admin account",
                            "Log and alert on every identity it issues or approves"]),
        ],
    },
]


# --- Security facts the DSL could not state before ---------------------------------------
# Same principle: a rule fires on a declared value, never on a default.

NEW_SERVER_RULES = [
    {
        "conditions": {"backup": "none"},
        "threats": [
            _t("Ransomware or a wiper on {name} destroys its data for good: there is no backup to "
               "restore from", "Denial of Service", ["T1486", "T1485"], impact=5, likelihood=3,
               mitigations=["Back up the data, with one copy offline or immutable",
                            "Test a full restore at least once a year"]),
        ],
    },
    {
        "conditions": {"backup": "online"},
        "threats": [
            _t("Ransomware on {name} also deletes or encrypts its online backups, reachable with the same "
               "administrator rights, before encrypting the data", "Denial of Service",
               ["T1490", "T1486"], impact=5, likelihood=4,
               mitigations=["Keep one backup copy offline or immutable, under separate credentials",
                            "Alert on backup deletion and on shadow copy removal"]),
        ],
    },
    {
        "conditions": {"default_credentials": True},
        "threats": [
            _t("Vendor default credentials on {name} still work: anyone who knows the product logs in "
               "with the published password", "Spoofing", ["T1078.001"], impact=5, likelihood=5,
               capec_ids=["CAPEC-70"],
               mitigations=["Change every default password at installation and check it with a scan",
                            "Disable the vendor maintenance accounts that are not used"]),
        ],
    },
    {
        "conditions": {"shared_accounts": True},
        "threats": [
            _t("Shared account on {name}: actions cannot be traced to a person, and someone who left "
               "still knows the password", "Repudiation", ["T1078"], impact=3, likelihood=4,
               mitigations=["Give each person a named account, with a vault for the accounts that must stay shared",
                            "Change shared passwords when someone leaves"]),
        ],
    },
    {
        "conditions": {"edr": False},
        "threats": [
            _t("Malware and hands-on-keyboard activity on {name} run unseen: there is no endpoint "
               "detection and response", "Elevation of Privilege", ["T1059", "T1204"], impact=4,
               likelihood=4,
               mitigations=["Install EDR, or application allowlisting where EDR is not supported",
                            "Send process creation logs to the SIEM"]),
        ],
    },
    {
        "conditions": {"firmware_signed": False},
        "threats": [
            _t("Malicious firmware loaded on {name}: it accepts firmware or software updates without "
               "checking a signature", "Tampering", ["T1542.001"], impact=5, likelihood=3,
               mitigations=["Accept only firmware signed by the vendor, verified on the device",
                            "Restrict who can push updates and log each one"]),
        ],
    },
    {
        "conditions": {"secure_boot": False},
        "threats": [
            _t("The boot chain of {name} is not verified: a modified bootloader or kernel persists "
               "below the security tools and survives reinstallation", "Tampering",
               ["T1542.003"], impact=5, likelihood=2,
               mitigations=["Enable secure boot (UEFI Secure Boot, measured boot with a TPM)",
                            "Check boot integrity remotely (attestation) on critical hosts"]),
        ],
    },
    {
        "conditions": {"zone.segmentation": "none"},
        "threats": [
            _t("{name} sits in a flat zone: from any compromised host of the same zone, an attacker "
               "reaches its services directly", "Elevation of Privilege", ["T1021", "T1210"],
               impact=4, likelihood=4,
               mitigations=["Filter traffic inside the zone to the flows the services need",
                            "Separate administration, user and server networks"]),
        ],
    },
    # A database answering on the Internet: before, internet_facing=True added nothing to it.
    {
        "conditions": {"type": "database", "internet_facing": True},
        "threats": [
            _t("Database {name} is reachable from the Internet: its listener is exploited from outside",
               "Elevation of Privilege", ["T1190"], impact=5, likelihood=4,
               mitigations=["Take the database off the Internet; reach it through the application or a VPN"]),
            _t("Database {name} is reachable from the Internet: its accounts are brute-forced from "
               "outside", "Spoofing", ["T1110"], impact=5, likelihood=4,
               mitigations=["Allow only known source addresses and lock accounts after failed attempts"]),
        ],
    },
]

NEW_FLOW_RULES = [
    {
        "conditions": {"integrity_protected": False},
        "threats": [
            _t("Messages from {source.name} to {sink.name} carry no signature or MAC: an attacker on the "
               "path forges or alters them and {sink.name} cannot tell", "Tampering", ["T1565.002"],
               impact=4, likelihood=3,
               mitigations=["Sign or MAC each message (secure protocol variant, e.g. DNP3-SA, Modbus/TLS)",
                            "Reject messages whose values or sequence numbers are implausible"]),
        ],
    },
]

NEW_ACTOR_RULES = [
    {
        "conditions": {"privilege": "admin"},
        "unless": {"authenticity": "none"},
        "threats": [
            _t("Phishing or session theft of administrator {name} hands the attacker administrator rights "
               "over everything {name} manages", "Spoofing", ["T1566", "T1078"], impact=5, likelihood=4,
               mitigations=["Give administrators a separate admin account, used only from a dedicated workstation",
                            "Require phishing-resistant MFA (FIDO2) for administrator sign-ins"]),
        ],
    },
    # Trusted relationship: one rule per value (a list in a condition is not "any of").
    *[
        {
            "conditions": {"affiliation": value},
            "threats": [
                _t("An attacker who compromises the company of {name} (a " + value + ") comes in "
                   "through {name}'s legitimate access", "Spoofing", ["T1199"], impact=5, likelihood=3,
                   mitigations=["Give third parties named accounts with MFA, limited to what their contract needs",
                                "Open third-party access on request and record the sessions"]),
            ],
        }
        for value in ("contractor", "supplier")
    ],
]
