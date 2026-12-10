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

"""Rules for common platform services: identity, secrets, storage, delivery, data processing.

These asset types had no rule of their own, so they all received the generic server threats
("unpatched OS", "lack of hardening"...), which say nothing about an IAM role or a bucket.
Each type gets the few threats that are specific to what it does. Technique ids come from the
ATT&CK descriptions (Enterprise, IaaS / Containers / Identity Provider platforms).
"""

from threat_analysis.web_app_rules import _per_type, _t

_IDENTITY = [
    _t("Over-privileged role or stolen cloud identity issued by {name} gives access to resources "
       "beyond what its holder needs", "Elevation of Privilege", ["T1078.004"], impact=5,
       mitigations=["Cut each role to the permissions it really uses and review unused ones",
                    "Use short-lived credentials and multi-factor authentication for administrators"]),
]
_LOGIN = [
    _t("Password spraying or credential stuffing against accounts managed by {name}",
       "Spoofing", ["T1110.003", "T1110.004"],
       mitigations=["Require phishing-resistant multi-factor authentication",
                    "Block known-breached passwords and alert on failures spread over many accounts"]),
]
_SECRETS = [
    _t("Secrets held in {name} are read by a workload or user whose access policy is too broad",
       "Information Disclosure", ["T1555.006"], impact=5, likelihood=3,
       mitigations=["Give each workload access to its own secrets only",
                    "Log and alert on unusual reads, and rotate secrets automatically"]),
]
_KEYS = [
    _t("Private keys managed by {name} are exported or used by an unauthorized identity to decrypt "
       "data or sign as someone else", "Information Disclosure", ["T1552.004"], impact=5, likelihood=2,
       mitigations=["Keep private keys non-exportable in an HSM or KMS",
                    "Separate key administrators from key users and log each use"]),
]
_OBJECT_STORE = [
    _t("Misconfigured access policy on {name} (public access or an over-broad grant) lets outsiders "
       "read its objects", "Information Disclosure", ["T1530"], impact=5, likelihood=3,
       mitigations=["Block public access at account level and grant named identities only",
                    "Scan storage policies continuously"]),
]
_PIPELINE = [
    _t("A poisoned build step or dependency in {name} ships attacker code to the environments it "
       "deploys to", "Tampering", ["T1195.002"], impact=5, likelihood=3,
       mitigations=["Pin dependencies and build actions by hash and review changes to the pipeline",
                    "Sign artifacts in an isolated build and verify the signature at deployment"]),
    _t("Deployment credentials available to jobs of {name} are stolen by a malicious build",
       "Information Disclosure", ["T1552"], impact=5, likelihood=3,
       mitigations=["Replace stored credentials with short-lived federated ones (OIDC) per job",
                    "Keep secrets away from builds of untrusted branches"]),
]
_REPOSITORY = [
    _t("Code or images in {name} are altered by a compromised contributor and trusted by the "
       "systems that pull them", "Tampering", ["T1525", "T1195.002"], impact=5, likelihood=3,
       mitigations=["Protect the main branches with mandatory review by a second person",
                    "Sign commits and images, and verify signatures before use"]),
]
_EDGE = [
    _t("Requests sent straight to the origin bypass {name} and the filtering it provides",
       "Tampering", ["T1190"], likelihood=3,
       mitigations=["Accept connections at the origin only from the edge service (mutual TLS or private link)"]),
]
_ANALYTICS = [
    _t("Bulk export of the datasets that {name} can query, using one over-privileged account",
       "Information Disclosure", ["T1213"], impact=5, likelihood=3,
       mitigations=["Apply access rights per dataset and row instead of one shared account",
                    "Limit and alert on large exports"]),
]
_ETL = [
    _t("Manipulated input records or job definitions in {name} corrupt every dataset downstream",
       "Tampering", ["T1565.001"], likelihood=3,
       mitigations=["Validate schema, ranges and origin of the input records",
                    "Review changes to job definitions and keep dataset versions to roll back"]),
]
_CLUSTER = [
    _t("A compromised workload escapes to the node of {name} and reaches the other workloads",
       "Elevation of Privilege", ["T1611"], impact=5, likelihood=3,
       mitigations=["Forbid privileged pods and host mounts with an admission policy",
                    "Run sensitive workloads on separate, patched nodes"]),
]
_VPN = [
    _t("Access to remote access gateway {name} is bought from an access broker, or obtained with a "
       "public exploit for a known flaw of the gateway", "Spoofing", ["T1650", "T1588.005", "T1078"],
       impact=5, likelihood=3,
       mitigations=["Watch threat intelligence for the organisation's accounts and gateways offered for sale",
                    "Patch the gateway as soon as an exploit is public and rotate credentials after each flaw"]),
    _t("Stolen credentials or an exploited flaw on remote access gateway {name} give a foothold in "
       "the internal network, kept with a web shell left on the gateway", "Elevation of Privilege",
       ["T1133", "T1190", "T1505.003"], impact=5,
       mitigations=["Require phishing-resistant multi-factor authentication and a managed device",
                    "Patch the gateway within days of a published flaw and limit what it can reach"]),
]
_BACKUP = [
    _t("Backups on {name} are deleted or encrypted before a ransomware attack to prevent recovery",
       "Denial of Service", ["T1490"], impact=5, likelihood=3,
       mitigations=["Keep one immutable or offline copy, managed with separate accounts",
                    "Test the restoration regularly"]),
]

CLOUD_SERVICE_RULES = (
    _per_type(["iam", "identity-provider"], _IDENTITY)
    + _per_type(["identity-provider"], _LOGIN)
    + _per_type(["secrets-manager"], _SECRETS)
    + _per_type(["pki"], _KEYS)
    + _per_type(["object-storage"], _OBJECT_STORE)
    + _per_type(["cicd"], _PIPELINE)
    + _per_type(["repository", "container-registry"], _REPOSITORY)
    + _per_type(["cdn", "waf"], _EDGE)
    + _per_type(["data-warehouse", "data-lakehouse", "bi-tools", "analytics-engine"], _ANALYTICS)
    + _per_type(["etl-tools"], _ETL)
    + _per_type(["kubernetes-cluster"], _CLUSTER)
    + _per_type(["vpn-gateway"], _VPN)
    + _per_type(["backup"], _BACKUP)
)
