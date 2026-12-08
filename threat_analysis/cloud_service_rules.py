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
       "beyond what its holder needs", "Elevation of Privilege", ["T1078.004"], impact=5),
]
_LOGIN = [
    _t("Password spraying or credential stuffing against accounts managed by {name}",
       "Spoofing", ["T1110.003", "T1110.004"]),
]
_SECRETS = [
    _t("Secrets held in {name} are read by a workload or user whose access policy is too broad",
       "Information Disclosure", ["T1555.006"], impact=5, likelihood=3),
]
_KEYS = [
    _t("Private keys managed by {name} are exported or used by an unauthorized identity to decrypt "
       "data or sign as someone else", "Information Disclosure", ["T1552.004"], impact=5, likelihood=2),
]
_OBJECT_STORE = [
    _t("Misconfigured access policy on {name} (public access or an over-broad grant) lets outsiders "
       "read its objects", "Information Disclosure", ["T1530"], impact=5, likelihood=3),
]
_PIPELINE = [
    _t("A poisoned build step or dependency in {name} ships attacker code to the environments it "
       "deploys to", "Tampering", ["T1195.002"], impact=5, likelihood=3),
    _t("Deployment credentials available to jobs of {name} are stolen by a malicious build",
       "Information Disclosure", ["T1552"], impact=5, likelihood=3),
]
_REPOSITORY = [
    _t("Code or images in {name} are altered by a compromised contributor and trusted by the "
       "systems that pull them", "Tampering", ["T1525", "T1195.002"], impact=5, likelihood=3),
]
_EDGE = [
    _t("Requests sent straight to the origin bypass {name} and the filtering it provides",
       "Tampering", ["T1190"], likelihood=3),
]
_ANALYTICS = [
    _t("Bulk export of the datasets that {name} can query, using one over-privileged account",
       "Information Disclosure", ["T1213"], impact=5, likelihood=3),
]
_ETL = [
    _t("Manipulated input records or job definitions in {name} corrupt every dataset downstream",
       "Tampering", ["T1565.001"], likelihood=3),
]
_CLUSTER = [
    _t("A compromised workload escapes to the node of {name} and reaches the other workloads",
       "Elevation of Privilege", ["T1611"], impact=5, likelihood=3),
]
_VPN = [
    _t("Stolen credentials or an exploited flaw on remote access gateway {name} give a foothold in "
       "the internal network", "Elevation of Privilege", ["T1133", "T1190"], impact=5),
]
_BACKUP = [
    _t("Backups on {name} are deleted or encrypted before a ransomware attack to prevent recovery",
       "Denial of Service", ["T1490"], impact=5, likelihood=3),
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
