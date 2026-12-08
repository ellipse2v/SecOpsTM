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

"""
STIX 2.1 bundle with the CTID Attack Flow extension (schema 2.0.0, still the
current one in Attack Flow v4.0) and MITRE D3FEND countermeasures.

Conformance notes (checked against attack-flow-schema-2.0.0.json):
* the extension definition is created by the CTID identity, as in the official
  extension file, and every Attack Flow SDO references it;
* attack-action omits technique_id / tactic_id when unknown (null is invalid);
* D3FEND countermeasures are STIX ``course-of-action`` objects with a
  ``mitre-d3fend`` external reference, linked by ``mitigates`` relationships.
"""

import uuid
from datetime import datetime, timezone
from typing import Dict, List, Any

from threat_analysis.generation.afb_format import tactic_id as _tactic_id

ATTACK_FLOW_EXTENSION_ID = "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4"
ATTACK_FLOW_SCHEMA_URL = (
    "https://center-for-threat-informed-defense.github.io/attack-flow/stix/attack-flow-schema-2.0.0.json"
)
CTID_IDENTITY_ID = "identity--d673f8cb-c168-42da-8ed4-0cb26725f86c"
D3FEND_PER_ACTION = 3


class StixGenerator:
    """Class for generating STIX reports with Attack Flow extension"""

    def __init__(self, threat_model, all_detailed_threats: List[Dict[str, Any]]):
        self.threat_model = threat_model
        self.all_detailed_threats = all_detailed_threats
        self.stix_objects = []
        self.bundle_id = f"bundle--{uuid.uuid4()}"
        self.identity_id = f"identity--{uuid.uuid4()}"
        self.extension_id = ATTACK_FLOW_EXTENSION_ID
        self._courses_of_action: Dict[str, str] = {}

    def _get_current_time_iso(self):
        return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')

    def _create_extension_definition(self):
        return {
            "type": "extension-definition",
            "id": self.extension_id,
            "spec_version": "2.1",
            "created": "2022-08-02T19:34:35.143Z",
            "modified": "2022-08-02T19:34:35.143Z",
            "name": "Attack Flow",
            "description": "Extends STIX 2.1 with features to create Attack Flows.",
            "created_by_ref": CTID_IDENTITY_ID,
            "schema": ATTACK_FLOW_SCHEMA_URL,
            "version": "2.0.0",
            "extension_types": ["new-sdo"],
            "external_references": [
                {
                    "source_name": "Documentation",
                    "description": "Documentation for Attack Flow",
                    "url": "https://center-for-threat-informed-defense.github.io/attack-flow",
                },
                {
                    "source_name": "GitHub",
                    "description": "Source code repository for Attack Flow",
                    "url": "https://github.com/center-for-threat-informed-defense/attack-flow",
                },
            ],
        }

    def _create_ctid_identity(self):
        return {
            "type": "identity",
            "spec_version": "2.1",
            "id": CTID_IDENTITY_ID,
            "created_by_ref": CTID_IDENTITY_ID,
            "created": "2022-08-02T19:34:35.143Z",
            "modified": "2022-08-02T19:34:35.143Z",
            "name": "MITRE Center for Threat-Informed Defense",
            "identity_class": "organization",
        }

    def _create_identity(self):
        return {
            "type": "identity",
            "id": self.identity_id,
            "spec_version": "2.1",
            "created": self._get_current_time_iso(),
            "modified": self._get_current_time_iso(),
            "name": "SecOpsTM",
            "identity_class": "system",
        }

    def _create_attack_flow(self, start_refs):
        return {
            "type": "attack-flow",
            "spec_version": "2.1",
            "id": f"attack-flow--{uuid.uuid4()}",
            "created_by_ref": self.identity_id,
            "created": self._get_current_time_iso(),
            "modified": self._get_current_time_iso(),
            "name": f"Attack Flow for {self.threat_model.tm.name}",
            "description": f"This Attack Flow was generated from the threat model '{self.threat_model.tm.name}'.",
            "scope": "attack-tree",
            "start_refs": start_refs,
            "extensions": {
                self.extension_id: {
                    "extension_type": "new-sdo"
                }
            }
        }

    def _create_attack_action(self, threat):
        action_id = f"attack-action--{uuid.uuid4()}"
        technique = threat.get('mitre_techniques', [{}])[0] if threat.get('mitre_techniques') else {}

        action = {
            "type": "attack-action",
            "spec_version": "2.1",
            "id": action_id,
            "created": self._get_current_time_iso(),
            "modified": self._get_current_time_iso(),
            "name": str(threat.get('description', 'Unnamed Action')),
            "description": str(threat.get('description', 'No description available.')),
            "extensions": {
                self.extension_id: {
                    "extension_type": "new-sdo"
                }
            }
        }
        technique_id = technique.get('id')
        if technique_id:
            action["technique_id"] = str(technique_id)
            tactics = technique.get('tactics') or []
            tactic = _tactic_id(tactics[0], str(technique_id)) if tactics else None
            if tactic and tactic.startswith("TA"):
                action["tactic_id"] = tactic
        return action

    def _create_attack_asset(self, threat):
        asset_id = f"attack-asset--{uuid.uuid4()}"
        asset = {
            "type": "attack-asset",
            "spec_version": "2.1",
            "id": asset_id,
            "created": self._get_current_time_iso(),
            "modified": self._get_current_time_iso(),
            "name": str(threat.get('target', 'Unnamed Asset')),
            "description": f"Asset targeted by threat: {str(threat.get('description'))}",
            "extensions": {
                self.extension_id: {
                    "extension_type": "new-sdo"
                }
            }
        }
        return asset

    def _course_of_action(self, countermeasure: Dict[str, Any]) -> str:
        """STIX course-of-action for a D3FEND countermeasure (one per ID per bundle)."""
        d3f_id = str(countermeasure.get('id'))
        if d3f_id in self._courses_of_action:
            return self._courses_of_action[d3f_id]
        coa_id = f"course-of-action--{uuid.uuid5(uuid.NAMESPACE_URL, 'd3fend:' + d3f_id)}"
        url_name = countermeasure.get('url_friendly_name') or str(countermeasure.get('name', d3f_id)).replace(' ', '')
        coa = {
            "type": "course-of-action",
            "spec_version": "2.1",
            "id": coa_id,
            "created_by_ref": self.identity_id,
            "created": self._get_current_time_iso(),
            "modified": self._get_current_time_iso(),
            "name": f"{d3f_id} {countermeasure.get('name', '')}".strip(),
            "external_references": [{
                "source_name": "mitre-d3fend",
                "external_id": d3f_id,
                "url": f"https://d3fend.mitre.org/technique/d3f:{url_name}/",
            }],
        }
        description = countermeasure.get('description')
        if description and 'not found' not in str(description):
            coa["description"] = str(description)
        self.stix_objects.append(coa)
        self._courses_of_action[d3f_id] = coa_id
        return coa_id

    def _d3fend_for_threat(self, threat) -> List[Dict[str, Any]]:
        techniques = threat.get('mitre_techniques') or []
        if not techniques:
            return []
        seen, result = set(), []
        for cm in techniques[0].get('defend_mitigations') or []:
            d3f_id = cm.get('id') if isinstance(cm, dict) else None
            if d3f_id and str(d3f_id).startswith('D3-') and d3f_id not in seen:
                seen.add(d3f_id)
                result.append(cm)
            if len(result) >= D3FEND_PER_ACTION:
                break
        return result

    def _create_relationship(self, source_ref, target_ref, relationship_type="uses"):
        return {
            "type": "relationship",
            "id": f"relationship--{uuid.uuid4()}",
            "spec_version": "2.1",
            "created": self._get_current_time_iso(),
            "modified": self._get_current_time_iso(),
            "relationship_type": relationship_type,
            "source_ref": source_ref,
            "target_ref": target_ref
        }

    def generate_stix_bundle(self):
        """Generates the STIX bundle."""
        self.stix_objects.append(self._create_extension_definition())
        self.stix_objects.append(self._create_ctid_identity())
        self.stix_objects.append(self._create_identity())

        start_refs = []

        for threat in self.all_detailed_threats:
            action = self._create_attack_action(threat)
            asset = self._create_attack_asset(threat)
            relationship = self._create_relationship(action['id'], asset['id'], "targets")

            action['asset_refs'] = [asset['id']]

            self.stix_objects.append(action)
            self.stix_objects.append(asset)
            self.stix_objects.append(relationship)

            for cm in self._d3fend_for_threat(threat):
                coa_id = self._course_of_action(cm)
                self.stix_objects.append(self._create_relationship(coa_id, action['id'], "mitigates"))

            start_refs.append(action['id'])

        attack_flow_obj = self._create_attack_flow(start_refs)
        self.stix_objects.append(attack_flow_obj)

        bundle = {
            "type": "bundle",
            "id": self.bundle_id,
            "spec_version": "2.1",
            "objects": self.stix_objects
        }

        return bundle
