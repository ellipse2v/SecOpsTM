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
MITRE ATT&CK mapping module with D3FEND mitigations
"""
import os
import json
import logging
from typing import Dict, List, Any, Optional
import re
import ast
import xml.etree.ElementTree as ET

from pathlib import Path
from threat_analysis.custom_threats import get_custom_threats
from threat_analysis import data_loader
from threat_analysis.mitigation_suggestions import MitigationStixMapper, get_framework_mitigation_suggestions
from threat_analysis.core.mitre_static_maps import ATTACK_D3FEND_MAPPING
from threat_analysis.core.d3fend_mapping import countermeasures_for as d3fend_countermeasures_for

# D3FEND countermeasures listed per ATT&CK technique in reports (most specific
# first, mixing Harden / Isolate / Detect / Evict).
D3FEND_PER_TECHNIQUE = 6



# ATT&CK tactics that can realise each STRIDE category. A technique fits when at least
# one of its tactics is listed.
_STRIDE_TACTICS: Dict[str, frozenset] = {
    "Spoofing": frozenset({
        "Credential Access", "Defense Evasion", "Initial Access", "Lateral Movement",
        "Persistence", "Privilege Escalation", "Reconnaissance", "Resource Development",
        "Collection", "Evasion", "Impair Process Control",
    }),
    "Tampering": frozenset({
        "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
        "Credential Access", "Lateral Movement", "Collection", "Command And Control",
        "Resource Development", "Impact",
        "Evasion", "Impair Process Control", "Inhibit Response Function",
    }),
    "Repudiation": frozenset({"Defense Evasion", "Evasion"}),
    "Information Disclosure": frozenset({
        "Reconnaissance", "Discovery", "Collection", "Credential Access", "Exfiltration",
        "Command And Control",
    }),
    "Denial of Service": frozenset({"Impact", "Inhibit Response Function", "Impair Process Control"}),
    "Elevation of Privilege": frozenset({
        "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
        "Credential Access", "Lateral Movement", "Collection", "Evasion",
    }),
}
# ATT&CK for ICS tactics (Evasion, Impair Process Control, Inhibit Response Function) are
# listed next to their Enterprise counterparts so ICS techniques of OT rules survive.
# Impact also serves Tampering, but these two only ever describe a denial of service.
_DOS_ONLY_TECHNIQUES = ("T1498", "T1499")


class MitreMapping:
    """Class for managing MITRE ATT&CK mapping with D3FEND mitigations"""
    def __init__(self, threat_model=None, threat_model_path: str = ""):
        self._d3fend_details = None
        self._capec_to_mitre_map = None
        self._stride_to_capec = None
        self._all_attack_techniques = None
        self._mitigation_stix_mapper = None
        self._technique_to_mitigation_map = None
        self.custom_threats = self._load_custom_threats(threat_model)
        self.custom_mitre_mappings = []
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
        if threat_model_path:
            full_markdown_path = os.path.join(project_root, threat_model_path)
            if os.path.exists(full_markdown_path):
                self.custom_mitre_mappings = self._load_custom_mitre_mappings_from_markdown(full_markdown_path)
        self.markdown_mitigations = {}

    @property
    def d3fend_details(self):
        if self._d3fend_details is None:
            self._d3fend_details = data_loader.load_d3fend_mapping()
        return self._d3fend_details

    @property
    def capec_to_mitre_map(self):
        if self._capec_to_mitre_map is None:
            self._capec_to_mitre_map = data_loader.load_capec_to_mitre_mapping()
        return self._capec_to_mitre_map

    @property
    def stride_to_capec(self):
        if self._stride_to_capec is None:
            self._stride_to_capec = data_loader.load_stride_to_capec_map()
        return self._stride_to_capec

    @property
    def all_attack_techniques(self):
        if self._all_attack_techniques is None:
            self._all_attack_techniques = data_loader.load_attack_techniques()
        return self._all_attack_techniques

    @property
    def mitigation_stix_mapper(self):
        if self._mitigation_stix_mapper is None:
            self._mitigation_stix_mapper = MitigationStixMapper()
        return self._mitigation_stix_mapper

    @property
    def technique_to_mitigation_map(self):
        if self._technique_to_mitigation_map is None:
            self._technique_to_mitigation_map = self.mitigation_stix_mapper.attack_to_mitigations_map
            logging.info(f"MitreMapping technique_to_mitigation_map loaded. size: {len(self._technique_to_mitigation_map)}")
        return self._technique_to_mitigation_map


    def _load_custom_threats(self, threat_model) -> Dict[str, List[Dict[str, Any]]]:
        """Loads custom threats from the custom_threats module."""
        if threat_model:
            return get_custom_threats(threat_model)
        return {}
    
    def get_custom_threats(self) -> Dict[str, List[Dict[str, Any]]]:
        """Returns the loaded custom threats."""
        return self.custom_threats
    
    def _load_custom_mitre_mappings_from_markdown(self, markdown_file_path: str) -> List[Dict[str, Any]]:
        """
        Loads custom MITRE ATT&CK mappings from the '## Custom Mitre Mapping' section of a Markdown file.
        """
        custom_mappings = []
        try:
            with open(markdown_file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            mapping_section_match = re.search(r'## Custom Mitre Mapping\n(.*?)(\n## |$)', content, re.DOTALL)
            if mapping_section_match:
                mappings_content = mapping_section_match.group(1).strip()
                pattern = re.compile(r'- \*\*(.*?)\*\*:\s*(.*)')
                for line in mappings_content.split('\n'):
                    line = line.strip()
                    match = pattern.match(line)
                    if match:
                        threat_name = match.group(1).strip()
                        raw_mapping_string = match.group(2).strip()

                        try:
                            parsed_mapping = ast.literal_eval(raw_mapping_string)
                            tactics = parsed_mapping.get('tactics', [])
                            techniques = parsed_mapping.get('techniques', [])
                        except (SyntaxError, ValueError) as e:
                            logging.error(f"Error evaluating custom MITRE mapping for '{threat_name}': {e}")
                            tactics = []
                            techniques = []

                        custom_mappings.append({
                            "threat_name": threat_name,
                            "tactics": tactics,
                            "techniques": techniques
                        })
        except Exception as e:
            logging.error(f"Error loading custom MITRE mappings from markdown: {e}")
        return custom_mappings

    def _get_d3fend_mitigations_for_mitre_id(self, mitigation_id: str) -> List[Dict[str, Any]]:
        """
        Retrieves D3FEND mitigations for a given MITRE mitigation ID.
        """
        d3fend_mitigations = []
        # Find the matching MITRE mitigation in the attack_d3fend_mapping
        for attack_d3fend_key, d3fend_entries in ATTACK_D3FEND_MAPPING.items():
            if mitigation_id in attack_d3fend_key:
                for d3fend_entry in d3fend_entries:
                    # Extract D3FEND ID
                    d3fend_id_match = re.match(r'^(D3-[A-Z0-9]+)\s*(.*)', d3fend_entry)
                    if d3fend_id_match:
                        d3fend_id = d3fend_id_match.group(1).strip()
                        name_part = d3fend_id_match.group(2).strip() if d3fend_id_match.group(2) else d3fend_id
                        
                        url_name = name_part # Fallback
                        
                        if d3fend_id in self.d3fend_details:
                            details = self.d3fend_details[d3fend_id]
                            url_name = details.get('url_name', name_part).strip()
                        else:
                            logging.warning(f"D3FEND ID '{d3fend_id}' extracted from '{d3fend_entry}' not found in d3fend_details. Using name as fallback url_name.")

                        url_friendly_name = url_name.replace(' ', '')
                        
                        d3fend_mitigations.append({
                            "id": d3fend_id,
                            "name": name_part,
                            "description": self.d3fend_details.get(d3fend_id, {}).get('description', "D3FEND mitigation details not found or not applicable."),
                            "url_friendly_name": url_friendly_name
                        })
                # Since we found the matching MITRE ID, we can stop searching
                break
        return d3fend_mitigations

    _CAPEC_RELEVANCE_MAX = 10  # cap on STRIDE-category-derived CAPECs per threat (see _rank_capecs_by_relevance)

    @staticmethod
    def _rank_capecs_by_relevance(threat_description: str, capec_list: List[Dict[str, Any]],
                                   max_results: int = _CAPEC_RELEVANCE_MAX) -> List[Dict[str, Any]]:
        """Narrows a STRIDE-category CAPEC bucket (up to ~150 entries) to the patterns whose
        own description shares vocabulary with the threat's description.

        Without this, every threat lacking explicit ``capec_ids`` (i.e. every plain pytm
        threat — only SecOpsTM's custom_threats.py rules set capec_ids) gets the *entire*
        STRIDE-category bucket verbatim, most of it unrelated to the actual threat (e.g. a
        network tampering threat tagged with "Buffer Overflow via Environment Variables").
        Offline word-overlap ranking, same approach as ThreatConsolidator's dedup — no new
        dependency, deterministic.
        """
        if not capec_list:
            return capec_list
        if not threat_description or len(capec_list) <= max_results:
            return capec_list
        desc_words = set(re.findall(r"[a-z]{4,}", threat_description.lower()))
        if not desc_words:
            return capec_list[:max_results]
        scored = [
            (len(desc_words & set(re.findall(r"[a-z]{4,}", c.get('description', '').lower()))), c)
            for c in capec_list
        ]
        scored.sort(key=lambda pair: pair[0], reverse=True)
        top = [c for score, c in scored[:max_results] if score > 0]
        return top if top else capec_list[:max_results]

    @staticmethod
    def _coherent_techniques(techniques: Dict[str, Dict[str, Any]], stride_category: str) -> Dict[str, Dict[str, Any]]:
        """Keeps the techniques whose tactics fit the STRIDE category.

        An id that exists is not an id that fits: the CAPEC to ATT&CK mapping put T1027
        (obfuscation) on a Denial of Service and T1498 on an insider threat, and ID
        validation cannot see that. An unknown category is left unfiltered.
        """
        allowed = _STRIDE_TACTICS.get(stride_category)
        if allowed is None:
            return techniques
        return {
            tech_id: tech for tech_id, tech in techniques.items()
            if allowed.intersection(tech.get('tactics') or [])
            and (stride_category == "Denial of Service" or not tech_id.startswith(_DOS_ONLY_TECHNIQUES))
        }

    def _d3fend_for_technique(self, tech_id: str, mitre_mitigations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """D3FEND countermeasures for one ATT&CK technique.

        Uses the technique-level D3FEND links (core/d3fend_mapping.py), ranked and
        capped at D3FEND_PER_TECHNIQUE. Falls back to the coarser
        ATT&CK-mitigation mapping when D3FEND has no link for the technique.

        None for ATT&CK for ICS techniques: D3FEND links them only through generic digital
        artifacts ("Web Session Access Mediation" for a jammed radio link), and no second
        source confirms them. Their official ATT&CK for ICS mitigations are used instead.
        """
        if tech_id.startswith("T0"):
            return []
        result = []
        for cm in d3fend_countermeasures_for(tech_id, limit=D3FEND_PER_TECHNIQUE):
            details = self.d3fend_details.get(cm['id'], {})
            result.append({
                "id": cm['id'],
                "name": cm['name'],
                "tactic": cm['tactic'],
                "description": details.get('description') or "",
                "url_friendly_name": cm['url_friendly_name'],
                "source": "d3fend-attack",
            })
        if result:
            return result
        for mitre_mitigation in mitre_mitigations:
            mitigation_id = mitre_mitigation.get('id')
            if mitigation_id:
                result.extend(self._get_d3fend_mitigations_for_mitre_id(mitigation_id))
        return result

    def _technique_details(self, tech_id: str, from_mitre: str = 'yes') -> Dict[str, Any]:
        """ATT&CK technique data with its MITRE, D3FEND and framework mitigations."""
        technique_data = self.all_attack_techniques[tech_id].copy()
        technique_data['fromMitre'] = from_mitre
        technique_data['mitre_mitigations'] = self.technique_to_mitigation_map.get(tech_id, [])
        technique_data['defend_mitigations'] = self._d3fend_for_technique(
            tech_id, technique_data['mitre_mitigations']
        )
        framework_mitigations = get_framework_mitigation_suggestions([tech_id])
        technique_data['owasp_mitigations'] = [m for m in framework_mitigations if m.get('framework') == 'OWASP ASVS']
        technique_data['nist_mitigations'] = [m for m in framework_mitigations if m.get('framework') == 'NIST']
        technique_data['cis_mitigations'] = [m for m in framework_mitigations if m.get('framework') == 'CIS']
        return technique_data

    def map_threat_to_mitre(self, threat: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        """
        Maps a threat to MITRE ATT&CK techniques and CAPEC patterns.
        It uses a dynamic mapping from the loaded JSON data.
        """
        found_techniques = {}
        found_capecs = {}
        stride_category = threat.get("stride_category", "")

        explicit_capec_ids = threat.get("capec_ids", [])
        explicit_attack_ids = threat.get("attack_ids") or []
        if threat.get("attack_ids_reviewed") and not explicit_attack_ids:
            # A reviewer found that no technique fits: guessing one through CAPEC adds noise.
            return {"techniques": [], "capecs": []}
        if explicit_attack_ids and not explicit_capec_ids:
            # The threat names its techniques and no CAPEC: the word-overlap ranking below would
            # only add unrelated patterns (GNSS spoofing got "Counterfeit Websites").
            direct_capec_ids = []
        elif not explicit_capec_ids:
            # No CAPEC IDs provided — derive from STRIDE category, narrowed to the patterns
            # relevant to this specific threat (see _rank_capecs_by_relevance).
            capec_list = self._rank_capecs_by_relevance(
                threat.get("description", ""), self.stride_to_capec.get(stride_category, [])
            )
            direct_capec_ids = [c['capec_id'] for c in capec_list]
            for capec_info in capec_list:
                if capec_info['capec_id'] not in found_capecs:
                    found_capecs[capec_info['capec_id']] = capec_info
        else:
            direct_capec_ids = list(explicit_capec_ids)

        for capec_id in direct_capec_ids:
            if capec_id not in found_capecs:
                 for cat_capecs in self.stride_to_capec.values():
                    for capec_info in cat_capecs:
                        if capec_info['capec_id'] == capec_id:
                            found_capecs[capec_id] = capec_info
                            break
            
            techniques_from_capec = self.capec_to_mitre_map.get(capec_id, [])
            
            # Check if any technique for this CAPEC is manually mapped
            is_manual_capec = any(tech.get('fromMitre') == 'no' for tech in techniques_from_capec)
            if is_manual_capec and capec_id in found_capecs:
                # Copy rather than mutate in place: found_capecs[capec_id] may be a
                # reference into data_loader's cached stride_to_capec structure,
                # now shared across all MitreMapping instances (see data_loader.py).
                found_capecs[capec_id] = {**found_capecs[capec_id], 'source': 'manual'}

            if explicit_attack_ids:
                continue  # the rule names its techniques; CAPECs are kept for CVE matching
            for tech_info in techniques_from_capec:
                tech_id = tech_info.get('id')
                if tech_id and tech_id in self.all_attack_techniques and tech_id not in found_techniques:
                    found_techniques[tech_id] = self._technique_details(tech_id, tech_info.get('fromMitre', 'yes'))

        # Explicit ATT&CK IDs (THREAT_RULES attack_ids) win over the CAPEC word-overlap path,
        # which put T1195 Supply Chain Compromise on SQL injection.
        for tech_id in explicit_attack_ids:
            if tech_id in self.all_attack_techniques and tech_id not in found_techniques:
                found_techniques[tech_id] = self._technique_details(tech_id)

        found_techniques = self._coherent_techniques(found_techniques, stride_category)

        # Fallback: if explicit CAPEC IDs were provided but none mapped to ATT&CK techniques,
        # fall back to the stride_category lookup so reports are never empty.
        # Not when the threat names its techniques: none is better than unrelated ones.
        if explicit_capec_ids and not explicit_attack_ids and not found_techniques and stride_category:
            capec_list = self._rank_capecs_by_relevance(
                threat.get("description", ""), self.stride_to_capec.get(stride_category, [])
            )
            for capec_info in capec_list:
                cid = capec_info['capec_id']
                if cid not in found_capecs:
                    found_capecs[cid] = capec_info
                for tech_info in self.capec_to_mitre_map.get(cid, []):
                    tech_id = tech_info.get('id')
                    if tech_id and tech_id in self.all_attack_techniques and tech_id not in found_techniques:
                        found_techniques[tech_id] = self._technique_details(tech_id, tech_info.get('fromMitre', 'yes'))
            found_techniques = self._coherent_techniques(found_techniques, stride_category)

        return {
            "techniques": list(found_techniques.values()),
            "capecs": list(found_capecs.values())
        }

    def analyze_pytm_threats_list(self, pytm_threats_list: List[Any]) -> Dict[str, Any]:
        """
        Analyzes a list of PyTM threat objects and applies MITRE mapping.
        """
        results = {
            "total_threats": len(pytm_threats_list),
            "stride_distribution": {},
            "mitre_techniques_count": 0,
            "processed_threats": []
        }
        unique_mitre_techniques = set()
        for i, threat_tuple in enumerate(pytm_threats_list):
            threat, target = threat_tuple
            threat_description = getattr(threat, 'description', '')
            threat_name = getattr(threat, 'name', str(threat.__class__.__name__))
            stride_category = self.classify_pytm_threat(threat)
            
            threat_dict = {
                "description": threat_description,
                "stride_category": stride_category,
                "capec_ids": getattr(threat, 'capec_ids', []),
                "attack_ids": getattr(threat, 'attack_ids', []),
            }
            mapping_results = self.map_threat_to_mitre(threat_dict)

            mitre_techniques = mapping_results.get('techniques', [])
            mitre_tactics = self.get_tactics_for_threat(stride_category)
            processed_threat = {
                "threat_name": threat_name,
                "description": threat_description,
                "target": target,
                "stride_category": stride_category,
                "mitre_tactics": mitre_tactics,
                "mitre_techniques": mitre_techniques,
                "original_threat": threat
            }
            results["processed_threats"].append(processed_threat)
            if stride_category:
                if stride_category not in results["stride_distribution"]:
                    results["stride_distribution"][stride_category] = 0
                results["stride_distribution"][stride_category] += 1
            for tech in mitre_techniques:
                unique_mitre_techniques.add(tech.get("id"))
        results["mitre_techniques_count"] = len(unique_mitre_techniques)
        logging.info(f"\n=== Final Results ====")
        logging.info(f"Total threats: {results['total_threats']}")
        return results

    def classify_pytm_threat(self, threat) -> str:
        """
        Classifies a threat into a STRIDE category based on its properties.
        """
        if hasattr(threat, 'stride_category') and threat.stride_category:
            return threat.stride_category
        threat_class_name = threat.__class__.__name__
        if threat_class_name in ['Spoofing', 'Tampering', 'Repudiation', 'InformationDisclosure', 'DenialOfService', 'ElevationOfPrivilege']:
            return threat_class_name
        description = getattr(threat, 'description', '').lower()
        if not description:
            return 'Unknown'
        stride_keywords = {
            'Spoofing': ['spoof', 'impersonat', 'masquerad', 'phish', 'credential theft'],
            'Tampering': ['tamper', 'modif', 'inject', 'xss', 'cross-site scripting', 'idor'],
            'Repudiation': ['repudiat', 'deny action', 'non-repudiation'],
            'Information Disclosure': ['disclos', 'leak', 'unauthoriz', 'exfiltrat', 'intercept'],
            'Denial of Service': ['dos', 'denial of service', 'flood', 'exhaust'],
            'Elevation of Privilege': ['privilege escalation', 'elevat', 'bypass', 'escalat']
        }
        for category, keywords in stride_keywords.items():
            if any(keyword in description for keyword in keywords):
                return category
        return 'Unknown'

    def get_tactics_for_threat(self, stride_category: str) -> List[str]:
        """
        Enhanced MITRE tactics mapping for STRIDE categories.
        """
        stride_to_tactics = {
            'Information Disclosure': ['Collection', 'Exfiltration', 'Discovery'],
            'Tampering': ['Defense Evasion', 'Impact', 'Initial Access', 'Execution'],
            'Spoofing': ['Initial Access', 'Credential Access', 'Defense Evasion'],
            'Denial of Service': ['Impact'],
            'Elevation of Privilege': ['Privilege Escalation', 'Defense Evasion'],
            'Repudiation': ['Defense Evasion', 'Impact']
        }
        tactics = stride_to_tactics.get(stride_category, [])
        return tactics
    
    def get_stride_categories(self) -> List[str]:
        """Returns the list of available STRIDE categories."""
        return list(self.stride_to_capec.keys())