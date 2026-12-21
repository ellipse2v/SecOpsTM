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

import yaml
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional, Set

_CTID_PATH = Path(__file__).resolve().parents[1] / "external_data" / "cve_attack_ctid.json"
_ctid_cache: Optional[Dict[str, Dict[str, List[str]]]] = None


def ctid_attack_mapping() -> Dict[str, Dict[str, List[str]]]:
    """CVE → {exploitation_technique, primary_impact, secondary_impact: [ATT&CK IDs]}.

    Expert mappings from MITRE CTID (KEV and 2021 CVE mappings, built by
    tooling/build_cve_attack_mapping.py). Unlike the CWE/CAPEC to ATT&CK chain, which
    gives a median of 8 techniques per CVE (Bonhomme & Dulaunoy 2026,
    https://arxiv.org/abs/2607.25572), each technique here was chosen by an analyst.
    """
    global _ctid_cache
    if _ctid_cache is None:
        try:
            with open(_CTID_PATH, encoding="utf-8") as fh:
                _ctid_cache = json.load(fh).get("mappings", {})
        except (OSError, ValueError) as exc:
            logging.warning("CTID CVE→ATT&CK mappings not loaded from %s: %s", _CTID_PATH, exc)
            _ctid_cache = {}
    return _ctid_cache


def _family(tech_id: str) -> str:
    return tech_id.split(".", 1)[0]


def cve_supports_techniques(mapping: Dict[str, List[str]], technique_ids: Set[str]) -> bool:
    """True when a CTID-mapped CVE realises one of the threat's techniques.

    Exploitation techniques and primary impacts match at the family level (T1003 and
    T1003.006 name the same behaviour); secondary impacts, which describe what an
    attacker may do afterwards, need an exact match.
    """
    families = {_family(t) for t in technique_ids}
    for kind in ("exploitation_technique", "primary_impact"):
        if any(_family(t) in families for t in mapping.get(kind, [])):
            return True
    return bool(set(mapping.get("secondary_impact", [])) & technique_ids)


class CVEService:
    """
    A service to handle CVE to CAPEC mappings and definitions.
    """

    def __init__(
        self,
        project_root: Path,
        cve_definitions_path: Path,
        is_path_explicit: bool = False,
    ):
        self.project_root = project_root
        self.cve_definitions_path = cve_definitions_path
        self.is_path_explicitly_provided = is_path_explicit
        self.cve2capec_db_path = (
            self.project_root
            / "threat_analysis"
            / "external_data"
            / "cve2capec"
        )
        self.cve_definitions = self._load_cve_definitions()
        self._cve_to_capec_map = None
        self._cve_to_cwe_map: Optional[Dict[str, List[str]]] = None

    def _ensure_maps_loaded(self) -> None:
        """Loads both the CAPEC and CWE maps from the JSONL files in a single pass."""
        if self._cve_to_capec_map is not None:
            return
        capec_map: Dict[str, List[str]] = {}
        cwe_map: Dict[str, List[str]] = {}
        # The JSONL files are gitignored, so a fresh clone has the directory or nothing.
        if not self.cve2capec_db_path.is_dir() or not any(self.cve2capec_db_path.glob("*.jsonl")):
            logging.warning(
                "CVE2CAPEC database not found at %s. "
                "To enable CVE scoring, run: secopstm download-data --force  "
                "(or manually: git clone https://github.com/Galeax/CVE2CAPEC.git "
                "next to this project, then python tooling/copy_cve_data.py)",
                self.cve2capec_db_path,
            )
            self._cve_to_capec_map = capec_map
            self._cve_to_cwe_map = cwe_map
            return
        for jsonl_file in self.cve2capec_db_path.glob("*.jsonl"):
            try:
                with open(jsonl_file, "r", encoding="utf-8") as f:
                    for line in f:
                        try:
                            data = json.loads(line)
                            for cve_id, details in data.items():
                                if details.get("CAPEC"):
                                    capec_map[cve_id] = [
                                        f"CAPEC-{c}" for c in details["CAPEC"]
                                    ]
                                if details.get("CWE"):
                                    cwe_map[cve_id] = [str(c) for c in details["CWE"]]
                        except json.JSONDecodeError:
                            logging.warning(
                                f"Could not decode line in {jsonl_file}: {line.strip()}"
                            )
            except Exception as e:
                logging.error(f"Error reading {jsonl_file}: {e}")
        logging.info(
            f"Loaded {len(capec_map)} CVE→CAPEC and {len(cwe_map)} CVE→CWE mappings."
        )
        self._cve_to_capec_map = capec_map
        self._cve_to_cwe_map = cwe_map

    @property
    def cve_to_capec_map(self) -> Dict[str, List[str]]:
        """Returns the CVE to CAPEC mapping, loading it if necessary."""
        self._ensure_maps_loaded()
        return self._cve_to_capec_map  # type: ignore[return-value]

    @property
    def cve_to_cwe_map(self) -> Dict[str, List[str]]:
        """Returns the CVE to CWE mapping, loading it if necessary."""
        self._ensure_maps_loaded()
        return self._cve_to_cwe_map  # type: ignore[return-value]

    def _load_cve_definitions(self) -> Dict[str, List[str]]:
        """Loads the user-defined CVEs for each equipment from cve_definitions.yml."""
        if not self.cve_definitions_path.exists():
            if self.is_path_explicitly_provided:
                logging.warning(f"⚠️ CVE definitions file not found at {self.cve_definitions_path}. No CVE-based threats will be generated.")
            else:
                logging.info(f"ℹ️ Default CVE definitions file not found at {self.cve_definitions_path}. No CVE-based threats will be generated.")
            return {}
        try:
            with open(self.cve_definitions_path, 'r', encoding='utf-8') as f:
                definitions = yaml.safe_load(f) or {}
                return {str(k).strip(): v for k, v in definitions.items()}
        except Exception as e:
            logging.error(f"❌ Error loading CVE definitions file: {e}")
            return {}

    def get_capecs_for_cve(self, cve_id: str) -> List[str]:
        """Returns a list of CAPEC IDs for a given CVE ID."""
        return self.cve_to_capec_map.get(cve_id, [])

    def get_attack_mapping_for_cve(self, cve_id: str) -> Dict[str, List[str]]:
        """CTID's ATT&CK mapping of a CVE by mapping type, or {} when CTID has none."""
        return ctid_attack_mapping().get(cve_id.upper(), {})

    def get_cwes_for_cve(self, cve_id: str) -> List[str]:
        """Returns a list of numeric CWE ID strings for a given CVE ID."""
        return self.cve_to_cwe_map.get(cve_id, [])

    def get_cves_for_equipment(self, equipment_name: str) -> List[str]:
        """Returns a list of CVE IDs for a given equipment name."""
        return self.cve_definitions.get(equipment_name.strip(), [])
