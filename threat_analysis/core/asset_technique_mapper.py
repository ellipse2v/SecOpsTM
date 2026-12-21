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
AssetTechniqueMapper — maps asset type and attributes to relevant MITRE ATT&CK techniques.

Loads enterprise-attack.json once (lazy, class-level cache) and builds an index of
{(frozenset_of_platforms, frozenset_of_tactics) → technique_list}.

For a given asset, returns a ranked list of ScoredTechnique dicts based on:
  - Platform match (asset OS/type → MITRE platform)
  - Tactic relevance for this asset type
  - Vulnerability signals (no auth, no encryption, legacy, no MFA)
  - Actor known_ttps boost
"""

import json
import logging
import re
import yaml
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set
from dataclasses import dataclass

logger = logging.getLogger(__name__)

_PKG_ROOT = Path(__file__).resolve().parents[1]
_ASSET_TYPES_PATH = _PKG_ROOT / "config" / "asset_types_community.yaml"
_PROTOCOLS_PATH = _PKG_ROOT / "config" / "protocols_community.yaml"


@dataclass
class ScoredTechnique:
    id: str
    name: str
    tactics: List[str]
    score: float
    rationale: str
    url: str = ""


SPARTA_TACTIC_IDS: Dict[str, str] = {
    # Official SPARTA tactics (https://sparta.aerospace.org/tactic/ST0001 ... ST0009).
    "reconnaissance": "ST0001",
    "resource-development": "ST0002",
    "initial-access": "ST0003",
    "execution": "ST0004",
    "persistence": "ST0005",
    "defense-evasion": "ST0006",
    "lateral-movement": "ST0007",
    "exfiltration": "ST0008",
    "impact": "ST0009",
}


class AssetTechniqueMapper:
    """Maps asset characteristics to relevant MITRE ATT&CK techniques."""

    _raw_techniques: Optional[List[Dict]] = None  # class-level cache
    _raw_sparta_techniques: Optional[List[Dict]] = None  # class-level cache for SPARTA
    _ics_techniques: Optional[List[Dict]] = None  # class-level cache for ATT&CK for ICS
    _asset_types: Optional[Dict] = None
    _protocols: Optional[Dict] = None
    _scoring_config: Optional[Dict] = None

    @classmethod
    def _load_scoring_config(cls) -> Dict:
        if cls._scoring_config is not None:
            return cls._scoring_config
        scoring_path = _PKG_ROOT / "config" / "scoring_config.yaml"
        try:
            with open(scoring_path, "r", encoding="utf-8") as f:
                cls._scoring_config = yaml.safe_load(f) or {}
            logger.info("AssetTechniqueMapper: loaded scoring config")
        except Exception as exc:
            logger.warning("Cannot load scoring_config.yaml: %s — using defaults", exc)
            cls._scoring_config = {}
        return cls._scoring_config

    @classmethod
    def _get_boosts(cls) -> Dict[str, float]:
        """Return technique scoring boosts from scoring_config.yaml with hardcoded fallbacks."""
        defaults = {
            "platform_match": 0.5,
            "primary_tactic": 0.4,
            "hop_position": 0.3,
            "key_technique": 0.6,
            "actor_known_ttp": 0.5,
            "no_auth": 0.3,
            "no_encryption": 0.2,
            "no_mfa": 0.2,
            "legacy": 0.2,
            "service_match": 0.35,
            "key_tech_service": 0.5,
            "credentials_stored": 0.4,
            "cve_technique": 0.6,
            "threat_technique": 0.4,
        }
        from_yaml = cls._load_scoring_config().get("technique_mapper", {}).get("boosts", {})
        return {**defaults, **from_yaml}

    @classmethod
    def _get_minimum_score(cls) -> float:
        """Return the minimum technique score threshold (techniques below this are discarded)."""
        return float(
            cls._load_scoring_config().get("technique_mapper", {}).get("minimum_score", 0.4)
        )

    @classmethod
    def _load_raw(cls) -> List[Dict]:
        if cls._raw_techniques is not None:
            return cls._raw_techniques
        stix_path = Path(__file__).resolve().parents[1] / "external_data" / "enterprise-attack.json"
        try:
            with open(stix_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            cls._raw_techniques = [
                obj for obj in data.get("objects", [])
                if obj.get("type") == "attack-pattern"
                and not obj.get("x_mitre_deprecated", False)
                and not obj.get("revoked", False)
            ]
            logger.info("AssetTechniqueMapper: loaded %d techniques", len(cls._raw_techniques))
        except Exception as exc:
            logger.error("AssetTechniqueMapper: cannot load enterprise-attack.json: %s", exc)
            cls._raw_techniques = []
        return cls._raw_techniques

    @classmethod
    def _load_raw_sparta(cls) -> List[Dict]:
        if cls._raw_sparta_techniques is not None:
            return cls._raw_sparta_techniques
        sparta_path = Path(__file__).resolve().parents[1] / "external_data" / "sparta-attack.json"
        try:
            with open(sparta_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            cls._raw_sparta_techniques = [
                obj for obj in data.get("objects", [])
                if obj.get("type") == "attack-pattern"
                and not obj.get("x_sparta_deprecated", False)
            ]
            logger.info("AssetTechniqueMapper: loaded %d SPARTA techniques", len(cls._raw_sparta_techniques))
        except Exception as exc:
            logger.error("AssetTechniqueMapper: cannot load sparta-attack.json: %s", exc)
            cls._raw_sparta_techniques = []
        return cls._raw_sparta_techniques

    @classmethod
    def _load_ics(cls) -> List[Dict]:
        """Active ATT&CK for ICS techniques: {id, name, url, tactics, assets}.

        ``assets`` holds the names of the ICS assets (x-mitre-asset) the technique
        targets, from the bundle's "targets" relationships: ICS techniques have no
        platforms to match on.
        """
        if cls._ics_techniques is not None:
            return cls._ics_techniques
        ics_path = Path(__file__).resolve().parents[1] / "external_data" / "ics-attack.json"
        out: List[Dict] = []
        try:
            with open(ics_path, "r", encoding="utf-8") as f:
                objects = json.load(f).get("objects", [])
            assets = {o["id"]: o.get("name", "") for o in objects if o.get("type") == "x-mitre-asset"}
            targets: Dict[str, Set[str]] = {}
            for o in objects:
                if o.get("type") == "relationship" and o.get("relationship_type") == "targets" \
                        and o.get("target_ref") in assets:
                    targets.setdefault(o.get("source_ref"), set()).add(assets[o["target_ref"]])
            for o in objects:
                if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
                    continue
                ref = next((r for r in o.get("external_references", [])
                            if r.get("source_name") == "mitre-attack"), None)
                if not ref:
                    continue
                out.append({
                    "id": ref["external_id"], "name": o.get("name", ""), "url": ref.get("url", ""),
                    "tactics": {p["phase_name"] for p in o.get("kill_chain_phases", [])
                                if p.get("kill_chain_name") == "mitre-ics-attack"},
                    "assets": targets.get(o["id"], set()),
                })
            logger.info("AssetTechniqueMapper: loaded %d ATT&CK for ICS techniques", len(out))
        except FileNotFoundError:
            logger.info("AssetTechniqueMapper: no ics-attack.json, OT assets use Enterprise only")
        except Exception as exc:
            logger.error("AssetTechniqueMapper: cannot load ics-attack.json: %s", exc)
        cls._ics_techniques = out
        return out

    def _get_ics_techniques(
        self,
        entry: Dict,
        hop_position: str,
        actor_known_ttps: Optional[List[str]],
        actor_capable_tactics: Optional[List[str]],
        services: Optional[Set[str]],
        boosts: Dict[str, float],
        min_score: float,
        threat_families: Set[str],
    ) -> List["ScoredTechnique"]:
        """Rank the ICS techniques that target this OT asset type's ICS assets."""
        wanted_assets = set(entry.get("ics_assets") or [])
        key_techniques = set(entry.get("ics_key_techniques") or [])
        if not wanted_assets and not key_techniques:
            return []
        primary = set((entry.get("ics_tactics") or [])[:3])
        hop_tactic_boost = {
            "entry": {"initial-access", "execution"},
            "intermediate": {"lateral-movement", "discovery", "persistence", "evasion",
                             "privilege-escalation", "execution"},
            "target": {"impair-process-control", "inhibit-response-function", "impact", "collection"},
        }.get(hop_position, set())
        capable = set(actor_capable_tactics) if actor_capable_tactics else None
        if capable is not None:
            # An actor's Enterprise tactics also allow the ICS-only ones they stand for.
            if "defense-evasion" in capable:
                capable.add("evasion")
            if "impact" in capable:
                capable |= {"impair-process-control", "inhibit-response-function"}
        known = set(actor_known_ttps or [])
        protocols = {str(k).lower(): v for k, v in self._load_protocols().items()} if services else {}
        service_keys: Set[str] = set()
        for svc in sorted(services or []):
            service_keys |= set(protocols.get(str(svc).lower(), {}).get("ics_key_techniques", []))

        scored: List[ScoredTechnique] = []
        for tech in self._load_ics():
            tactics = tech["tactics"]
            if capable is not None and not tactics & capable:
                continue
            score, reasons = 0.0, []
            if tech["assets"] & wanted_assets:
                score += boosts.get("platform_match", 0.5)
                reasons.append("ICS asset match")
            if tactics & primary:
                score += boosts.get("primary_tactic", 0.4)
                reasons.append("primary tactic")
            if tactics & hop_tactic_boost:
                score += boosts.get("hop_position", 0.3)
                reasons.append("hop position")
            if tech["id"] in key_techniques:
                score += boosts.get("key_technique", 0.6)
                reasons.append("key technique")
            if tech["id"] in known:
                score += boosts.get("actor_known_ttp", 0.5)
                reasons.append("actor TTP")
            if tech["id"] in service_keys:
                score += boosts.get("key_tech_service", 0.5)
                reasons.append("key-tech: OT protocol")
            if tech["id"] in threat_families:
                score += boosts.get("threat_technique", 0.4)
                reasons.append("threat on element")
            if score < min_score:
                continue
            scored.append(ScoredTechnique(
                id=tech["id"], name=tech["name"], tactics=sorted(tactics),
                score=round(score, 2), rationale=", ".join(reasons), url=tech["url"],
            ))
        return scored

    @classmethod
    def _load_asset_types(cls) -> Dict:
        if cls._asset_types is not None:
            return cls._asset_types
        try:
            with open(_ASSET_TYPES_PATH, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            cls._asset_types = data.get("asset_types", {})
            logger.info("AssetTechniqueMapper: loaded %d asset types", len(cls._asset_types))
        except Exception as exc:
            logger.error("Cannot load asset_types_community.yaml: %s", exc)
            cls._asset_types = {}
        return cls._asset_types

    @classmethod
    def _load_protocols(cls) -> Dict:
        if cls._protocols is not None:
            return cls._protocols
        try:
            with open(_PROTOCOLS_PATH, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            cls._protocols = data.get("protocols", {})
            logger.info("AssetTechniqueMapper: loaded %d protocols", len(cls._protocols))
        except Exception as exc:
            logger.error("Cannot load protocols_community.yaml: %s", exc)
            cls._protocols = {}
        return cls._protocols

    def get_techniques(
        self,
        asset_type: str,
        asset_attrs: Dict[str, Any],
        hop_position: str = "intermediate",  # "entry" | "intermediate" | "target"
        actor_known_ttps: Optional[List[str]] = None,
        actor_capable_tactics: Optional[List[str]] = None,
        top_k: int = 5,
        services: Optional[Set[str]] = None,
        credentials_stored: bool = False,
        cve_techniques: Optional[List[str]] = None,
        threat_techniques: Optional[Iterable[str]] = None,
    ) -> List[ScoredTechnique]:
        """
        Return top_k ranked techniques for the given asset.

        cve_techniques: ATT&CK IDs that MITRE CTID mapped the asset's known CVEs to
        (exploitation technique or impact). They get the "cve_technique" boost, at the
        family level (T1003 covers T1003.006).

        threat_techniques: ATT&CK IDs carried by the threats already found on this
        asset or its incoming dataflow (rule, chained and AI threats). They get the
        "threat_technique" boost, so the path uses what the threat model says about
        the element instead of choosing on its own (also family level).

        hop_position:
          "entry"        → favor initial-access, execution
          "intermediate" → favor lateral-movement, credential-access, privilege-escalation
          "target"       → favor collection, exfiltration, impact
        """
        raw = self._load_raw()

        boosts = self._get_boosts()
        min_score = self._get_minimum_score()

        # Resolve asset type to platforms and primary tactics
        resolved_type = self._normalize_type(asset_type)
        asset_types = self._load_asset_types()
        entry = asset_types.get(resolved_type, asset_types.get("default", {}))

        # Use SPARTA for space assets
        if entry.get("category") == "space":
            return self._get_sparta_techniques(
                resolved_type, asset_attrs, hop_position,
                actor_known_ttps, actor_capable_tactics, top_k,
                services, credentials_stored, entry, boosts, min_score
            )

        if not raw:
            return []

        platforms = set(entry.get("platforms", ["Windows", "Linux"]))
        primary_tactics = entry.get("tactics", ["initial-access", "execution", "lateral-movement"])
        key_techniques = set(entry.get("key_techniques", []))

        # Determine which tactics are relevant for this hop position
        hop_tactic_boost = {
            "entry": {"initial-access", "execution"},
            "intermediate": {"lateral-movement", "credential-access", "privilege-escalation", "defense-evasion"},
            "target": {"collection", "exfiltration", "impact", "command-and-control"},
        }.get(hop_position, set())

        # Vulnerability signals
        no_auth = not asset_attrs.get("is_authenticated", False) and asset_attrs.get("authentication", "none") in ("none", "", None)
        no_encryption = not asset_attrs.get("is_encrypted", False)
        no_mfa = not asset_attrs.get("mfa_enabled", True)  # default True (assume MFA unless stated)
        legacy = "windows 7" in str(asset_attrs.get("tags", "")).lower() or "legacy" in str(asset_attrs.get("tags", "")).lower()

        capable_tactic_set = set(actor_capable_tactics) if actor_capable_tactics else None
        known_ttp_set = set(actor_known_ttps) if actor_known_ttps else set()
        cve_families = {str(t).split(".", 1)[0] for t in (cve_techniques or [])}
        threat_families = {str(t).split(".", 1)[0] for t in (threat_techniques or [])}

        scored: List[ScoredTechnique] = []

        if services:
            # Case-insensitive: models write protocol="HTTPS" or "gRPC", registry keys
            # are lowercase. An exact match left most protocol boosts unapplied.
            protocols = {str(k).lower(): v for k, v in self._load_protocols().items()}
        else:
            protocols = {}

        for tech in raw:
            tech_platforms = set(tech.get("x_mitre_platforms", []))
            tech_tactics = {
                p["phase_name"]
                for p in tech.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            }
            ext_refs = tech.get("external_references", [])
            tech_id = next(
                (r["external_id"] for r in ext_refs if r.get("source_name") == "mitre-attack"), None
            )
            tech_url = next(
                (r.get("url", "") for r in ext_refs if r.get("source_name") == "mitre-attack"), ""
            )
            if not tech_id:
                continue

            # Skip if actor cannot perform this tactic
            if capable_tactic_set and not tech_tactics.intersection(capable_tactic_set):
                continue

            score = 0.0
            reasons = []

            # Platform match
            if tech_platforms.intersection(platforms):
                score += boosts.get("platform_match", 0.5)
                reasons.append("platform match")

            # Primary tactic relevance for this asset type
            if tech_tactics.intersection(set(primary_tactics[:3])):  # top 3 primary tactics
                score += boosts.get("primary_tactic", 0.4)
                reasons.append("primary tactic")

            # Hop position tactic boost
            if tech_tactics.intersection(hop_tactic_boost):
                score += boosts.get("hop_position", 0.3)
                reasons.append("hop position")

            # Key technique for this asset type
            if tech_id in key_techniques:
                score += boosts.get("key_technique", 0.6)
                reasons.append("key technique")

            # Actor known TTP boost
            if tech_id in known_ttp_set:
                score += boosts.get("actor_known_ttp", 0.5)
                reasons.append("actor TTP")

            # A known CVE of this asset is exploited this way (MITRE CTID mapping)
            if cve_families and tech_id.split(".", 1)[0] in cve_families:
                score += boosts.get("cve_technique", 0.6)
                reasons.append("known CVE")

            # A threat found on this element names this technique
            if threat_families and tech_id.split(".", 1)[0] in threat_families:
                score += boosts.get("threat_technique", 0.4)
                reasons.append("threat on element")

            # Vulnerability signal boosts
            if no_auth and tech_tactics.intersection({"initial-access", "lateral-movement"}):
                score += boosts.get("no_auth", 0.3)
                reasons.append("no-auth asset")
            if no_encryption and tech_tactics.intersection({"credential-access"}):
                score += boosts.get("no_encryption", 0.2)
                reasons.append("cleartext")
            if no_mfa and tech_tactics.intersection({"credential-access", "initial-access"}):
                score += boosts.get("no_mfa", 0.2)
                reasons.append("no-MFA")
            if legacy and tech_tactics.intersection({"initial-access", "execution"}):
                score += boosts.get("legacy", 0.2)
                reasons.append("legacy system")

            # Service-specific boosts (protocols exposed by this asset)
            if services:
                for svc in sorted(services):  # sorted: deterministic across runs
                    proto_entry = protocols.get(str(svc).lower(), {})
                    tactic_boost = set(proto_entry.get("tactic_boost", []))
                    if tech_tactics.intersection(tactic_boost):
                        score += boosts.get("service_match", 0.35)
                        reasons.append(f"service:{svc}")
                        break  # count each technique once for service match
                    proto_key_techs = set(proto_entry.get("key_techniques", []))
                    if tech_id in proto_key_techs:
                        score += boosts.get("key_tech_service", 0.5)
                        reasons.append(f"key-tech:{svc}")
                        break

            # Credentials stored boost
            if credentials_stored and tech_tactics.intersection({"credential-access"}):
                score += boosts.get("credentials_stored", 0.4)
                reasons.append("credentials-stored")

            if score < min_score:
                continue

            scored.append(ScoredTechnique(
                id=tech_id,
                name=tech.get("name", ""),
                tactics=sorted(tech_tactics),
                score=round(score, 2),
                rationale=", ".join(reasons),
                url=tech_url,
            ))

        # Sort by score descending, ties broken by id → deterministic top_k
        scored.sort(key=lambda t: (-t.score, t.id))

        # OT asset types also rank ATT&CK for ICS techniques (ics_assets in the registry).
        # Both matrices share the hop: about half of top_k each, the rest by score, so the
        # ICS techniques do not push the Enterprise ones (VPN, accounts) out of the path.
        if entry.get("category") == "ot":
            ics = sorted(self._get_ics_techniques(
                entry, hop_position, actor_known_ttps, actor_capable_tactics, services,
                boosts, min_score, threat_families,
            ), key=lambda t: (-t.score, t.id))
            if ics:
                n_ics = min(len(ics), top_k // 2)
                n_ent = min(len(scored), top_k - n_ics)
                chosen = ics[:n_ics] + scored[:n_ent]
                rest = sorted(ics[n_ics:] + scored[n_ent:], key=lambda t: (-t.score, t.id))
                chosen += rest[: top_k - len(chosen)]
                chosen.sort(key=lambda t: (-t.score, t.id))
                return chosen
        return scored[:top_k]

    def _get_sparta_techniques(
        self,
        resolved_type: str,
        asset_attrs: Dict[str, Any],
        hop_position: str,
        actor_known_ttps: Optional[List[str]],
        actor_capable_tactics: Optional[List[str]],
        top_k: int,
        services: Optional[Set[str]],
        credentials_stored: bool,
        entry: Dict,
        boosts: Dict[str, float],
        min_score: float,
    ) -> List[ScoredTechnique]:
        """Return SPARTA techniques for space-category assets."""
        raw_sparta = self._load_raw_sparta()
        if not raw_sparta:
            return []

        primary_tactics = set(entry.get("tactics", []))
        # Space asset types list their SPARTA key techniques separately: the
        # ATT&CK ids in key_techniques can never match a SPARTA id.
        key_techniques = set(entry.get("sparta_key_techniques", []))
        known_ttp_set = set(actor_known_ttps) if actor_known_ttps else set()
        capable_tactic_set = set(actor_capable_tactics) if actor_capable_tactics else None

        hop_tactic_boost = {
            "entry": {"initial-access", "execution", "reconnaissance"},
            "intermediate": {"lateral-movement", "persistence", "execution", "defense-evasion"},
            "target": {"impact", "exfiltration"},
        }.get(hop_position, set())

        no_auth = not asset_attrs.get("is_authenticated", False) and asset_attrs.get("authentication", "none") in ("none", "", None)
        no_encryption = not asset_attrs.get("is_encrypted", False)

        scored: List[ScoredTechnique] = []

        for tech in raw_sparta:
            ext_refs = tech.get("external_references", [])
            tech_id = next((r["external_id"] for r in ext_refs if r.get("source_name") == "sparta"), None)
            tech_url = next((r.get("url", "") for r in ext_refs if r.get("source_name") == "sparta"), "")
            if not tech_id:
                continue

            # Collect tactic slugs from kill_chain_phases
            tech_tactics = set()
            for phase in tech.get("kill_chain_phases", []):
                if phase.get("kill_chain_name") == "sparta":
                    tech_tactics.add(phase.get("phase_name", ""))

            if capable_tactic_set and not tech_tactics.intersection(capable_tactic_set):
                continue

            score = 0.0
            reasons = []

            # Platform always matches for space assets
            score += boosts.get("platform_match", 0.5)
            reasons.append("space platform")

            if tech_tactics.intersection(primary_tactics):
                score += boosts.get("primary_tactic", 0.4)
                reasons.append("primary tactic")

            if tech_tactics.intersection(hop_tactic_boost):
                score += boosts.get("hop_position", 0.3)
                reasons.append("hop position")

            if tech_id in key_techniques:
                score += boosts.get("key_technique", 0.6)
                reasons.append("key technique")

            if tech_id in known_ttp_set:
                score += boosts.get("actor_known_ttp", 0.5)
                reasons.append("actor TTP")

            if no_auth and tech_tactics.intersection({"initial-access", "lateral-movement"}):
                score += boosts.get("no_auth", 0.3)
                reasons.append("no-auth")

            if no_encryption and tech_tactics.intersection({"exfiltration"}):
                score += boosts.get("no_encryption", 0.2)
                reasons.append("cleartext")

            if score < min_score:
                continue

            # Attach sparta_tactic_id to tactics list for AttackFlowBuilder
            tactic_ids = []
            for phase in tech.get("kill_chain_phases", []):
                if phase.get("kill_chain_name") == "sparta":
                    tid = phase.get("sparta_tactic_id", "")
                    if tid:
                        tactic_ids.append(tid)

            scored.append(ScoredTechnique(
                id=tech_id,
                name=tech.get("name", ""),
                tactics=tactic_ids if tactic_ids else sorted(tech_tactics),
                score=round(score, 2),
                rationale=", ".join(reasons),
                url=tech_url,
            ))

        # Sort by score descending, ties broken by id → deterministic top_k
        scored.sort(key=lambda t: (-t.score, t.id))
        return scored[:top_k]

    def _normalize_type(self, asset_type: str) -> str:
        if not asset_type:
            return "default"
        t = str(asset_type).lower().strip()
        asset_types = self._load_asset_types()
        # Exact key match takes priority
        if t in asset_types:
            return t
        # "web_server" → "web-server": registry keys use hyphens
        hyphenated = t.replace("_", "-")
        if hyphenated in asset_types:
            return hyphenated
        # Fuzzy substring matching — YAML declaration order determines priority
        for type_key, entry in asset_types.items():
            for pattern in entry.get("fuzzy_matches", []):
                if pattern and pattern in t:
                    return type_key
        return "default"


# Separators inside a composite protocol value: "HTTPS/mTLS", "PostgreSQL/TLS", "Encrypted TLS"
_PROTOCOL_SPLIT = re.compile(r"[\s/,()+]+")


def protocol_is_encrypted(protocol: Optional[str]) -> bool:
    """True when the protocol registry says the dataflow's protocol encrypts traffic.

    A composite value is encrypted when one part is a security layer ("PostgreSQL/TLS")
    or when every part is an encrypted protocol ("HTTPS/SSH"). A part the registry does not
    know, or does not mark encrypted, makes it unencrypted ("HTTPS/MQTT", "HTTP/S").
    """
    if not protocol:
        return False
    registry = {str(k).lower(): v or {} for k, v in AssetTechniqueMapper._load_protocols().items()}
    entries = [registry.get(token) for token in _PROTOCOL_SPLIT.split(str(protocol).lower()) if token]
    if any(entry and entry.get("security_layer") for entry in entries):
        return True
    return bool(entries) and all(entry and entry.get("encrypted") for entry in entries)
