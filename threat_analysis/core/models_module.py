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
Threat Model Definition Module with MITRE ATT&CK Integration
"""
import pytm # Add import for pytm module (moved to top)
from pytm import TM, Boundary, Actor, Server, Dataflow, Data, Classification, Lifetime
from collections import defaultdict
from typing import List, Dict, Any, Optional, Tuple, Union
import logging
import os
import re
from enum import Enum
from pathlib import Path

class SecOpsBoundary(Boundary):
    """
    Subclass of pytm.Boundary that adds the extra attributes required by SecOpsTM
    (isTrusted, protocol, port, data). Using a subclass instead of monkey-patching
    pytm.Boundary directly makes the code resilient to pytm upgrades: pytm's own
    __init__ is called normally via super(), and SecOpsTM attributes are added
    afterwards in a controlled way.

    isinstance(SecOpsBoundary(...), pytm.Boundary) is True, so all pytm internals
    (TM._boundaries list, rule engine, DFD rendering) treat these objects normally.
    """

    def __init__(self, name: str, **kwargs):
        super().__init__(name, **kwargs)
        self.isTrusted: bool = False
        self.protocol: str = ""
        self.port: str = ""
        self.data: list = []
        # IEC 62443-3-2 zone attributes. All optional; a boundary is a zone
        # only when sl_t or purdue_level is set (see is_zone).
        self.purdue_level: Optional[Union[int, float]] = None
        self.sl_t: Optional[Tuple[int, ...]] = None
        self.sl_a: Optional[Tuple[int, ...]] = None
        self.zone_owner: Optional[str] = None
        self.declared_properties: frozenset = frozenset()

    @property
    def is_zone(self) -> bool:
        """True when this boundary is an IEC 62443 zone (sl_t or purdue_level set)."""
        return self.sl_t is not None or self.purdue_level is not None

from .mitre_mapping_module import MitreMapping
from .ot_model import (
    apply_ot_boundary_attrs,
    declared_property_names,
    normalize_security_level,
    normalize_zone_owner,
    OtModelError,
)
from threat_analysis.severity_calculator_module import SeverityCalculator
from .model_validator import ModelValidator
from threat_analysis.custom_threats import get_custom_threats
from threat_analysis.core.stride_constants import STRIDE_CATEGORIES as _STRIDE_CATEGORIES_CONST
from .cve_service import CVEService
from .asset_technique_mapper import protocol_is_encrypted

_PROJECT_ROOT = Path(__file__).resolve().parents[2]

_ADVERSARY_NAME_RE = re.compile(r"attacker|adversary|hacker|intruder|threat[\s_-]*actor", re.IGNORECASE)


def is_adversary_actor(actor_props: Dict[str, Any]) -> bool:
    """True when an actor is the adversary itself: a source of threats, not an asset.

    An explicit ``adversary=True|False`` in the DSL wins; without it, the actor's name
    decides ("External Attacker", "RF Attacker", "Threat Actor"...).
    """
    explicit = actor_props.get("adversary")
    if explicit is not None:
        return explicit is True or str(explicit).strip().lower() == "true"
    return bool(_ADVERSARY_NAME_RE.search(str(actor_props.get("name", ""))))


class CustomThreat:
    """A simple class to represent a custom threat."""
    def __init__(self, name, description, stride_category, impact, likelihood, target, capec_ids=None, attack_ids=None,
                 mitigations=None):
        self.name = name
        self.description = description
        self.stride_category = stride_category
        self.impact = impact
        self.likelihood = likelihood
        self.target = target
        self.capec_ids = capec_ids or []
        self.attack_ids = attack_ids or []
        self.mitigations = mitigations or []
        self.severity_info = None # To store calculated severity

    def __str__(self):
        return self.name

class ExtendedThreat(pytm.Threat): # Inherit from pytm.Threat
    """
    Extends pytm.Threat to include a source attribute,
    allowing us to track where the threat was generated (e.g., pytm, LLM).
    """
    def __init__(self, *args, source: str = "pytm", **kwargs):
        # Capture before super() call, then re-apply after — pytm.Threat.__init__
        # may overwrite self.category via its own attribute machinery.
        _category = kwargs.get('category') or kwargs.get('stride_category') or 'Unknown'
        super().__init__(*args, **kwargs)
        # Re-apply after super() so pytm cannot clobber our value.
        self.category = _category
        self.stride_category = _category
        self.source = source

    def __repr__(self):
        return f"ExtendedThreat(source='{self.source}', description='{self.description}', category='{self.category}')"

class ThreatModel:
    """Main class for managing the threat model with MITRE ATT&CK integration"""

    def __init__(self, name: str, description: str = "", cve_service: Optional[CVEService] = None):
        # pytm >= 1.4.0 keeps TM's element/flow registries in a class-level
        # ClassVar shared across every TM instance in the process; without
        # resetting it here, elements from previously-built ThreatModels
        # (e.g. sibling sub-models, earlier test runs) accumulate and corrupt
        # pytm's own flow-matching logic. TM.reset() gives each ThreatModel
        # a clean pytm registry, matching pytm 1.3.1's implicit per-instance state.
        if hasattr(TM, "reset"):
            TM.reset()
        self.tm = TM(name)
        self.tm.description = description
        self.boundaries = {}  # Stores Boundary objects and their properties (e.g., color)
        self.actors = []
        self.servers = []
        self.dataflows = []
        self.severity_multipliers: Dict[str, float] = {}
        self.custom_mitre_mappings: Dict[str, Any] = {}
        self.protocol_styles: Dict[str, Dict[str, Any]] = {}  # New: Store protocol styles
        self.threats_raw = []
        self.grouped_threats = defaultdict(list)
        self.data_objects = {}
        # Adding a dictionary for quick access to elements by their name
        self._elements_by_name: Dict[str, Any] = {}
        self._component_collections: Dict[type, list] = {
            Actor: self.actors,
            Server: self.servers
            # Other types like Datastore can be added here
        }
        
        # MITRE ATT&CK Integration
        self.mitre_mapper = MitreMapping(threat_model=self)
        self.mitre_analysis_results = {}
        self.threat_mitre_mapping = {}
        # Start empty: multipliers come from this model via add_severity_multiplier(),
        # never from the bundled example template (the no-argument default).
        self.severity_calculator = SeverityCalculator(markdown_content="")

        # CVE Service — lazy default (same fallback as ReportGenerator.__init__) so a
        # ThreatModel is constructible without one, e.g. for domain-only unit tests.
        # CVEService itself already degrades gracefully when cve_definitions.yml is
        # missing (logs a warning, yields no CVE-based threats) — it never raises.
        if not cve_service:
            cve_service = CVEService(_PROJECT_ROOT, _PROJECT_ROOT / "cve_definitions.yml")
        self.cve_service = cve_service
        self.sub_models = []
        # Populated by ModelParser when a ## Context section is present
        self.context_config: Dict[str, Any] = {}
        # Set by model_factory when loading from a file path
        self._model_file_path: Optional[str] = None
        # Populated by ExportService after GDAFEngine.run() — displayed in the HTML report
        self.gdaf_scenarios: List[Any] = []
        # References the DSL names but that cannot be resolved (unknown boundary,
        # dataflow endpoint or data object). The parser drops or detaches those
        # elements, so ModelValidator reports them from here.
        self.reference_errors: List[str] = []
        # Invalid OT attributes recorded while the model is built. ModelValidator
        # reports them as errors. Warnings (for example sl_a without sl_t) live
        # on the validator, not here, so a missing target does not fail the load.
        self.ot_errors: List[str] = []
        # Optional ## Conduits section: name.lower() -> conduit properties.
        self.conduits: Dict[str, Dict[str, Any]] = {}

    def add_boundary(self, name: str, color: str = "lightgray", parent_boundary_obj: Optional[Boundary] = None, business_value: Optional[str] = None, **kwargs) -> SecOpsBoundary:
        """Adds a boundary to the model with additional properties, including an optional parent.

        Args:
            name (str): The name of the boundary.
            color (str, optional): The color of the boundary. Defaults to "lightgray".
            parent_boundary_obj (Optional[Boundary], optional): The parent Boundary object. Defaults to None.
            business_value (Optional[str], optional): The business value of the boundary. Defaults to None.
            **kwargs: Additional properties for the boundary.

        Returns:
            Boundary: The created Boundary object.
        """
        declared = declared_property_names(kwargs)
        kwargs.pop("declared_properties", None)

        boundary = SecOpsBoundary(name)
        boundary.isTrusted = kwargs.get('isTrusted', False)
        boundary.declared_properties = declared

        if parent_boundary_obj:
            boundary.inBoundary = parent_boundary_obj

        # Store boundary with all properties including color and any additional kwargs
        boundary_props = {
            "boundary": boundary,
            "color": color,
            "business_value": business_value,
            "original_name": name,
            "declared_properties": declared,
        }
        boundary_props.update(kwargs)  # Add any additional properties like isTrusted, isFilled
        apply_ot_boundary_attrs(boundary, boundary_props, self.ot_errors, f"Boundary '{name}'")

        self.boundaries[name.lower()] = boundary_props
        self._elements_by_name[name.lower()] = boundary
        return boundary

    def add_actor(self, name: str, boundary_name: Optional[str] = None, business_value: Optional[str] = None, **kwargs) -> Actor:
        """Adds an actor to the model"""
        actor = Actor(name)
        boundary_obj = None
        if boundary_name and boundary_name.lower() in self.boundaries:
            boundary_obj = self.boundaries[boundary_name.lower()]["boundary"]
        if boundary_obj:
            actor.inBoundary = boundary_obj
        elif boundary_name:
            self.reference_errors.append(
                f"Actor '{name}' refers to a non-existent boundary: '{boundary_name}'."
            )
        declared = declared_property_names(kwargs)
        kwargs.pop("declared_properties", None)
        actor_props = {
            'name': name,
            'object': actor,
            'boundary': boundary_obj,
            'business_value': business_value,
            'declared_properties': declared,
        }
        actor_props.update(kwargs)
        actor.declared_properties = declared
        self.actors.append(actor_props)
        self._elements_by_name[name.lower()] = actor
        return actor

    def add_server(self, name: str, boundary_name: Optional[str] = None, business_value: Optional[str] = None, **kwargs) -> Server:
        """Adds a server to the model with optional color and is_filled attributes."""
        boundary_obj = None
        if boundary_name and boundary_name.lower() in self.boundaries:
            boundary_obj = self.boundaries[boundary_name.lower()]["boundary"]
        
        server = Server(name)
        if boundary_obj:
            server.inBoundary = boundary_obj
        elif boundary_name:
            self.reference_errors.append(
                f"Server '{name}' refers to a non-existent boundary: '{boundary_name}'."
            )
        declared = declared_property_names(kwargs)
        kwargs.pop("declared_properties", None)
        server_props = {
            'name': name,
            'object': server,
            'boundary': boundary_obj,
            'business_value': business_value,
            'declared_properties': declared,
        }
        server_props.update(kwargs)
        server.declared_properties = declared
        self.servers.append(server_props)
        self._elements_by_name[name.lower()] = server
        return server

    def add_data(self, name: str, **kwargs) -> Data:
        """Adds a Data object to the model with additional properties.
        Properties are passed as keyword arguments and are transmitted
        directly to the pytm.Data constructor.
        """
        data_obj = Data(name, **kwargs)  # Passes **kwargs to the Data constructor
        self.data_objects[name.lower()] = data_obj
        logging.debug(f"   - Added Data: {name} (Props: {kwargs})")  # Debugging
        logging.debug(f"DEBUG: Data object added with name: '{name}'") # New debug log
        return data_obj

    def add_dataflow(self, from_element: Any, to_element: Any, name :str, **kwargs) -> Dataflow:
        """Adds a dataflow to the model with additional properties."""
        protocol = kwargs.get('protocol')
        data_name = kwargs.get('data')
        
        data_objects = []
        if data_name:
            data_object = self.data_objects.get(data_name.lower())
            if data_object:
                data_objects.append(data_object)
            else:
                logging.warning(f"⚠️ Warning: Data object '{data_name}' not found for dataflow '{name}'.")
                self.reference_errors.append(
                    f"Dataflow '{name}' refers to non-existent data: '{data_name}'."
                )

        dataflow = Dataflow(
            from_element,
            to_element,
            name,
            protocol=kwargs.get('protocol'),
            data=data_objects,
            is_authenticated=kwargs.get('is_authenticated', False),
            # Not declared: taken from the protocol registry (HTTPS, SSH, .../TLS are encrypted)
            is_encrypted=kwargs['is_encrypted'] if 'is_encrypted' in kwargs else protocol_is_encrypted(protocol)
        )

        # Create a copy to avoid modifying the original dict if it's used elsewhere
        remaining_kwargs = kwargs.copy()
        
        # Remove keys that were handled by the constructor
        remaining_kwargs.pop('protocol', None)
        remaining_kwargs.pop('data', None)
        remaining_kwargs.pop('is_authenticated', None)
        remaining_kwargs.pop('is_encrypted', None)

        # Attach all other kwargs as attributes to the dataflow object
        for key, value in remaining_kwargs.items():
            setattr(dataflow, key, value)
            
        # What the author stated, as opposed to defaults: "is_encrypted=False" is an answer,
        # a missing is_encrypted is a gap (see model_completeness.py).
        dataflow.declared_properties = frozenset(kwargs)

        self.dataflows.append(dataflow)
        self._elements_by_name[name.lower()] = dataflow # Add dataflow to elements by name
        return dataflow

    def add_conduit(self, name: str, **kwargs) -> Dict[str, Any]:
        """Register an optional ## Conduits entry.

        A dataflow may name a conduit that is not declared here; that is
        accepted so a later change can report undeclared conduits.
        """
        declared = declared_property_names(kwargs)
        kwargs.pop("declared_properties", None)
        key = name.lower()
        if key in self.conduits:
            self.ot_errors.append(f"Duplicate conduit name: '{name}' is already used.")

        props: Dict[str, Any] = {"name": name, "declared_properties": declared}
        props.update(kwargs)

        for field in ("sl_t", "sl_a"):
            if field in props and props[field] is not None:
                try:
                    props[field] = normalize_security_level(props[field], field)
                except OtModelError as exc:
                    self.ot_errors.append(f"Conduit '{name}': {exc}")
                    props[field] = None
            else:
                props.setdefault(field, None)

        if "zone_owner" in props:
            props["zone_owner"] = normalize_zone_owner(props.get("zone_owner"))

        self.conduits[key] = props
        return props

    def conduit_is_declared(self, name: Optional[str]) -> bool:
        """True when ``name`` appears in the ## Conduits section."""
        if not name:
            return False
        return str(name).lower() in self.conduits

    def add_protocol_style(self, protocol_name: str, **style_kwargs):
        """
        Adds styling information for a specific protocol.
        
        Args:
            protocol_name (str): Name of the protocol (e.g., "HTTPS", "TCP", "UDP")
            **style_kwargs: Style properties like:
                - color (str): Color for the protocol lines
                - line_style (str): Style of the line (solid, dashed, dotted, etc.)
                - width (int/float): Line width
                - arrow_style (str): Arrow style for dataflows
                - etc.
        
        Example:
            add_protocol_style("HTTPS", color="green", line_style="solid", width=2)
            add_protocol_style("HTTP", color="red", line_style="dashed", width=1)
        """
        self.protocol_styles[protocol_name] = style_kwargs
        logging.debug("Protocol style added for %s: %s", protocol_name, style_kwargs)

    def get_protocol_style(self, protocol_name: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves the style configuration for a given protocol.
        
        Args:
            protocol_name (str): Name of the protocol
            
        Returns:
            Dict[str, Any]: Style configuration dictionary or None if not found
        """
        return self.protocol_styles.get(protocol_name)

    def get_all_protocol_styles(self) -> Dict[str, Dict[str, Any]]:
        """
        Returns all protocol styles defined in the model.
        
        Returns:
            Dict[str, Dict[str, Any]]: All protocol styles
        """
        return self.protocol_styles.copy()

    def get_element_by_name(self, name: str) -> Optional[Any]:
        """Retrieves an element (Actor, Server, Boundary) by its name."""
        element = self._elements_by_name.get(name.lower())
        if element:
            return element
        # Also check boundaries
        boundary_info = self.boundaries.get(name.lower())
        if boundary_info:
            return boundary_info.get('boundary')
        return self.data_objects.get(name.lower())

    def process_threats(self) -> Dict[str, List[Tuple[Any, Any]]]:
        """Executes PyTM threat analysis, filters, and groups the results with MITRE mapping."""
        
        # --- Model Validation ---
        validator = ModelValidator(self)
        errors = validator.validate()
        for warning in getattr(validator, "warnings", None) or []:
            logging.warning(f"⚠️ Model Validation Warning: {warning}")
        if errors:
            for error in errors:
                logging.error(f"❌ Model Validation Error: {error}")
            # Stop processing if validation fails
            return {}

        # pytm >= 1.4.0's tm.process() runs _apply_forward_defaults() on every
        # non-response flow, which unconditionally overwrites Dataflow.protocol
        # with the sink element's own `.protocol` (empty by default, since
        # SecOpsTM's DSL sets protocol per-dataflow, not per-element) — silently
        # wiping out the protocol every dataflow was parsed with. Snapshot and
        # restore it so the ~15 downstream readers (diagram styling, GDAF,
        # attack chains, AI prompts, JSON export...) keep seeing the DSL value.
        original_protocols = {id(df): getattr(df, 'protocol', '') for df in self.dataflows}

        self.tm.process()

        for df in self.dataflows:
            original = original_protocols.get(id(df))
            if original and getattr(df, 'protocol', '') != original:
                df.protocol = original

        # Use tm.findings (condition-matched, per-element) rather than tm._threats
        # (raw definitions with unresolved class-tuple targets that produce nonsense entries).
        expanded_pytm_threats: List[Tuple[Any, Any]] = []
        # pytm >= 1.4's tm.process() only calls resolve() when its own command line asks
        # for --report, --json or --stale_days, so the pytm threat library (XSS, injection,
        # CSRF, ...) never produces a finding here. It is opt-in: with no controls declared it
        # puts the same 15 threats (format string, LDAP injection, 6 XSS variants...) on every
        # element, about 300 per model, and the rules cover the relevant ones.
        use_library = os.environ.get("SECOPSTM_PYTM_LIBRARY", "").lower() == "true"
        if use_library and not getattr(self.tm, 'findings', None):
            self.tm.resolve()
        findings = getattr(self.tm, 'findings', []) or []
        # pytm keeps elements at class level: keep findings on this model's own elements only.
        own_ids = {id(e) for e in self._own_pytm_elements()}
        for finding in findings:
            element = getattr(finding, 'element', None)
            if element is not None and id(element) in own_ids:
                expanded_pytm_threats.append((finding, element))
        if expanded_pytm_threats:
            logging.info(f"Loaded {len(expanded_pytm_threats)} pytm findings.")
        else:
            logging.debug("No pytm findings matched (conditions not met or model too minimal). "
                          "Custom THREAT_RULES will cover threat generation.")

        # --- Generate and add custom threats ---
        custom_threats_tuples = self._apply_custom_threats()

        # Combine pytm findings with custom threats
        self.threats_raw = expanded_pytm_threats + custom_threats_tuples

        # Actors and flows inherited from a parent model (sub-model inheritance) only
        # give context: the parent model already reports the threats on them.
        inherited_ids = self._inherited_element_ids()
        if inherited_ids:
            self.threats_raw = [
                (threat, target) for threat, target in self.threats_raw
                if id(target) not in inherited_ids
            ]

        # Normalization and grouping of threats
        self.grouped_threats = self._group_threats()

        # MITRE ATT&CK Analysis
        self._perform_mitre_analysis()

        return self.grouped_threats

    def _inherited_element_ids(self) -> set:
        """ids of the pytm objects a sub-model inherited from its parent model."""
        ids = {
            id(a['object']) for a in self.actors
            if isinstance(a, dict) and a.get('inherited_from') and a.get('object') is not None
        }
        ids.update(id(df) for df in self.dataflows if getattr(df, 'inherited_from', None))
        for info in (self.boundaries or {}).values():
            if isinstance(info, dict) and info.get('inherited_from') and info.get('boundary') is not None:
                ids.add(id(info['boundary']))
        return ids

    def _own_pytm_elements(self) -> List[Any]:
        """pytm objects declared by this model (named elements, dataflows, boundaries)."""
        out: List[Any] = list(self._elements_by_name.values()) + list(self.dataflows)
        for info in (self.boundaries or {}).values():
            if isinstance(info, dict) and info.get('boundary') is not None:
                out.append(info['boundary'])
        return out

    def _apply_custom_threats(self) -> List[Tuple[CustomThreat, Any]]:
        """
        Applies custom threats to the threat model and returns them.
        """
        
        custom_threats_list = get_custom_threats(self)
        
        generated_custom_threats = []

        for threat_dict in custom_threats_list:
            target_name = threat_dict.get('component')
            target_obj = self.get_element_by_name(target_name)
            if target_obj:
                custom_threat = CustomThreat(
                    name=threat_dict['description'],
                    description=threat_dict['description'],
                    stride_category=threat_dict['stride_category'],
                    impact=threat_dict['impact'],
                    likelihood=threat_dict['likelihood'],
                    target=target_obj,
                    capec_ids=threat_dict.get('capec_ids'),
                    attack_ids=threat_dict.get('attack_ids'),
                    mitigations=threat_dict.get('mitigations'),
                )
                
                # Calculate and store severity for custom threats
                threat_type = custom_threat.stride_category
                target_name_for_severity = getattr(target_obj, 'name', 'Unknown')
                protocol = getattr(target_obj, 'protocol', None) if isinstance(target_obj, Dataflow) else None
                classification = None
                if isinstance(target_obj, Dataflow) and hasattr(target_obj, 'data') and target_obj.data:
                    # Assuming dataflows carry a single data object for simplicity in this context
                    data_obj = next(iter(custom_threat.target.data)) # Get the first data object from the DataSet
                    if hasattr(data_obj, 'classification'):
                        classification = data_obj.classification.name # Get string representation of enum

                custom_threat.severity_info = self.severity_calculator.get_severity_info( # type: ignore
                    threat_type=threat_type,
                    target_name=target_name_for_severity,
                    protocol=protocol,
                    classification=classification,
                    impact=custom_threat.impact,
                    likelihood=custom_threat.likelihood
                )

                generated_custom_threats.append((custom_threat, target_obj))
        
        return generated_custom_threats

    # Valid STRIDE categories — threats outside this set are excluded from grouping.
    _VALID_STRIDE_CATEGORIES: frozenset = _STRIDE_CATEGORIES_CONST

    def _group_threats(self) -> Dict[str, List[Tuple[Any, Any]]]:
        """Groups threats by STRIDE category, keeping only the 6 canonical categories."""
        grouped: Dict[str, List] = defaultdict(list)

        for t in self.threats_raw:
            threat, target = t

            # Skip threats with unresolved targets
            if target is None or (isinstance(target, tuple) and any(x is None for x in target)):
                continue

            # Resolve stride_category: explicit attr → MITRE keyword classification → skip
            stride_category = getattr(threat, 'stride_category', None)
            if not stride_category or stride_category not in self._VALID_STRIDE_CATEGORIES:
                # Try description-based keyword classification (handles pytm Finding objects)
                stride_category = self.mitre_mapper.classify_pytm_threat(threat)

            if stride_category not in self._VALID_STRIDE_CATEGORIES:
                continue  # Drop threats that can't be mapped to a STRIDE category

            grouped[stride_category].append((threat, target))

        return grouped
    
    def _perform_mitre_analysis(self):
        """Performs MITRE ATT&CK analysis on all detected threats"""
        
        
        # Analyze threats using the MITRE mapper
        self.mitre_analysis_results = self.mitre_mapper.analyze_pytm_threats_list(self.threats_raw)
        
        # Create individual mappings for each threat
        for processed_threat in self.mitre_analysis_results["processed_threats"]:
            # Ensure target is a string for the key, handling tuples and None
            if processed_threat['target'] is None:
                target_str = "Unspecified"
            elif isinstance(processed_threat['target'], tuple):
                # Handle tuples (e.g., dataflow targets or single element wrapped in tuple)
                if len(processed_threat['target']) >= 2:
                    source_obj = processed_threat['target'][0]
                    dest_obj = processed_threat['target'][1]
                    source_name = getattr(source_obj, 'name', "Unspecified") if source_obj else "Unspecified"
                    dest_name = getattr(dest_obj, 'name', "Unspecified") if dest_obj else "Unspecified"
                    target_str = f"{source_name} → {dest_name}"
                elif len(processed_threat['target']) == 1:
                    # If it's a tuple with a single element, treat it as a single target
                    single_obj = processed_threat['target'][0]
                    target_str = getattr(single_obj, 'name', "Unspecified") if single_obj else "Unspecified"
                else:
                    # Empty tuple or other unexpected case
                    target_str = "Unspecified"
            else:
                # Handle single objects with a 'name' attribute
                target_str = getattr(processed_threat['target'], 'name', "Unspecified")
            threat_key = f"{processed_threat['threat_name']}_{target_str}"
            self.threat_mitre_mapping[threat_key] = {
                "stride_category": processed_threat["stride_category"],
                "mitre_tactics": processed_threat["mitre_tactics"],
                "mitre_techniques": processed_threat["mitre_techniques"],
                "severity_info": processed_threat.get("severity_info") # Add severity info to mapping
            }

    def get_statistics(self) -> Dict[str, int]:
        """Returns the model statistics"""
        return {
            "total_threats": len(self.threats_raw),
            "threat_types": len(self.grouped_threats),
            "actors": len(self.actors),
            "servers": len(self.servers),
            "dataflows": len(self.dataflows),
            "boundaries": len(self.boundaries),
            "protocol_styles": len(self.protocol_styles),
            "mitre_techniques_count": self.mitre_analysis_results.get("mitre_techniques_count", 0)
        }

    def add_severity_multiplier(self, element_name: str, multiplier: float):
        """Adds a severity multiplier for a given element."""
        self.severity_multipliers[element_name] = multiplier
        # Keep this model's own SeverityCalculator (used for custom-rule threat scoring,
        # see _apply_custom_threats) in sync — it starts empty since it has no file/content
        # to load from at construction time (ThreatModel.__init__ runs before parsing).
        self.severity_calculator.target_multipliers[element_name] = multiplier
        


    def add_custom_mitre_mapping(self, attack_name: str, tactics: List[str], techniques: List[Dict[str, str]]):
        """
        Adds a custom MITRE mapping.
        tactics: A list of MITRE ATT&CK tactic names.
        techniques: A list of dictionaries, each with 'id' and 'name' for techniques.
        """
        self.custom_mitre_mappings[attack_name] = {
            "tactics": tactics,
            "techniques": techniques
        }

    def get_all_threats_details(self) -> List[Dict[str, Any]]:
        """
        Returns a detailed list of all threats from the latest analysis results.
        """
        if not self.mitre_analysis_results:
            self.process_threats()

        # The processed_threats list already contains what we need.
        # We just need to rename some keys to match what AttackNavigatorGenerator expects.
        
        detailed_threats = []
        for threat_data in self.mitre_analysis_results.get("processed_threats", []):
            # The target can be an object or a tuple of objects. We need a string representation.
            target = threat_data.get('target')
            if target is None:
                target_str = "Unspecified"
            elif isinstance(target, tuple):
                if len(target) >= 2:
                    source_name = getattr(target[0], 'name', "Unknown")
                    dest_name = getattr(target[1], 'name', "Unknown")
                    # Explicitly cast to str() to handle pytm.varString objects
                    target_str = f"{str(source_name)} -> {str(dest_name)}"
                elif len(target) == 1:
                     # Explicitly cast to str()
                     target_str = str(getattr(target[0], 'name', "Unknown"))
                else:
                    target_str = "Unknown"
            else:
                # Explicitly cast to str()
                target_str = str(getattr(target, 'name', 'Unknown'))

            detailed_threats.append({
                "description": threat_data.get("threat_name"),
                "target": target_str,
                "stride_category": threat_data.get("stride_category"),
                "mitre_techniques": threat_data.get("mitre_techniques", []),
                "severity": threat_data.get("severity_info", {}),
            })
            
        return detailed_threats
