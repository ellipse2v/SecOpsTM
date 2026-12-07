# D3FEND notice

`d3fend_attack_mapping.json` is derived from MITRE D3FEND (https://d3fend.mitre.org),
through the D3FEND enumeration bundled by the MITRE Center for Threat-Informed Defense
Attack Flow Builder v4 (`src/attack_flow_builder/src/assets/configuration/AttackFlowTemplates/MitreDefend.ts`,
https://github.com/center-for-threat-informed-defense/attack-flow, Apache License 2.0),
downloaded on 2026-12-07 and reduced with `tooling/build_d3fend_attack_mapping.py`
(countermeasure names and the ATT&CK technique links only). The D3FEND tactic of 27
countermeasures missing from `d3fend.csv` is inferred from their name.

D3FEND is © The MITRE Corporation, released under the MIT License.
MITRE D3FEND™ and MITRE ATT&CK® are trademarks of The MITRE Corporation.
