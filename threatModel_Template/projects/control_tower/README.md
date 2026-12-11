# Control tower and remote tower, three levels

An aerodrome whose air traffic services are given from a conventional control tower, with a
SESAR single remote tower centre that can take over the same aerodrome. The two towers share the
VHF radio site, the approach surveillance, the weather station and the airfield ground lighting,
and the tower hands flight data to the remote tower when it takes over.

```
main.md                          level 0: aerodrome, radio site, sensors, lighting, approach centre, AMHS, AODB, vendor
├── tower/model.md               level 1: tower cab (TWR, GND, clearance delivery, supervisor, AGL panel), SMR, MLAT
│   └── equipment_room/model.md  level 2: firewall, VCS, ED-137 radio gateway, A-SMGCS, flight data, ATIS, AGL server, time, DC, vendor VPN
└── remote_tower/model.md        level 1: SESAR RTC unit (controller position, OTW display, visualisation, CTU, WAN link)
    └── local_unit/model.md      level 2: SESAR local unit (cameras, PTZ, VTU, converters, radio gateway, contingency VCS)
```

Feared events and attackers (GDAF objectives) are in `context/control_tower_context.yaml`.

```bash
secopstm --project threatModel_Template/projects/control_tower --attack-flow           # with the LLM
secopstm --project threatModel_Template/projects/control_tower --attack-flow --no-ai   # rules only
```

## Sources

| Part | Source | Published threats |
|---|---|---|
| `remote_tower/`, `remote_tower/local_unit/` | SESAR JU, *Remote and Virtual Tower Security Risk Assessment*, project 16.06.02, ed. 00.00.02, EUROCONTROL SESAR Security Team ([PDF](https://sesarju.eu/sites/default/files/documents/solution/Sol71%203c_Single_Remote_Tower_Security_Assessment_Report.pdf)) | Yes: 22 threats assessed, controls per supporting asset |
| `tower/`, `tower/equipment_room/` | ICAO Doc 9830 (A-SMGCS), EUROCAE ED-137 (VoIP ATM), EUROCONTROL Airport CDM Implementation Manual | No published threat list |
| Air-ground links in `main.md` | Strohmeier et al., *On Perception and Reality in Wireless Air Traffic Communication Security*, arXiv:1602.08777 | Attacks on VHF voice, Mode S, ADS-B |

The remote tower keeps the names of the report's supporting assets. The report lists assets,
threats and controls but no dataflows and no threat-by-asset matrix, so the flows follow its text
(connection model 2: all data is routed from the source over the WAN). Its runway lighting asset
(SA7.1) is the `Airfield-Lighting-System` of `main.md`, shared with the tower.

The conventional tower has no published ground truth: it is the "unknown" model, analysed with the
same rules as the documented one.

## Comparison with the SESAR threat list (rules only)

Threats found by `--no-ai` on the remote tower sub-tree (`remote_tower`, `remote_tower/local_unit`
and its links in `main.md`). Pinned by `tests/test_control_tower_project.py`.

| SESAR threat | Found | What SecOpsTM reports |
|---|---|---|
| Abuse of rights (CoF1) | Yes | Privilege abuse by RTC Technician, Local Technician, Airport Personnel ROT |
| Forging of rights (CoF2) | Yes | Identity spoofing of the technicians with a stolen account |
| Hackers / Social engineering (INFF6) | Yes | Phishing of the technicians and controllers |
| Data from untrustworthy sources (CoI7) | Yes | Forged ASTERIX into the central tracking unit and the data concentrator; spoofed Modbus status |
| Data Manipulation (INFF9) | Yes | Man in the middle on video, PTZ commands and WAN flows (chained tampering) |
| Denial of Service Attack (INF19) | Yes | ASTERIX flood of the CTU, Modbus blocked, firmware overwrite through the monitoring proxy |
| Network/VPN Separation Corruption (INFF10) | Yes | VLAN hopping on the aerodrome equipment network and the local network |
| Radio Spoofing (INFF12) | Yes | Forged or replayed VHF and ADS-B messages |
| Tampering with software (CoI9) | Yes | Unpatched software exploited on cameras, PTZ, VTU, WAN; malicious firmware on the protocol converters |
| Viruses Malware Trojans (INFF8) | Yes | Exploitation of the lighting and PTZ (the report's two malware controls); ransomware on the recording |
| Denial of actions (CoF3) | Partly | Erased command traces on the supervision tool and the monitoring proxy only |
| Interception of compromising interference signals (CoI1) | Partly | Interception of cleartext flows, not of emanations |
| Electromagnetic radiation (Rad1) | Partly | Jamming of the radio links, not interference on the aerodrome network (report section 6.2) |
| Tampering with hardware (CoI8) | Partly | Firmware only |
| Blockade of Facilities (PHY2), Breach of personnel availability (CoF4), Electromagnetic pulses (Rad3), Failure of telecommunication equipment (LoES3), Failure of Third Party Service Provision (PRO2), Indirect Disruptive Events (PHY3), Theft/Fraud and Criminal Damage (PHY4), Thermal radiation (Rad2) | No | Physical, environmental and supplier failures are outside the rule engine |

Rules only: **10 of 22 found, 4 partly, 8 missed**. The 12 cyber threats are all found, 2 of them
partly; the misses are the physical and environmental ones. The report's development-phase items
not found: laser interference on the cameras and the binocular view, electromagnetic interference
on the aerodrome network, and drones over the camera mast (report section 6.3).

Rule-engine weaknesses seen on this model: "unpatched software" on a telephone landline and on the
GNSS satellites, stolen-account spoofing of the pilot, and no camera-specific threats (blinding,
replayed video) beyond man in the middle. The LLM run is expected to cover part of these.

## With the LLM (NVIDIA NIM, Nemotron)

Seven runs on the same model, on 2026-12-11, each with the system review improved. The 379 rule
threats never change. SESAR scores are found / partly / missed, out of 22. Claude judged them from
the threat texts, and no expert has reviewed them yet.

| Run | Change | Time | LLM calls | AI threats | SESAR |
|---|---|---|---|---|---|
| Rules only | - | 10 s | 0 | 0 | 10 / 4 / 8 |
| 1 | Baseline: 3 threats per model | 12 min 23 | 60 | 15 | 10 / 4 / 8 |
| 2 | No review of the empty global model, ATT&CK IDs given with a name | 9 min 32 | 59 | 15 | 10 / 4 / 8 |
| 3 | `.000` IDs; 5 threats per model | 12 min 11 | 59 | 20 | 10 / 4 / 8 |
| 4 | 8 proposals, flaws given by the reviewer | 13 min 24 | 61 | 19 | 10 / 4 / 8 |
| 5 | Wider question always asked | 21 min 45 | 69 | 26 | 11 / 3 / 8 |
| 6 | Wider question in its own prompt | 21 min 58 | 69 (1 failed) | 29 | 11 / 6 / 5 |
| 7 | 4 places for the wider question, no technique for a failure | 19 min 33 | 74 | 39 | 14 / 6 / 2 |

Run 7 adds telecom failure (a fibre cut between the aerodrome and the remote tower centre),
supplier failure (the sole vendor of the data concentrator stops), theft (voice recording tapes
lost in transport) and hardware tampering (lighting regulators rewired in their field vaults).
Blockade of facilities and personnel availability are still missed, and so are laser and drones.

There is one run per row, so part of each difference is chance. The wider question was designed
after reading the SESAR threats the rules miss, so the last scores do not validate it on their own.
It needs a test on another model.
