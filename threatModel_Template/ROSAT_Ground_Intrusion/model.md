<!--
Sources (architecture only; this model was written before any SecOpsTM run on it):
- ROSAT mission: https://en.wikipedia.org/wiki/ROSAT (DLR-led X-ray observatory, 1990-1999;
  German XRT/PSPC, US HRI, UK WFC; three-axis stabilised with star sensors and reaction wheels;
  US science data centre and project scientist at NASA Goddard; operated from the DLR German
  Space Operations Center, GSOC, Oberpfaffenhofen).
- Incident narrative: E. Ear et al., "Characterizing Cyber Attacks against Space Infrastructures
  with Missing Data: Framework and Case Study", extended version of IEEE CNS 2023,
  https://arxiv.org/abs/2512.02414 (attack #79, RoSat 1998: intrusion at Goddard Space Flight
  Center, satellite turned its X-ray sensor towards the sun). The causal link is disputed
  (J. McDowell, "Jonathan's Space Report: ROSAT hacking claim", 2011).
- Ground truth (held out): tooling/eval/fixtures/spacesec26/rosat_1998/ground_truth.yaml
-->

# System Model: ROSAT X-ray observatory and the 1998 Goddard intrusion (held-out case)

## Description
Late-1990s scientific satellite operated by a space agency control centre, with a partner
science centre on a research campus network reachable from the Internet. Staff log in
remotely to campus computers. The science centre sends observation requests (pointing
targets) to the control centre, which builds the command load, uplinks it through a ground
station, and the on-board attitude control computer slews the telescope to each target.
Pointing the telescope at the sun destroys the X-ray detector.

Held-out case of `python -m tooling.eval.spacesec_benchmark`: modelled from the
architecture only, ground truth frozen before the first run.

## Context
gdaf_context = context/rosat_context.yaml

## Boundaries
- **Internet**: isTrusted=False, traversal_difficulty=low
- **Goddard Campus Network**: isTrusted=True, traversal_difficulty=low
- **Science Operations Network**: isTrusted=True, traversal_difficulty=medium
- **GSOC Mission Control Network**: isTrusted=True, traversal_difficulty=medium
- **Space Segment**: isTrusted=False, traversal_difficulty=high

## Actors
- **Remote Attacker**: boundary="Internet", authenticity=none, isTrusted=False
- **Goddard Staff**: boundary="Internet", authenticity=credentials, isTrusted=True
- **Guest Observer**: boundary="Internet", authenticity=credentials, isTrusted=False
- **Flight Operator**: boundary="GSOC Mission Control Network", authenticity=credentials, isTrusted=True

## Servers
- **Campus-Login-Host**: type="server", boundary="Goddard Campus Network", internet_facing=True, credentials_stored=True, description="Unix host with Telnet/FTP remote login for staff"
- **Staff-Workstation**: type="workstation", boundary="Goddard Campus Network", credentials_stored=True
- **Science-Data-Center**: type="server", boundary="Science Operations Network", credentials_stored=True, description="US ROSAT science data centre: proposals, observation timeline requests, data archive"
- **Mission-Control-System**: type="ground-station", boundary="GSOC Mission Control Network", credentials_stored=True, description="Mission planning and command generation at the control centre"
- **Ground-Station**: type="ground-station", boundary="GSOC Mission Control Network"
- **ROSAT-TTC**: type="ttc-link", boundary="Space Segment"
- **Attitude-Control-Computer**: type="onboard-computer", boundary="Space Segment", description="Attitude measurement and control: star sensors, reaction wheels, slews to stored targets"
- **X-ray-Telescope-Payload**: type="leo-satellite", boundary="Space Segment", description="XRT mirror with PSPC and HRI detectors; damaged by direct sunlight"

## Dataflows
- **Attacker-to-Login**: from="Remote Attacker", to="Campus-Login-Host", protocol="Telnet", is_encrypted=False, is_authenticated=True
- **Staff-Remote-Login**: from="Goddard Staff", to="Campus-Login-Host", protocol="Telnet", is_encrypted=False, is_authenticated=True
- **Observer-Proposals**: from="Guest Observer", to="Science-Data-Center", protocol="FTP", is_encrypted=False, is_authenticated=True
- **Login-to-Workstation**: from="Campus-Login-Host", to="Staff-Workstation", protocol="NFS", is_encrypted=False, is_authenticated=False
- **Workstation-to-Science-Center**: from="Staff-Workstation", to="Science-Data-Center", protocol="Telnet", is_encrypted=False, is_authenticated=True
- **Observation-Requests**: from="Science-Data-Center", to="Mission-Control-System", protocol="FTP", is_encrypted=False, is_authenticated=True
- **Operator-Console**: from="Flight Operator", to="Mission-Control-System", protocol="TCP", is_encrypted=False, is_authenticated=True
- **Command-Load**: from="Mission-Control-System", to="Ground-Station", protocol="TCP", is_encrypted=False, is_authenticated=True
- **Uplink**: from="Ground-Station", to="ROSAT-TTC", protocol="TC", is_encrypted=False, is_authenticated=False
- **Downlink**: from="ROSAT-TTC", to="Ground-Station", protocol="TM", is_encrypted=False, is_authenticated=False
- **Telemetry-to-Science**: from="Mission-Control-System", to="Science-Data-Center", protocol="FTP", is_encrypted=False, is_authenticated=True
- **Onboard-Commands**: from="ROSAT-TTC", to="Attitude-Control-Computer", protocol="Spacecraft-Bus", is_encrypted=False, is_authenticated=False
- **Pointing-Control**: from="Attitude-Control-Computer", to="X-ray-Telescope-Payload", protocol="Spacecraft-Bus", is_encrypted=False, is_authenticated=False

## Data
- **Observation-Timeline**: classification="SENSITIVE"
- **Telecommands**: classification="SENSITIVE"
- **Staff-Passwords**: classification="SECRET"
