<!--
Sources:
- Park et al., "Towards automated threat modeling for space systems via SPARTA matrix",
  SpaceSec 2026 (NDSS), section VI.A (KA-SAT architecture), Tables I and IV,
  https://www.ndss-symposium.org/wp-content/uploads/spacesec26-67.pdf
- Viasat, "KA-SAT Network cyber attack overview" (30 March 2022),
  https://news.viasat.com/blog/corporate/ka-sat-network-cyber-attack-overview
- Ground truth: tooling/eval/fixtures/spacesec26/viasat_kasat/ground_truth.yaml
-->

# System Model: KA-SAT network (Viasat incident, 24 February 2022)

## Description
Generic reconstruction of the KA-SAT architecture described in Park et al., "Towards
automated threat modeling for space systems via SPARTA matrix" (SpaceSec 2026, section VI.A):
a ground segment (network management, command, transmission and reception modules) reached by
operators through a remote-access VPN, a GEO space segment (communication and C&DH modules) and
a user segment of SurfBeam2 modems that receive firmware and configuration from the ground.
Built only from that description and public incident reports, without the incident's
techniques, so that it can be used as a benchmark.

Its expected techniques are in tooling/eval/fixtures/spacesec26 (`python -m tooling.eval.spacesec_benchmark`).

## Context
gdaf_context = context/kasat_context.yaml

## Boundaries
- **Internet**: isTrusted=False, traversal_difficulty=low
- **Ground Management Network**: isTrusted=True, traversal_difficulty=medium
- **Ground Segment**: isTrusted=True, traversal_difficulty=medium
- **Space Segment**: isTrusted=False, traversal_difficulty=high
- **User Segment**: isTrusted=False, traversal_difficulty=medium

## Actors
- **Remote Attacker**: boundary="Internet", authenticity=none, isTrusted=False
- **Network Operator**: boundary="Internet", authenticity=credentials, isTrusted=True

## Servers
- **Remote-Access-VPN**: type="vpn-gateway", boundary="Ground Management Network", internet_facing=True, credentials_stored=True
- **Network-Management-Server**: type="management-server", boundary="Ground Management Network", credentials_stored=True
- **Command-Module**: type="server", boundary="Ground Segment", credentials_stored=True
- **Ground-Gateway**: type="ground-station", boundary="Ground Segment"
- **KA-SAT-Communication-Module**: type="leo-satellite", boundary="Space Segment"
- **KA-SAT-CDH-Module**: type="onboard-computer", boundary="Space Segment"
- **SurfBeam2-Modem**: type="iot-gateway", boundary="User Segment"

## Dataflows
- **Attacker-to-VPN**: from="Remote Attacker", to="Remote-Access-VPN", protocol="HTTPS", is_encrypted=True, is_authenticated=False
- **Operator-to-VPN**: from="Network Operator", to="Remote-Access-VPN", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **VPN-to-NMS**: from="Remote-Access-VPN", to="Network-Management-Server", protocol="SSH", is_encrypted=True, is_authenticated=True
- **NMS-to-Command**: from="Network-Management-Server", to="Command-Module", protocol="TCP", is_encrypted=False, is_authenticated=True
- **Command-to-Gateway**: from="Command-Module", to="Ground-Gateway", protocol="TCP", is_encrypted=False, is_authenticated=True
- **NMS-to-Gateway**: from="Network-Management-Server", to="Ground-Gateway", protocol="TCP", is_encrypted=False, is_authenticated=True
- **Gateway-Uplink**: from="Ground-Gateway", to="KA-SAT-Communication-Module", protocol="RF", is_encrypted=False, is_authenticated=False
- **Sat-Internal-Bus**: from="KA-SAT-Communication-Module", to="KA-SAT-CDH-Module", protocol="SpaceWire", is_encrypted=False, is_authenticated=False
- **Sat-Downlink-to-Modem**: from="KA-SAT-Communication-Module", to="SurfBeam2-Modem", protocol="RF", is_encrypted=False, is_authenticated=False
- **Modem-Management**: from="Network-Management-Server", to="SurfBeam2-Modem", protocol="TCP", is_encrypted=False, is_authenticated=True

## Data
- **Modem-Firmware-and-Configuration**: classification="SENSITIVE"
- **Telecommands**: classification="SENSITIVE"
