<!--
Sources:
- Park et al., "Towards automated threat modeling for space systems via SPARTA matrix",
  SpaceSec 2026 (NDSS), section VI.B and Table II,
  https://www.ndss-symposium.org/wp-content/uploads/spacesec26-67.pdf
- B. Brawner, "Hunting for Spacecraft Zero Days using Digital Twins", DEF CON 30 (2022)
- Ground truth: tooling/eval/fixtures/spacesec26/defcon30_memory/ground_truth.yaml
-->

# System Model: Spacecraft memory manipulation by command packet (DEF CON 30)

## Description
Generic spacecraft model for the DEF CON 30 demonstration "Hunting for Spacecraft Zero Days
using Digital Twins" (Brawner), as summarised by Park et al., SpaceSec 2026, section VI.B: an
operator with access to the mission ground system sends one command packet, over an
authenticated and encrypted uplink, that overwrites critical memory of the flight software
running on VxWorks and crashes the kernel. Built from that description only.

Its expected techniques are in tooling/eval/fixtures/spacesec26 (`python -m tooling.eval.spacesec_benchmark`).

## Context
gdaf_context = context/defcon30_context.yaml

## Boundaries
- **Internet**: isTrusted=False, traversal_difficulty=low
- **Mission Ground Network**: isTrusted=True, traversal_difficulty=medium
- **Space Segment**: isTrusted=False, traversal_difficulty=high

## Actors
- **Remote Attacker**: boundary="Internet", authenticity=none, isTrusted=False
- **Mission Operator**: boundary="Mission Ground Network", authenticity=credentials, isTrusted=True
- **Mission Data User**: boundary="Internet", authenticity=credentials, isTrusted=False

## Servers
- **Mission-Portal**: type="web-server", boundary="Mission Ground Network", internet_facing=True, credentials_stored=True
- **Command-Module**: type="server", boundary="Mission Ground Network", credentials_stored=True
- **Ground-Station**: type="ground-station", boundary="Mission Ground Network"
- **Spacecraft-Communication-Module**: type="ttc-link", boundary="Space Segment"
- **Spacecraft-CDH-VxWorks**: type="onboard-computer", boundary="Space Segment"

## Dataflows
- **Attacker-to-Portal**: from="Remote Attacker", to="Mission-Portal", protocol="HTTPS", is_encrypted=True, is_authenticated=False
- **User-to-Portal**: from="Mission Data User", to="Mission-Portal", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Operator-to-Command**: from="Mission Operator", to="Command-Module", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Portal-to-Command**: from="Mission-Portal", to="Command-Module", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Command-to-Ground-Station**: from="Command-Module", to="Ground-Station", protocol="TCP", is_encrypted=True, is_authenticated=True
- **Uplink**: from="Ground-Station", to="Spacecraft-Communication-Module", protocol="CCSDS", is_encrypted=True, is_authenticated=True
- **Downlink**: from="Spacecraft-Communication-Module", to="Ground-Station", protocol="CCSDS", is_encrypted=True, is_authenticated=True
- **Internal-Bus**: from="Spacecraft-Communication-Module", to="Spacecraft-CDH-VxWorks", protocol="MIL-STD-1553", is_encrypted=False, is_authenticated=False

## Data
- **Telecommands**: classification="SENSITIVE"
- **Flight-Software-Memory**: classification="SENSITIVE"
