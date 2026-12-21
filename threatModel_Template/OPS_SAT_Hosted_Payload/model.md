<!--
Sources (architecture only; this model was written before any SecOpsTM run on it):
- OPS-SAT mission: https://en.wikipedia.org/wiki/OPS-SAT (ESA 3U CubeSat, 2019-2024, built by
  TU Graz; experimental processing platform with a dual-core ARM Cortex-A9 and FPGA running
  Linux; experiments are NanoSat MO Framework (NMF, Java) apps that can be installed, started
  and stopped in orbit; payloads: camera, SDR, GPS, fine ADCS, optical receiver; operated from
  ESA ESOC, first mission commanded with EGS-CC).
- Incident: B. Bailey and B. Roeher (The Aerospace Corporation), "Hacking an On-Orbit
  Satellite: An Analysis of the CYSAT 2023 Demo", Aerospace TechBlog,
  https://medium.com/the-aerospace-corporation/hacking-an-on-orbit-satellite-an-analysis-of-the-cysat-2023-demo-ae241e5b8ee5
  (Thales red team, CYSAT'23 Paris, April 2023). Architecture facts used here: experiments
  uploaded by experimenters after code review on ground, apps run on Linux, the spacecraft
  bus is CAN.
- Ground truth (held out): tooling/eval/fixtures/spacesec26/opssat_cysat2023/ground_truth.yaml
-->

# System Model: OPS-SAT experimental satellite with uploaded experimenter apps (held-out case)

## Description
Experimental CubeSat that lets external experimenters run their own software in orbit. An
experimenter submits an app through an Internet-facing portal. The flight control team
validates it on ground, then the mission control system uplinks it through a ground station.
The app runs on the experimental processor (Linux, Java app framework), which talks over a
CAN bus to the platform on-board computer and drives the camera. Images are downlinked to
the ground and delivered to the experimenter.

Held-out case of `python -m tooling.eval.spacesec_benchmark`: modelled from the
architecture only, ground truth frozen before the first run.

## Context
gdaf_context = context/opssat_context.yaml

## Boundaries
- **Internet**: isTrusted=False, traversal_difficulty=low
- **ESOC Ground Network**: isTrusted=True, traversal_difficulty=medium
- **Space Segment**: isTrusted=False, traversal_difficulty=high

## Actors
- **Remote Attacker**: boundary="Internet", authenticity=none, isTrusted=False
- **Experimenter**: boundary="Internet", authenticity=credentials, isTrusted=False
- **Flight Control Team**: boundary="ESOC Ground Network", authenticity=credentials, isTrusted=True

## Servers
- **Experimenter-Portal**: type="web-server", boundary="ESOC Ground Network", internet_facing=True, credentials_stored=True, description="Submission of experiment apps and download of experiment data"
- **Experiment-Validation**: type="server", boundary="ESOC Ground Network", description="Ground review, scanning and simulator test of experiment apps before upload"
- **Mission-Control-System**: type="ground-station", boundary="ESOC Ground Network", credentials_stored=True, description="EGS-CC mission control: telecommand and software upload"
- **Ground-Station**: type="ground-station", boundary="ESOC Ground Network"
- **OPS-SAT-TTC**: type="ttc-link", boundary="Space Segment"
- **Platform-OBC**: type="onboard-computer", boundary="Space Segment", description="Platform on-board computer: housekeeping, ADCS, power"
- **Experimental-Processor**: type="onboard-computer", boundary="Space Segment", description="ARM Cortex-A9 + FPGA, Linux, NanoSat MO Framework Java apps from experimenters"
- **Camera-Payload**: type="leo-satellite", boundary="Space Segment", description="Optical camera; images stored and downlinked"

## Dataflows
- **Attacker-to-Portal**: from="Remote Attacker", to="Experimenter-Portal", protocol="HTTPS", is_encrypted=True, is_authenticated=False
- **Experimenter-Upload**: from="Experimenter", to="Experimenter-Portal", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Portal-to-Validation**: from="Experimenter-Portal", to="Experiment-Validation", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Validated-App**: from="Experiment-Validation", to="Mission-Control-System", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Operator-Console**: from="Flight Control Team", to="Mission-Control-System", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Command-and-Upload**: from="Mission-Control-System", to="Ground-Station", protocol="TCP", is_encrypted=True, is_authenticated=True
- **Uplink**: from="Ground-Station", to="OPS-SAT-TTC", protocol="CCSDS", is_encrypted=True, is_authenticated=True
- **Downlink**: from="OPS-SAT-TTC", to="Ground-Station", protocol="CCSDS", is_encrypted=False, is_authenticated=False
- **TTC-to-OBC**: from="OPS-SAT-TTC", to="Platform-OBC", protocol="CAN", is_encrypted=False, is_authenticated=False
- **OBC-to-Processor**: from="Platform-OBC", to="Experimental-Processor", protocol="CAN", is_encrypted=False, is_authenticated=False
- **Processor-to-OBC**: from="Experimental-Processor", to="Platform-OBC", protocol="CAN", is_encrypted=False, is_authenticated=False
- **Camera-Images**: from="Camera-Payload", to="Experimental-Processor", protocol="SPI", is_encrypted=False, is_authenticated=False
- **Image-Downlink**: from="Experimental-Processor", to="OPS-SAT-TTC", protocol="CAN", is_encrypted=False, is_authenticated=False
- **Data-to-Portal**: from="Ground-Station", to="Experimenter-Portal", protocol="HTTPS", is_encrypted=True, is_authenticated=True

## Data
- **Experiment-App**: classification="SENSITIVE"
- **Payload-Images**: classification="SENSITIVE"
- **Telecommands**: classification="SENSITIVE"
