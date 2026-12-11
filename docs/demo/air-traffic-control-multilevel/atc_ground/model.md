<!--
Source: Habler, Bitton, Shabtai, "Evaluating the Security of Aircraft Systems", arXiv:2209.04028,
section 3.1.1 (SSR, ADS-B, multilateration) and section 5 (CPDLC).
Level 1 of threatModel_Template/projects/air_traffic_control: the ATC-Ground-Segment node of main.md.
The paper does not describe the inside of the ATC centre, so it stays one node.
-->

# System Model: ATC ground segment

## Description
Ground surveillance and controller communications: secondary radar, ADS-B ground station
and multilateration sensors feed the ATC centre in ASTERIX; the ATC centre sends clearances
to aircraft through the CPDLC ground system.

## Context
bom_directory = BOM

## Boundaries
- **Surveillance Sites**: isTrusted=True
- **ATC Centre Network**: isTrusted=True

## Servers
- **SSR-Radar**: type="radar", boundary="Surveillance Sites", machine=physical, description="Secondary surveillance radar, interrogates aircraft transponders"
- **ADS-B-Ground-Station**: type="ground-station", boundary="Surveillance Sites", machine=physical, description="Receives ADS-B reports, broadcasts TIS-B and FIS-B"
- **MLAT-Sensors**: type="sensor", boundary="Surveillance Sites", machine=embedded, description="Fixed receivers that locate a transmitter by time difference of arrival"
- **ATC-Centre**: type="server", boundary="ATC Centre Network", machine=physical, description="Air traffic control centre: fuses surveillance data and displays the air picture to controllers"
- **CPDLC-Ground-System**: type="server", boundary="ATC Centre Network", machine=physical, description="Controller-pilot data link communications, ground end"

## Data
- **Surveillance-Reports**: classification="PUBLIC"
- **Clearances**: classification="RESTRICTED"

## Dataflows
- **SSR-to-ATC**: from="SSR-Radar", to="ATC-Centre", protocol="ASTERIX", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **ADS-B-to-ATC**: from="ADS-B-Ground-Station", to="ATC-Centre", protocol="ASTERIX", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **MLAT-to-ATC**: from="MLAT-Sensors", to="ATC-Centre", protocol="ASTERIX", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **ATC-to-CPDLC**: from="ATC-Centre", to="CPDLC-Ground-System", protocol="TCP", data="Clearances", is_encrypted=False, is_authenticated=True

## Protocol Styles
- **ASTERIX**: color=slateblue, line_style=solid
- **TCP**: color=steelblue, line_style=solid
