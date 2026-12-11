<!--
Source: Habler, Bitton, Shabtai, "Evaluating the Security of Aircraft Systems", arXiv:2209.04028,
section 3 (aircraft domains, figures 2 to 4) and section 4.1 (core network cabinet, figure 5).
Level 1 of threatModel_Template/projects/air_traffic_control: the Aircraft node of main.md.
The core network cabinet is detailed in ./core_network/model.md (level 2).
-->

# System Model: E-enabled aircraft

## Description
Networked systems of an e-enabled aircraft, split into the aircraft control domain
(surveillance, navigation, flight management and datalink avionics), the airline information
services domain (satellite data unit, electronic flight bag) and the passenger information and
entertainment services domain. The core network cabinet separates the three domains.

## Context
bom_directory = BOM

## Boundaries
- **Aircraft Control Domain**: isTrusted=True
- **Airline Information Services Domain**: isTrusted=True
- **Passenger Information and Entertainment Services Domain**: isTrusted=False

## Actors
- **Pilot**: boundary="Aircraft Control Domain", isTrusted=True

## Servers
- **Mode-S-Transponder**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Answers radar and TCAS interrogations and broadcasts ADS-B Out"
- **TCAS**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Traffic collision avoidance system, issues resolution advisories"
- **Navigation-Receivers**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="GNSS, ILS, VOR and DME receivers"
- **Communication-Management-Unit**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Onboard ACARS and CPDLC router"
- **Flight-Management-System**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Flight plan, navigation database and guidance"
- **Engine-Alerting-System**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="EICAS or ECAM: displays engine parameters and faults to the crew"
- **SATCOM-Data-Unit**: type="avionics", boundary="Airline Information Services Domain", machine=embedded, description="Satellite data unit and antennas, shared by crew and passenger services"
- **Core-Network-Cabinet**: submodel=./core_network/model.md, type="router", boundary="Airline Information Services Domain", machine=embedded, description="Ethernet gateway, controller server and file server modules that separate the domains"
- **Electronic-Flight-Bag**: type="tablet", boundary="Airline Information Services Domain", machine=physical, description="Manuals, technical logs, take-off data and flight planning applications; Wi-Fi, Bluetooth and cellular"
- **In-Flight-Entertainment**: type="server", boundary="Passenger Information and Entertainment Services Domain", machine=physical, description="Seat displays, cabin panel, passenger Wi-Fi and payment"

## Data
- **Flight-Plans**: classification="RESTRICTED"
- **Passenger-Data**: classification="SECRET"

## Dataflows
- **Navigation-to-FMS**: from="Navigation-Receivers", to="Flight-Management-System", protocol="ARINC-429", is_encrypted=False, is_authenticated=False
- **CMU-to-FMS**: from="Communication-Management-Unit", to="Flight-Management-System", protocol="ARINC-429", data="Flight-Plans", is_encrypted=False, is_authenticated=False
- **Pilot-to-FMS**: from="Pilot", to="Flight-Management-System", protocol="local", is_encrypted=False, is_authenticated=False
- **Engine-Status-Display**: from="Engine-Alerting-System", to="Pilot", protocol="local", is_encrypted=False, is_authenticated=False
- **SATCOM-to-Cabinet**: from="SATCOM-Data-Unit", to="Core-Network-Cabinet", to_component="AISD-Switch", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **Cabinet-to-Avionics**: from="Core-Network-Cabinet", to="Communication-Management-Unit", from_component="ACD-Switch", protocol="ARINC-664", is_encrypted=False, is_authenticated=False
- **Cabinet-to-IFE**: from="Core-Network-Cabinet", to="In-Flight-Entertainment", from_component="Ethernet-Gateway-Module", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **IFE-to-Cabinet**: from="In-Flight-Entertainment", to="Core-Network-Cabinet", to_component="Ethernet-Gateway-Module", protocol="Ethernet", data="Passenger-Data", is_encrypted=False, is_authenticated=False, description="Passenger Internet traffic towards the satellite link, through the Ethernet gateway module"
- **EFB-to-Cabinet**: from="Electronic-Flight-Bag", to="Core-Network-Cabinet", to_component="AISD-Switch", protocol="WiFi", data="Flight-Plans", is_encrypted=True, is_authenticated=True
- **Pilot-to-EFB**: from="Pilot", to="Electronic-Flight-Bag", protocol="local", is_encrypted=False, is_authenticated=True

## Protocol Styles
- **Ethernet**: color=steelblue, line_style=solid
- **WiFi**: color=darkorange, line_style=dotted
