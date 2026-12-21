<!--
Source: Habler, Bitton, Shabtai, "Evaluating the Security of Aircraft Systems", arXiv:2209.04028,
section 4.1 (core network cabinet: Ethernet gateway, controller server and file server modules),
section 4.2 (network interface module, domain switches) and section 4.3 (wireless LAN units),
figure 5.
Level 2 of threatModel_Template/projects/air_traffic_control: the Core-Network-Cabinet node of
../model.md.
-->

# System Model: Aircraft core network cabinet

## Description
The cabinet that separates the aircraft control, airline information services and passenger
domains. The Ethernet gateway module routes passenger traffic to the airline information
services domain, the controller server module gives network management to the passenger domain
and carries fault reports to the maintenance system, the file server module loads data into
the units of every domain, and the network interface module is the only gateway into the
aircraft control domain switch.

## Context
bom_directory = BOM

## Boundaries
- **Cabinet AISD Side**: isTrusted=True
- **Cabinet ACD Side**: isTrusted=True
- **Cabinet Wireless**: isTrusted=False

## Servers
- **AISD-Switch**: type="switch", boundary="Cabinet AISD Side", machine=embedded, description="Airline information services domain switch: satellite data unit and electronic flight bag"
- **Ethernet-Gateway-Module**: type="router", boundary="Cabinet AISD Side", machine=embedded, description="Ethernet switch and router between the passenger domain and the airline information services domain"
- **Controller-Server-Module**: type="server", boundary="Cabinet AISD Side", machine=embedded, description="DHCP and DNS for the passenger domain; forwards fault reports to the maintenance system"
- **File-Server-Module**: type="file-server", boundary="Cabinet AISD Side", machine=embedded, description="Data load, file transfer and data retention for the units of all domains"
- **Terminal-Wireless-LAN-Unit**: type="router", boundary="Cabinet Wireless", machine=embedded, description="Gatelink and wireless data loader access at the airport"
- **Network-Interface-Module**: type="router", boundary="Cabinet ACD Side", machine=embedded, description="Avionics gateway: translates addresses and protocols between the AISD and the ACD"
- **ACD-Switch**: type="switch", boundary="Cabinet ACD Side", machine=embedded, description="Aircraft control domain switch towards the avionics"

## Data
- **Aircraft-Software**: classification="RESTRICTED"
- **Fault-Reports**: classification="RESTRICTED"

## Dataflows
- **EGM-to-AISD-Switch**: from="Ethernet-Gateway-Module", to="AISD-Switch", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **AISD-Switch-to-EGM**: from="AISD-Switch", to="Ethernet-Gateway-Module", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **CSM-Network-Management**: from="Controller-Server-Module", to="Ethernet-Gateway-Module", protocol="DHCP", is_encrypted=False, is_authenticated=False
- **Fault-Reporting**: from="AISD-Switch", to="Controller-Server-Module", protocol="Ethernet", data="Fault-Reports", is_encrypted=False, is_authenticated=False
- **CSM-to-ACD**: from="Controller-Server-Module", to="ACD-Switch", protocol="ARINC-664", data="Fault-Reports", is_encrypted=False, is_authenticated=False
- **Wireless-Data-Load**: from="Terminal-Wireless-LAN-Unit", to="File-Server-Module", protocol="Ethernet", data="Aircraft-Software", is_encrypted=True, is_authenticated=True
- **FSM-Data-Load**: from="File-Server-Module", to="ACD-Switch", protocol="ARINC-664", data="Aircraft-Software", is_encrypted=False, is_authenticated=False
- **AISD-to-NIM**: from="AISD-Switch", to="Network-Interface-Module", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **NIM-to-ACD**: from="Network-Interface-Module", to="ACD-Switch", protocol="ARINC-664", is_encrypted=False, is_authenticated=False

## Protocol Styles
- **ARINC-664**: color=navy, line_style=solid
- **Ethernet**: color=steelblue, line_style=solid
