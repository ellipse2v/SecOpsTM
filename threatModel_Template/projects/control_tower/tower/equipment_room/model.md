<!--
Sources: EUROCAE ED-137 (VCS, radio gateway, voice recorder over IP), ICAO Doc 9830 (A-SMGCS
surveillance data server), EUROCONTROL Airport CDM Implementation Manual (A-CDM interface, DMAN).
See ../../main.md.
Level 2 of threatModel_Template/projects/control_tower: the Equipment-Room node of ../model.md.
Not reproduced from one published model.
-->

# System Model: Tower equipment room

## Description
Servers and network of the control tower. A firewall separates the operational LAN from the
outside links (approach centre, AMHS, airport operator, vendor VPN). The VCS core switch connects
the controller positions to the radio gateway (ED-137 radio over IP) and records every call.
The A-SMGCS server fuses surface and approach surveillance. The flight data server keeps the
electronic strips and exchanges flight data with the approach centre. The ATIS server builds the
broadcast from the weather station. The AGL control server drives the airfield lighting regulators.
A GNSS time server gives time to every system. The vendor reaches the systems through a remote
maintenance gateway.

## Context
bom_directory = BOM

## Boundaries
- **Operational LAN**: isTrusted=True
- **Technical LAN**: isTrusted=True
- **External Interfaces DMZ**: isTrusted=False

## Servers
- **Tower-Firewall**: type="firewall", boundary="External Interfaces DMZ", machine=physical, description="Separates the operational LAN from approach centre, AMHS, AODB and vendor links"
- **Ops-Core-Switch**: type="switch", boundary="Operational LAN", machine=physical, availability="critical", description="Redundant core switch of the operational LAN"
- **VCS-Core-Switch**: type="voice-switch", boundary="Operational LAN", machine=physical, integrity="critical", availability="critical", description="Voice communication system: radio and telephone switching for the controller positions"
- **Radio-Gateway**: type="radio-transceiver", boundary="Operational LAN", machine=embedded, integrity="critical", availability="critical", description="ED-137 radio gateway towards the VHF radio site: push-to-talk, squelch, frequency selection"
- **Voice-Recorder**: type="backup", boundary="Operational LAN", machine=physical, confidentiality="high", description="Legal recording of radio and telephone voice"
- **A-SMGCS-Server**: type="server", boundary="Operational LAN", machine=physical, integrity="critical", availability="critical", description="Surveillance data fusion of SMR, MLAT, SSR and ADS-B; runway incursion alerts"
- **Flight-Data-Server**: type="database", boundary="Operational LAN", machine=physical, integrity="critical", description="Electronic flight strips, departure clearances, OLDI and AMHS flight plans"
- **ATIS-Server**: type="server", boundary="Operational LAN", machine=physical, integrity="high", description="Builds the ATIS voice broadcast and D-ATIS from weather and runway in use"
- **AGL-Control-Server**: type="scada", boundary="Technical LAN", machine=physical, integrity="critical", availability="critical", description="Airfield lighting control and monitoring system, drives the constant current regulators"
- **GNSS-Time-Server**: type="time-server", boundary="Technical LAN", machine=embedded, integrity="high", description="NTP/PTP server disciplined by GNSS"
- **Technical-Supervision**: type="management-server", boundary="Technical LAN", machine=physical, description="Technical monitoring and control of every tower system (SNMP)"
- **Domain-Controller**: type="domain-controller", boundary="Technical LAN", machine=virtual, description="Accounts of controllers and technicians"
- **A-CDM-Interface**: type="api-gateway", boundary="External Interfaces DMZ", machine=virtual, description="Exchanges A-CDM milestones and DMAN sequence with the airport operational database"
- **Remote-Maintenance-Gateway**: type="vpn-gateway", boundary="External Interfaces DMZ", machine=physical, description="IPsec VPN end for vendor remote diagnosis and software updates"

## Data
- **Voice-Clearances**: classification="RESTRICTED"
- **Surveillance-Data**: classification="PUBLIC"
- **Flight-Data**: classification="RESTRICTED"
- **MET-Data**: classification="PUBLIC"
- **Lighting-Commands**: classification="RESTRICTED"
- **A-CDM-Milestones**: classification="RESTRICTED"
- **Software-Updates**: classification="RESTRICTED"
- **Credentials**: classification="SECRET"

## Dataflows
- **VCS-to-Radio-Gateway**: from="VCS-Core-Switch", to="Radio-Gateway", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Radio-Gateway-to-VCS**: from="Radio-Gateway", to="VCS-Core-Switch", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **VCS-to-Recorder**: from="VCS-Core-Switch", to="Voice-Recorder", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **ATIS-to-Radio-Gateway**: from="ATIS-Server", to="Radio-Gateway", protocol="ED-137", data="MET-Data", is_encrypted=False, is_authenticated=False
- **A-SMGCS-to-Flight-Data**: from="A-SMGCS-Server", to="Flight-Data-Server", protocol="TCP", data="Surveillance-Data", is_encrypted=False, is_authenticated=False, description="Correlates tracks with flight plans"
- **Flight-Data-to-A-SMGCS**: from="Flight-Data-Server", to="A-SMGCS-Server", protocol="TCP", data="Flight-Data", is_encrypted=False, is_authenticated=False
- **Flight-Data-to-ATIS**: from="Flight-Data-Server", to="ATIS-Server", protocol="TCP", is_encrypted=False, is_authenticated=False, description="Runway in use"
- **A-SMGCS-to-AGL**: from="A-SMGCS-Server", to="AGL-Control-Server", protocol="TCP", data="Lighting-Commands", is_encrypted=False, is_authenticated=False, description="Follow-the-greens and automatic stop bars"
- **Flight-Data-to-Firewall**: from="Flight-Data-Server", to="Tower-Firewall", protocol="OLDI", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **Firewall-to-Flight-Data**: from="Tower-Firewall", to="Flight-Data-Server", protocol="OLDI", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **Flight-Data-to-A-CDM**: from="Flight-Data-Server", to="A-CDM-Interface", protocol="TCP", data="A-CDM-Milestones", is_encrypted=False, is_authenticated=True
- **A-CDM-to-Flight-Data**: from="A-CDM-Interface", to="Flight-Data-Server", protocol="TCP", data="A-CDM-Milestones", is_encrypted=False, is_authenticated=True
- **Maintenance-to-Firewall**: from="Remote-Maintenance-Gateway", to="Tower-Firewall", protocol="RDP", data="Software-Updates", is_encrypted=True, is_authenticated=True
- **Firewall-to-Technical-Supervision**: from="Tower-Firewall", to="Technical-Supervision", protocol="RDP", data="Software-Updates", is_encrypted=True, is_authenticated=True
- **Supervision-to-Ops-Switch**: from="Technical-Supervision", to="Ops-Core-Switch", protocol="SNMP", is_encrypted=False, is_authenticated=False
- **Ops-Switch-to-VCS**: from="Ops-Core-Switch", to="VCS-Core-Switch", protocol="SNMP", is_encrypted=False, is_authenticated=False
- **Ops-Switch-to-A-SMGCS**: from="Ops-Core-Switch", to="A-SMGCS-Server", protocol="SNMP", is_encrypted=False, is_authenticated=False
- **Supervision-to-AGL**: from="Technical-Supervision", to="AGL-Control-Server", protocol="SNMP", is_encrypted=False, is_authenticated=False
- **Software-Deployment**: from="Technical-Supervision", to="Flight-Data-Server", protocol="SMB", data="Software-Updates", is_encrypted=False, is_authenticated=True
- **Technician-Logon**: from="Technical-Supervision", to="Domain-Controller", protocol="Kerberos", data="Credentials", is_encrypted=True, is_authenticated=True
- **Time-to-A-SMGCS**: from="GNSS-Time-Server", to="A-SMGCS-Server", protocol="NTP", is_encrypted=False, is_authenticated=False
- **Time-to-VCS**: from="GNSS-Time-Server", to="VCS-Core-Switch", protocol="NTP", is_encrypted=False, is_authenticated=False
- **Time-to-Recorder**: from="GNSS-Time-Server", to="Voice-Recorder", protocol="NTP", is_encrypted=False, is_authenticated=False

## Protocol Styles
- **ED-137**: color=purple, line_style=solid
- **OLDI**: color=teal, line_style=solid
- **TCP**: color=steelblue, line_style=solid
- **NTP**: color=goldenrod, line_style=dashed
- **SNMP**: color=gray, line_style=dashed
- **RDP**: color=darkgreen, line_style=dashed
- **SMB**: color=gray, line_style=solid
- **Kerberos**: color=darkgreen, line_style=solid
