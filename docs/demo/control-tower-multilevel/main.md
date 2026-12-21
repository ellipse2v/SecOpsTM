<!--
Sources:
- SESAR JU, "Remote and Virtual Tower Security Risk Assessment", project 16.06.02, edition 00.00.02
  (EUROCONTROL SESAR Security Team), published with SESAR Solution 71:
  https://sesarju.eu/sites/default/files/documents/solution/Sol71%203c_Single_Remote_Tower_Security_Assessment_Report.pdf
  Its supporting assets are reproduced in ./remote_tower (RTC unit, level 1) and
  ./remote_tower/local_unit (local unit, level 2), with their names; that sub-tree is the documented
  reference, and its 22 assessed threats are listed in README.md for comparison.
- ICAO Doc 9830, Advanced Surface Movement Guidance and Control Systems (A-SMGCS) Manual.
- EUROCAE ED-137, Interoperability Standards for VoIP ATM Components (radio and telephone over IP).
- EUROCONTROL, Airport CDM Implementation Manual (A-CDM, AODB and DMAN interfaces).
- Strohmeier et al., "On Perception and Reality in Wireless Air Traffic Communication Security",
  arXiv:1602.08777 (VHF voice, ADS-B and Mode S without authentication).
The conventional tower in ./tower and ./tower/equipment_room is not taken from one published model:
it is assembled from the documents above and has no published threat list (the "unknown" model).

Level 0 of a three-level project. The aerodrome has a conventional control tower and a remote tower
centre that takes over in contingency (SESAR OI SDM-0204, "contingency tower").
-->

# System Model: Aerodrome air traffic services (tower and contingency remote tower)

## Description
Air traffic services of a medium aerodrome. Aerodrome control is given from a conventional control
tower; a remote tower centre, 200 km away, can take over the same aerodrome in contingency or at
night. Both towers talk to aircraft and ground vehicles through the same VHF radio site, read the
same approach surveillance (secondary radar, ADS-B) and the same weather station, and switch the
same airfield ground lighting. The tower exchanges flight data with the approach centre over the
ATS ground network and with the airport operator for collaborative decision making (A-CDM).
The tower and the remote tower centre are detailed in their own sub-models, each with a third level:
the tower equipment room and the remote tower local unit at the aerodrome.

## Context
gdaf_context = context/control_tower_context.yaml
bom_directory = BOM

## Boundaries
- **Tower Site**: isTrusted=True
- **Remote Tower Centre Site**: isTrusted=True
- **Aerodrome Field**: isTrusted=True
- **Radio and Surveillance Sites**: isTrusted=True
- **ATS Ground Network**: isTrusted=True
- **Airport Operator Network**: isTrusted=False
- **Vendor Network**: isTrusted=False
- **Airspace and Manoeuvring Area**: isTrusted=False
- **Satellites**: isTrusted=False

## Actors
- **Tower Controller**: boundary="Tower Site", isTrusted=True
- **Remote Tower Controller**: boundary="Remote Tower Centre Site", isTrusted=True
- **Airport Operations Staff**: boundary="Airport Operator Network", isTrusted=True
- **Vendor Support Engineer**: boundary="Vendor Network", isTrusted=False
- **Pilot**: boundary="Airspace and Manoeuvring Area", isTrusted=False
- **Vehicle Driver**: boundary="Airspace and Manoeuvring Area", isTrusted=False

## Servers
- **Control-Tower**: submodel=./tower/model.md, type="server", boundary="Tower Site", machine=physical, confidentiality="medium", integrity="critical", availability="critical", description="Conventional control tower: cab positions, surface surveillance and the equipment room"
- **Remote-Tower-Centre**: submodel=./remote_tower/model.md, type="server", boundary="Remote Tower Centre Site", machine=physical, confidentiality="medium", integrity="critical", availability="high", description="Remote tower centre (RTC unit) and its local unit at the aerodrome, SESAR single remote tower"
- **VHF-Radio-Site**: type="radio-transceiver", boundary="Radio and Surveillance Sites", machine=embedded, integrity="critical", availability="critical", description="VHF air-ground transceivers for tower, ground and ATIS frequencies, driven over ED-137 radio over IP"
- **Approach-SSR-Radar**: type="radar", boundary="Radio and Surveillance Sites", machine=physical, description="Secondary surveillance radar of the approach, Mode S"
- **ADS-B-Ground-Station**: type="ground-station", boundary="Radio and Surveillance Sites", machine=physical, description="1090ES ADS-B receiver"
- **Weather-Station**: type="sensor", boundary="Aerodrome Field", machine=embedded, description="Automated weather observing system: wind, visibility, RVR, QNH"
- **Airfield-Lighting-System**: type="airfield-lighting", boundary="Aerodrome Field", machine=embedded, integrity="critical", availability="critical", description="Approach, runway centre line, taxiway and stand route lighting with stop bars, driven by constant current regulators"
- **GNSS-Satellites**: type="satellite", boundary="Satellites", machine=embedded, description="GNSS constellation, also the time source of the ground systems"
- **Aircraft**: type="avionics", boundary="Airspace and Manoeuvring Area", machine=embedded, description="Aircraft VHF radio and Mode S/ADS-B transponder"
- **Ground-Vehicle**: type="sensor", boundary="Airspace and Manoeuvring Area", machine=embedded, description="Airside vehicle with VHF radio and a squitter beacon for the A-SMGCS"
- **Approach-Control-Centre**: type="server", boundary="ATS Ground Network", machine=physical, description="Approach and area control centre: flight data processing and coordination"
- **AMHS-Gateway**: type="mail-server", boundary="ATS Ground Network", machine=physical, description="AFTN/AMHS message switch: flight plans, NOTAM, MET messages"
- **Airport-AODB**: type="database", boundary="Airport Operator Network", machine=virtual, description="Airport operational database for A-CDM milestones, stands and turnaround times"
- **Vendor-Support-Portal**: type="repository", boundary="Vendor Network", machine=virtual, description="Equipment supplier support portal and software update repository, used for remote diagnosis and updates"

## Data
- **Voice-Clearances**: classification="RESTRICTED"
- **Surveillance-Data**: classification="PUBLIC"
- **Flight-Data**: classification="RESTRICTED"
- **MET-Data**: classification="PUBLIC"
- **Lighting-Commands**: classification="RESTRICTED"
- **Video-Stream**: classification="RESTRICTED"
- **A-CDM-Milestones**: classification="RESTRICTED"
- **Software-Updates**: classification="RESTRICTED"

## Dataflows
- **Tower-Controller-to-Tower**: from="Tower Controller", to="Control-Tower", to_component="TWR-Controller-Position", protocol="local", is_encrypted=False, is_authenticated=True
- **RTC-Controller-to-RTC**: from="Remote Tower Controller", to="Remote-Tower-Centre", to_component="Client-Controller-Working-Position", protocol="local", is_encrypted=False, is_authenticated=True
- **Tower-Radio-Keying**: from="Control-Tower", to="VHF-Radio-Site", from_component="Equipment-Room/Radio-Gateway", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False, description="SIP and RTP radio over IP"
- **Radio-to-Tower**: from="VHF-Radio-Site", to="Control-Tower", to_component="Equipment-Room/Radio-Gateway", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **RTC-Radio-Keying**: from="Remote-Tower-Centre", to="VHF-Radio-Site", from_component="Local-Unit/Radio-Gateway-APT", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Radio-to-RTC**: from="VHF-Radio-Site", to="Remote-Tower-Centre", to_component="Local-Unit/Radio-Gateway-APT", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **VHF-Uplink**: from="VHF-Radio-Site", to="Aircraft", protocol="VHF", data="Voice-Clearances", is_encrypted=False, is_authenticated=False, description="118-137 MHz voice and ATIS broadcast"
- **VHF-Downlink**: from="Aircraft", to="VHF-Radio-Site", protocol="VHF", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Vehicle-Radio**: from="Ground-Vehicle", to="VHF-Radio-Site", protocol="VHF", is_encrypted=False, is_authenticated=False
- **Pilot-to-Aircraft**: from="Pilot", to="Aircraft", protocol="local", is_encrypted=False, is_authenticated=False
- **Driver-to-Vehicle**: from="Vehicle Driver", to="Ground-Vehicle", protocol="local", is_encrypted=False, is_authenticated=False
- **SSR-Interrogation**: from="Approach-SSR-Radar", to="Aircraft", protocol="RF", is_encrypted=False, is_authenticated=False, description="1030 MHz"
- **Transponder-Reply**: from="Aircraft", to="Approach-SSR-Radar", protocol="RF", data="Surveillance-Data", is_encrypted=False, is_authenticated=False, description="1090 MHz"
- **ADS-B-Out**: from="Aircraft", to="ADS-B-Ground-Station", protocol="RF", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **Aircraft-to-Tower-MLAT**: from="Aircraft", to="Control-Tower", to_component="MLAT-Receivers", protocol="RF", data="Surveillance-Data", is_encrypted=False, is_authenticated=False, description="Mode S squitters received by the airport multilateration"
- **Vehicle-to-Tower-MLAT**: from="Ground-Vehicle", to="Control-Tower", to_component="MLAT-Receivers", protocol="RF", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **SSR-to-Tower**: from="Approach-SSR-Radar", to="Control-Tower", to_component="Equipment-Room/A-SMGCS-Server", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **ADS-B-to-Tower**: from="ADS-B-Ground-Station", to="Control-Tower", to_component="Equipment-Room/A-SMGCS-Server", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **ADS-B-to-RTC**: from="ADS-B-Ground-Station", to="Remote-Tower-Centre", to_component="Local-Unit/Data-Concentrator-APT", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **MET-to-Tower**: from="Weather-Station", to="Control-Tower", to_component="Equipment-Room/ATIS-Server", protocol="TCP", data="MET-Data", is_encrypted=False, is_authenticated=False
- **MET-to-RTC**: from="Weather-Station", to="Remote-Tower-Centre", to_component="Local-Unit/FIS-Display-APT", protocol="TCP", data="MET-Data", is_encrypted=False, is_authenticated=False
- **Tower-Lighting-Control**: from="Control-Tower", to="Airfield-Lighting-System", from_component="Equipment-Room/AGL-Control-Server", protocol="Modbus", data="Lighting-Commands", is_encrypted=False, is_authenticated=False
- **RTC-Lighting-Control**: from="Remote-Tower-Centre", to="Airfield-Lighting-System", from_component="Local-Unit/Specific-Protocol-Converters", protocol="Modbus", data="Lighting-Commands", is_encrypted=False, is_authenticated=False
- **GNSS-Time-to-Tower**: from="GNSS-Satellites", to="Control-Tower", to_component="Equipment-Room/GNSS-Time-Server", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **Tower-to-Approach**: from="Control-Tower", to="Approach-Control-Centre", from_component="Equipment-Room/Flight-Data-Server", protocol="OLDI", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **Approach-to-Tower**: from="Approach-Control-Centre", to="Control-Tower", to_component="Equipment-Room/Tower-Firewall", protocol="OLDI", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **Approach-to-RTC**: from="Approach-Control-Centre", to="Remote-Tower-Centre", to_component="Standard-Functions", protocol="OLDI", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **AMHS-to-Tower**: from="AMHS-Gateway", to="Control-Tower", to_component="Equipment-Room/Tower-Firewall", protocol="AMHS", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **A-CDM-Exchange**: from="Control-Tower", to="Airport-AODB", from_component="Equipment-Room/A-CDM-Interface", protocol="HTTPS", data="A-CDM-Milestones", is_encrypted=True, is_authenticated=True
- **AODB-to-Tower**: from="Airport-AODB", to="Control-Tower", to_component="Equipment-Room/A-CDM-Interface", protocol="HTTPS", data="A-CDM-Milestones", is_encrypted=True, is_authenticated=True
- **Operations-to-AODB**: from="Airport Operations Staff", to="Airport-AODB", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Vendor-Remote-Maintenance**: from="Vendor-Support-Portal", to="Control-Tower", to_component="Equipment-Room/Remote-Maintenance-Gateway", protocol="IPsec", data="Software-Updates", is_encrypted=True, is_authenticated=True
- **Vendor-to-Portal**: from="Vendor Support Engineer", to="Vendor-Support-Portal", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Tower-RTC-Handover**: from="Control-Tower", to="Remote-Tower-Centre", from_component="Equipment-Room/Flight-Data-Server", to_component="Standard-Functions", protocol="OLDI", data="Flight-Data", is_encrypted=False, is_authenticated=True, description="Flight data handed to the remote tower when it takes over"

## Protocol Styles
- **ED-137**: color=purple, line_style=solid
- **VHF**: color=crimson, line_style=dotted
- **RF**: color=crimson, line_style=dotted
- **GNSS**: color=goldenrod, line_style=dotted
- **ASTERIX**: color=slateblue, line_style=solid
- **OLDI**: color=teal, line_style=solid
- **AMHS**: color=teal, line_style=dashed
- **Modbus**: color=saddlebrown, line_style=solid
- **TCP**: color=steelblue, line_style=solid
- **HTTPS**: color=darkgreen, line_style=solid
- **IPsec**: color=darkgreen, line_style=dashed
