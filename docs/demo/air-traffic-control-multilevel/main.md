<!--
Source: Habler, Bitton, Shabtai, "Evaluating the Security of Aircraft Systems", arXiv:2209.04028.
Level 0 of the multi-level version of threatModel_Template/Air_Traffic_Control/model.md,
same components and dataflows: sections 3 and 5 (ground surveillance, navigation aids,
data links). The ground segment and the aircraft are sub-models.
-->

# System Model: Air traffic system (overview)

## Description
Civil air traffic system seen from above: the ATC ground segment, the radio navigation aids,
the satellites, the datalink provider, the airline and the aircraft. The ground segment and
the aircraft are detailed in their own sub-models; the aircraft's core network cabinet is
detailed one level further down.

## Context
bom_directory = BOM

## Boundaries
- **ATC Ground Network**: isTrusted=True
- **Navigation Aids Sites**: isTrusted=True
- **Satellites**: isTrusted=False
- **Datalink Provider Network**: isTrusted=False
- **Airline Network**: isTrusted=True
- **Airspace**: isTrusted=True
- **Passenger Devices**: isTrusted=False
- **Other Aircraft**: isTrusted=False

## Actors
- **Air Traffic Controller**: boundary="ATC Ground Network", isTrusted=True
- **Maintenance Technician**: boundary="Airline Network", isTrusted=True
- **Passenger**: boundary="Passenger Devices", isTrusted=False

## Servers
- **ATC-Ground-Segment**: submodel=./atc_ground/model.md, type="ground-station", boundary="ATC Ground Network", machine=physical, description="Surveillance sensors, ATC centre and CPDLC ground system"
- **Aircraft**: submodel=./aircraft/model.md, type="avionics", boundary="Airspace", machine=embedded, description="E-enabled aircraft: control, airline information services and passenger domains"
- **ILS**: type="radio-beacon", boundary="Navigation Aids Sites", machine=embedded, description="Instrument landing system: localizer, glide slope and marker beacons"
- **VOR**: type="radio-beacon", boundary="Navigation Aids Sites", machine=embedded, description="VHF omnidirectional range beacon"
- **DME**: type="radio-beacon", boundary="Navigation Aids Sites", machine=embedded, description="Distance measuring equipment, answers aircraft interrogations"
- **GNSS-Satellites**: type="satellite", boundary="Satellites", machine=embedded, description="GNSS constellation and SBAS augmentation"
- **SATCOM-Satellite**: type="satellite", boundary="Satellites", machine=embedded, description="Inmarsat or Iridium communication satellite"
- **ACARS-Service-Provider**: type="server", boundary="Datalink Provider Network", machine=physical, description="Datalink service provider and its ground transceivers"
- **Airline-Operations-Centre**: type="server", boundary="Airline Network", machine=physical, description="Sends flight plans, weight and balance and weather to the aircraft"
- **Data-Loader**: type="workstation", boundary="Airline Network", machine=physical, description="Loads software, databases and airline modifiable information into aircraft units, by disk or wireless"
- **Intruder-Transponder**: type="avionics", boundary="Other Aircraft", machine=embedded, description="Mode S transponder of a nearby aircraft"

## Data
- **Surveillance-Reports**: classification="PUBLIC"
- **Clearances**: classification="RESTRICTED"
- **Flight-Plans**: classification="RESTRICTED"
- **Aircraft-Software**: classification="RESTRICTED"
- **Passenger-Data**: classification="SECRET"

## Dataflows
- **SSR-Interrogation**: from="ATC-Ground-Segment", to="Aircraft", from_component="SSR-Radar", to_component="Mode-S-Transponder", protocol="RF", is_encrypted=False, is_authenticated=False, description="1030 MHz"
- **SSR-Reply**: from="Aircraft", to="ATC-Ground-Segment", from_component="Mode-S-Transponder", to_component="SSR-Radar", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False, description="1090 MHz"
- **ADS-B-Out**: from="Aircraft", to="ATC-Ground-Segment", from_component="Mode-S-Transponder", to_component="ADS-B-Ground-Station", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False, description="1090 MHz broadcast"
- **MLAT-Reception**: from="Aircraft", to="ATC-Ground-Segment", from_component="Mode-S-Transponder", to_component="MLAT-Sensors", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **MLAT-Time-Sync**: from="GNSS-Satellites", to="ATC-Ground-Segment", to_component="MLAT-Sensors", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **Controller-to-ATC-Centre**: from="Air Traffic Controller", to="ATC-Ground-Segment", to_component="ATC-Centre", protocol="TCP", is_encrypted=False, is_authenticated=True
- **CPDLC-Uplink**: from="ATC-Ground-Segment", to="Aircraft", from_component="CPDLC-Ground-System", to_component="Communication-Management-Unit", protocol="RF", data="Clearances", is_encrypted=False, is_authenticated=False, description="VHF data link"
- **CPDLC-Downlink**: from="Aircraft", to="ATC-Ground-Segment", from_component="Communication-Management-Unit", to_component="CPDLC-Ground-System", protocol="RF", data="Clearances", is_encrypted=False, is_authenticated=False, description="VHF data link"
- **TCAS-Interrogation**: from="Aircraft", to="Intruder-Transponder", from_component="TCAS", protocol="RF", is_encrypted=False, is_authenticated=False
- **TCAS-Reply**: from="Intruder-Transponder", to="Aircraft", to_component="TCAS", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **GNSS-Signal**: from="GNSS-Satellites", to="Aircraft", to_component="Navigation-Receivers", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **ILS-Signal**: from="ILS", to="Aircraft", to_component="Navigation-Receivers", protocol="RF", is_encrypted=False, is_authenticated=False
- **VOR-Signal**: from="VOR", to="Aircraft", to_component="Navigation-Receivers", protocol="RF", is_encrypted=False, is_authenticated=False
- **DME-Interrogation**: from="Aircraft", to="DME", from_component="Navigation-Receivers", protocol="RF", is_encrypted=False, is_authenticated=False
- **DME-Reply**: from="DME", to="Aircraft", to_component="Navigation-Receivers", protocol="RF", is_encrypted=False, is_authenticated=False
- **Airline-to-ACARS-Provider**: from="Airline-Operations-Centre", to="ACARS-Service-Provider", protocol="TCP", data="Flight-Plans", is_encrypted=False, is_authenticated=True
- **ACARS-Uplink**: from="ACARS-Service-Provider", to="Aircraft", to_component="Communication-Management-Unit", protocol="RF", data="Flight-Plans", is_encrypted=False, is_authenticated=False, description="VHF or HF"
- **ACARS-Downlink**: from="Aircraft", to="ACARS-Service-Provider", from_component="Communication-Management-Unit", protocol="RF", is_encrypted=False, is_authenticated=False, description="VHF or HF"
- **SATCOM-Link**: from="SATCOM-Satellite", to="Aircraft", to_component="SATCOM-Data-Unit", protocol="RF", is_encrypted=False, is_authenticated=False
- **Passenger-to-IFE**: from="Passenger", to="Aircraft", to_component="In-Flight-Entertainment", protocol="WiFi", data="Passenger-Data", is_encrypted=False, is_authenticated=False
- **Technician-to-Loader**: from="Maintenance Technician", to="Data-Loader", protocol="local", is_encrypted=False, is_authenticated=True
- **Software-Loading**: from="Data-Loader", to="Aircraft", to_component="Core-Network-Cabinet/Terminal-Wireless-LAN-Unit", protocol="WiFi", data="Aircraft-Software", is_encrypted=True, is_authenticated=True
- **Database-Loading**: from="Data-Loader", to="Aircraft", to_component="Flight-Management-System", protocol="ARINC-615", data="Aircraft-Software", is_encrypted=False, is_authenticated=False

## Protocol Styles
- **ASTERIX**: color=slateblue, line_style=solid
- **Ethernet**: color=steelblue, line_style=solid
- **GNSS**: color=goldenrod, line_style=dotted
- **RF**: color=crimson, line_style=dotted
- **TCP**: color=steelblue, line_style=solid
- **WiFi**: color=darkorange, line_style=dotted
