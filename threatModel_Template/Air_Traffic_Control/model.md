<!--
Source: Habler, Bitton, Shabtai, "Evaluating the Security of Aircraft Systems", arXiv:2209.04028.
Built from sections 3 to 5 (architecture, figures 3 to 5) only, not from its attack table.
Expected threats: tooling/eval/fixtures/aviation/air_traffic/ground_truth.yaml
-->

# System Model: Air traffic surveillance, communication and aircraft systems

## Description
Civil air traffic system: ground surveillance (SSR, ADS-B, multilateration) feeding an air
traffic control centre, radio navigation aids, controller-pilot and airline data links, and the
networked systems of an e-enabled aircraft (control, airline information and passenger domains).

## Boundaries
- **ATC Ground Network**: isTrusted=True
- **Navigation Aids Sites**: isTrusted=True
- **Satellites**: isTrusted=False
- **Datalink Provider Network**: isTrusted=False
- **Airline Network**: isTrusted=True
- **Aircraft Control Domain**: isTrusted=True
- **Airline Information Services Domain**: isTrusted=True
- **Passenger Domain**: isTrusted=False
- **Other Aircraft**: isTrusted=False

## Actors
- **Air Traffic Controller**: boundary="ATC Ground Network", isTrusted=True
- **Pilot**: boundary="Aircraft Control Domain", isTrusted=True
- **Maintenance Technician**: boundary="Airline Network", isTrusted=True
- **Passenger**: boundary="Passenger Domain", isTrusted=False

## Servers
- **ATC-Centre**: type="server", boundary="ATC Ground Network", machine=physical, description="Air traffic control centre: fuses surveillance data and displays the air picture to controllers"
- **SSR-Radar**: type="radar", boundary="ATC Ground Network", machine=physical, description="Secondary surveillance radar, interrogates aircraft transponders"
- **ADS-B-Ground-Station**: type="ground-station", boundary="ATC Ground Network", machine=physical, description="Receives ADS-B reports, broadcasts TIS-B and FIS-B"
- **MLAT-Sensors**: type="sensor", boundary="ATC Ground Network", machine=embedded, description="Fixed receivers that locate a transmitter by time difference of arrival"
- **CPDLC-Ground-System**: type="server", boundary="ATC Ground Network", machine=physical, description="Controller-pilot data link communications, ground end"
- **ILS**: type="radio-beacon", boundary="Navigation Aids Sites", machine=embedded, description="Instrument landing system: localizer, glide slope and marker beacons"
- **VOR**: type="radio-beacon", boundary="Navigation Aids Sites", machine=embedded, description="VHF omnidirectional range beacon"
- **DME**: type="radio-beacon", boundary="Navigation Aids Sites", machine=embedded, description="Distance measuring equipment, answers aircraft interrogations"
- **GNSS-Satellites**: type="satellite", boundary="Satellites", machine=embedded, description="GNSS constellation and SBAS augmentation"
- **SATCOM-Satellite**: type="satellite", boundary="Satellites", machine=embedded, description="Inmarsat or Iridium communication satellite"
- **ACARS-Service-Provider**: type="server", boundary="Datalink Provider Network", machine=physical, description="Datalink service provider and its ground transceivers"
- **Airline-Operations-Centre**: type="server", boundary="Airline Network", machine=physical, description="Sends flight plans, weight and balance and weather to the aircraft"
- **Data-Loader**: type="workstation", boundary="Airline Network", machine=physical, description="Loads software, databases and airline modifiable information into aircraft units, by disk or wireless"
- **Mode-S-Transponder**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Answers radar and TCAS interrogations and broadcasts ADS-B Out"
- **TCAS**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Traffic collision avoidance system, issues resolution advisories"
- **Navigation-Receivers**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="GNSS, ILS, VOR and DME receivers"
- **Communication-Management-Unit**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Onboard ACARS and CPDLC router"
- **Flight-Management-System**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="Flight plan, navigation database and guidance"
- **Engine-Alerting-System**: type="avionics", boundary="Aircraft Control Domain", machine=embedded, description="EICAS or ECAM: displays engine parameters and faults to the crew"
- **SATCOM-Data-Unit**: type="avionics", boundary="Airline Information Services Domain", machine=embedded, description="Satellite data unit and antennas, shared by crew and passenger services"
- **Core-Network-Cabinet**: type="router", boundary="Airline Information Services Domain", machine=embedded, description="Ethernet gateway, controller server and file server modules that separate the domains"
- **Electronic-Flight-Bag**: type="tablet", boundary="Airline Information Services Domain", machine=physical, description="Manuals, technical logs, take-off data and flight planning applications; Wi-Fi, Bluetooth and cellular"
- **In-Flight-Entertainment**: type="server", boundary="Passenger Domain", machine=physical, description="Seat displays, cabin panel, passenger Wi-Fi and payment"
- **Intruder-Transponder**: type="avionics", boundary="Other Aircraft", machine=embedded, description="Mode S transponder of a nearby aircraft"

## Data
- **Surveillance-Reports**: classification="PUBLIC"
- **Clearances**: classification="RESTRICTED"
- **Flight-Plans**: classification="RESTRICTED"
- **Aircraft-Software**: classification="RESTRICTED"
- **Passenger-Data**: classification="SECRET"

## Dataflows
- **SSR-Interrogation**: from="SSR-Radar", to="Mode-S-Transponder", protocol="RF", is_encrypted=False, is_authenticated=False, description="1030 MHz"
- **SSR-Reply**: from="Mode-S-Transponder", to="SSR-Radar", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False, description="1090 MHz"
- **ADS-B-Out**: from="Mode-S-Transponder", to="ADS-B-Ground-Station", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False, description="1090 MHz broadcast"
- **MLAT-Reception**: from="Mode-S-Transponder", to="MLAT-Sensors", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **MLAT-Time-Sync**: from="GNSS-Satellites", to="MLAT-Sensors", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **SSR-to-ATC**: from="SSR-Radar", to="ATC-Centre", protocol="ASTERIX", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **ADS-B-to-ATC**: from="ADS-B-Ground-Station", to="ATC-Centre", protocol="ASTERIX", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **MLAT-to-ATC**: from="MLAT-Sensors", to="ATC-Centre", protocol="ASTERIX", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **Controller-to-ATC-Centre**: from="Air Traffic Controller", to="ATC-Centre", protocol="TCP", is_encrypted=False, is_authenticated=True
- **ATC-to-CPDLC**: from="ATC-Centre", to="CPDLC-Ground-System", protocol="TCP", data="Clearances", is_encrypted=False, is_authenticated=True
- **CPDLC-Uplink**: from="CPDLC-Ground-System", to="Communication-Management-Unit", protocol="RF", data="Clearances", is_encrypted=False, is_authenticated=False, description="VHF data link"
- **CPDLC-Downlink**: from="Communication-Management-Unit", to="CPDLC-Ground-System", protocol="RF", data="Clearances", is_encrypted=False, is_authenticated=False, description="VHF data link"
- **TCAS-Interrogation**: from="TCAS", to="Intruder-Transponder", protocol="RF", is_encrypted=False, is_authenticated=False
- **TCAS-Reply**: from="Intruder-Transponder", to="TCAS", protocol="RF", data="Surveillance-Reports", is_encrypted=False, is_authenticated=False
- **GNSS-Signal**: from="GNSS-Satellites", to="Navigation-Receivers", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **ILS-Signal**: from="ILS", to="Navigation-Receivers", protocol="RF", is_encrypted=False, is_authenticated=False
- **VOR-Signal**: from="VOR", to="Navigation-Receivers", protocol="RF", is_encrypted=False, is_authenticated=False
- **DME-Interrogation**: from="Navigation-Receivers", to="DME", protocol="RF", is_encrypted=False, is_authenticated=False
- **DME-Reply**: from="DME", to="Navigation-Receivers", protocol="RF", is_encrypted=False, is_authenticated=False
- **Navigation-to-FMS**: from="Navigation-Receivers", to="Flight-Management-System", protocol="ARINC-429", is_encrypted=False, is_authenticated=False
- **Airline-to-ACARS-Provider**: from="Airline-Operations-Centre", to="ACARS-Service-Provider", protocol="TCP", data="Flight-Plans", is_encrypted=False, is_authenticated=True
- **ACARS-Uplink**: from="ACARS-Service-Provider", to="Communication-Management-Unit", protocol="RF", data="Flight-Plans", is_encrypted=False, is_authenticated=False, description="VHF or HF"
- **ACARS-Downlink**: from="Communication-Management-Unit", to="ACARS-Service-Provider", protocol="RF", is_encrypted=False, is_authenticated=False, description="VHF or HF"
- **CMU-to-FMS**: from="Communication-Management-Unit", to="Flight-Management-System", protocol="ARINC-429", data="Flight-Plans", is_encrypted=False, is_authenticated=False
- **Pilot-to-FMS**: from="Pilot", to="Flight-Management-System", protocol="local", is_encrypted=False, is_authenticated=False
- **Engine-Status-Display**: from="Engine-Alerting-System", to="Pilot", protocol="local", is_encrypted=False, is_authenticated=False
- **SATCOM-Link**: from="SATCOM-Satellite", to="SATCOM-Data-Unit", protocol="RF", is_encrypted=False, is_authenticated=False
- **SATCOM-to-Cabinet**: from="SATCOM-Data-Unit", to="Core-Network-Cabinet", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **Cabinet-to-Avionics**: from="Core-Network-Cabinet", to="Communication-Management-Unit", protocol="ARINC-664", is_encrypted=False, is_authenticated=False
- **Cabinet-to-IFE**: from="Core-Network-Cabinet", to="In-Flight-Entertainment", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **EFB-to-Cabinet**: from="Electronic-Flight-Bag", to="Core-Network-Cabinet", protocol="WiFi", data="Flight-Plans", is_encrypted=True, is_authenticated=True
- **Pilot-to-EFB**: from="Pilot", to="Electronic-Flight-Bag", protocol="local", is_encrypted=False, is_authenticated=True
- **Passenger-to-IFE**: from="Passenger", to="In-Flight-Entertainment", protocol="WiFi", data="Passenger-Data", is_encrypted=False, is_authenticated=False
- **Technician-to-Loader**: from="Maintenance Technician", to="Data-Loader", protocol="local", is_encrypted=False, is_authenticated=True
- **Software-Loading**: from="Data-Loader", to="Core-Network-Cabinet", protocol="WiFi", data="Aircraft-Software", is_encrypted=True, is_authenticated=True
- **Database-Loading**: from="Data-Loader", to="Flight-Management-System", protocol="ARINC-615", data="Aircraft-Software", is_encrypted=False, is_authenticated=False

## Protocol Styles
- **ASTERIX**: color=slateblue, line_style=solid
- **Ethernet**: color=steelblue, line_style=solid
- **GNSS**: color=goldenrod, line_style=dotted
- **RF**: color=crimson, line_style=dotted
- **TCP**: color=steelblue, line_style=solid
- **WiFi**: color=darkorange, line_style=dotted
