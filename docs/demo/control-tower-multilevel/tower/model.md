<!--
Sources: ICAO Doc 9830 (A-SMGCS Manual: surface movement radar, multilateration, surveillance data
fusion, stop bar control), EUROCAE ED-137 (VoIP voice communication system and radio gateways),
EUROCONTROL Airport CDM Implementation Manual (A-CDM). See ../main.md.
Level 1 of threatModel_Template/projects/control_tower: the Control-Tower node of ../main.md.
Not reproduced from one published model; the equipment room is detailed in ./equipment_room (level 2).
-->

# System Model: Conventional control tower

## Description
The tower cab (vigie) holds the tower, ground and clearance delivery controller positions, the
supervisor position and the airfield lighting control panel. Controllers see the traffic on the
A-SMGCS display, fed by the surface movement radar, the airport multilateration and the approach
surveillance, and work with electronic flight strips. Every server, the voice communication system
and the radio gateways sit in the equipment room below the cab.

## Context
bom_directory = BOM

## Boundaries
- **Tower Cab**: isTrusted=True
- **Airfield Sensor Sites**: isTrusted=True
- **Tower Equipment Floor**: isTrusted=True

## Actors
- **Tower Supervisor**: boundary="Tower Cab", isTrusted=True
- **Ground Controller**: boundary="Tower Cab", isTrusted=True

## Servers
- **TWR-Controller-Position**: type="controller-position", boundary="Tower Cab", machine=physical, integrity="critical", availability="critical", description="Runway controller working position: A-SMGCS display, electronic strips and VCS touch panel"
- **GND-Controller-Position**: type="controller-position", boundary="Tower Cab", machine=physical, integrity="critical", availability="high", description="Ground movement controller working position, issues taxi clearances and switches stop bars"
- **Clearance-Delivery-Position**: type="controller-position", boundary="Tower Cab", machine=physical, description="Delivers departure clearances by voice and DCL datalink"
- **Supervisor-Position**: type="workstation", boundary="Tower Cab", machine=physical, description="Supervisor position: sector configuration, runway in use, technical status"
- **AGL-Control-Panel**: type="workstation", boundary="Tower Cab", machine=physical, integrity="critical", description="Touch panel for runway, taxiway and stop bar lighting"
- **Surface-Movement-Radar**: type="radar", boundary="Airfield Sensor Sites", machine=physical, description="Primary surface movement radar, detects non-cooperative targets on the manoeuvring area"
- **MLAT-Receivers**: type="sensor", boundary="Airfield Sensor Sites", machine=embedded, description="Airport multilateration receivers, locate Mode S and vehicle squitters"
- **Equipment-Room**: submodel=./equipment_room/model.md, type="server", boundary="Tower Equipment Floor", machine=physical, integrity="critical", availability="critical", description="Tower equipment room: network, VCS, radio gateways, A-SMGCS, flight data, ATIS, lighting and maintenance servers"

## Data
- **Surveillance-Data**: classification="PUBLIC"
- **Flight-Data**: classification="RESTRICTED"
- **Voice-Clearances**: classification="RESTRICTED"
- **Lighting-Commands**: classification="RESTRICTED"

## Dataflows
- **SMR-to-Equipment-Room**: from="Surface-Movement-Radar", to="Equipment-Room", to_component="A-SMGCS-Server", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **MLAT-to-Equipment-Room**: from="MLAT-Receivers", to="Equipment-Room", to_component="A-SMGCS-Server", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **Air-Picture-to-TWR**: from="Equipment-Room", to="TWR-Controller-Position", from_component="A-SMGCS-Server", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **Air-Picture-to-GND**: from="Equipment-Room", to="GND-Controller-Position", from_component="A-SMGCS-Server", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **TWR-Strips**: from="TWR-Controller-Position", to="Equipment-Room", to_component="Flight-Data-Server", protocol="TCP", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **GND-Strips**: from="GND-Controller-Position", to="Equipment-Room", to_component="Flight-Data-Server", protocol="TCP", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **CLD-Strips**: from="Clearance-Delivery-Position", to="Equipment-Room", to_component="Flight-Data-Server", protocol="TCP", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **TWR-Voice**: from="TWR-Controller-Position", to="Equipment-Room", to_component="VCS-Core-Switch", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **GND-Voice**: from="GND-Controller-Position", to="Equipment-Room", to_component="VCS-Core-Switch", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **CLD-Voice**: from="Clearance-Delivery-Position", to="Equipment-Room", to_component="VCS-Core-Switch", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Voice-to-TWR**: from="Equipment-Room", to="TWR-Controller-Position", from_component="VCS-Core-Switch", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **GND-Stop-Bars**: from="GND-Controller-Position", to="AGL-Control-Panel", protocol="TCP", data="Lighting-Commands", is_encrypted=False, is_authenticated=False
- **AGL-Panel-to-Server**: from="AGL-Control-Panel", to="Equipment-Room", to_component="AGL-Control-Server", protocol="TCP", data="Lighting-Commands", is_encrypted=False, is_authenticated=False
- **Supervisor-Configuration**: from="Supervisor-Position", to="Equipment-Room", to_component="Technical-Supervision", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Supervisor-to-Position**: from="Tower Supervisor", to="Supervisor-Position", protocol="local", is_encrypted=False, is_authenticated=True
- **Ground-Controller-to-Position**: from="Ground Controller", to="GND-Controller-Position", protocol="local", is_encrypted=False, is_authenticated=True

## Protocol Styles
- **ASTERIX**: color=slateblue, line_style=solid
- **ED-137**: color=purple, line_style=solid
- **TCP**: color=steelblue, line_style=solid
- **HTTPS**: color=darkgreen, line_style=solid
