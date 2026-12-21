<!--
Source: Longo et al., "Attacking (and defending) the Maritime Radar System", arXiv:2207.05623.
Built from section II (navigation network, figure 1).
Expected threats: tooling/eval/fixtures/aviation/ship_radar/ground_truth.yaml
-->

# System Model: Ship navigation network and radar

## Description
Integrated navigation system of a ship: sensors, radar and bridge displays share one Ethernet
network, isolated from the Internet, with broadcast and multicast NMEA 0183 and ASTERIX traffic.

## Boundaries
- **Navigation Network**: isTrusted=True
- **Satellites**: isTrusted=False
- **Other Ships**: isTrusted=False

## Actors
- **Deck Officer**: boundary="Navigation Network", isTrusted=True
- **Maintenance Technician**: boundary="Navigation Network", isTrusted=True

## Servers
- **Radar-Antenna**: type="radar", boundary="Navigation Network", machine=embedded, description="Rotating antenna unit, sends radar video as ASTERIX CAT-240"
- **Radar-Display**: type="radar-display", boundary="Navigation Network", machine=physical, description="Plan position indicator with automatic radar plotting aid (ARPA)"
- **ECDIS**: type="workstation", boundary="Navigation Network", machine=physical, description="Electronic chart display and information system"
- **Bridge-Workstation**: type="workstation", boundary="Navigation Network", machine=physical, description="Workstation of the deck personnel"
- **Serial-Ethernet-Converter**: type="serial-gateway", boundary="Navigation Network", machine=embedded, description="Forwards sensor messages to the navigation network"
- **Position-Receiver**: type="sensor", boundary="Navigation Network", machine=embedded, description="Electronic position fixing system"
- **Compass-and-Speed-Sensors**: type="sensor", boundary="Navigation Network", machine=embedded, description="Compass, gyroscope, speed and distance measurement"
- **AIS-Transponder**: type="transponder", boundary="Navigation Network", machine=embedded, description="Automatic identification system"
- **GNSS-Satellites**: type="satellite", boundary="Satellites", machine=embedded, description="GNSS constellation"
- **Other-Ship-AIS**: type="transponder", boundary="Other Ships", machine=embedded, description="AIS transponder of a nearby ship"

## Dataflows
- **Radar-Video**: from="Radar-Antenna", to="Radar-Display", protocol="ASTERIX", is_encrypted=False, is_authenticated=False, description="Multicast"
- **Tracked-Targets**: from="Radar-Display", to="ECDIS", protocol="NMEA", is_encrypted=False, is_authenticated=False
- **Sensor-Broadcast-to-Radar**: from="Serial-Ethernet-Converter", to="Radar-Display", protocol="NMEA", is_encrypted=False, is_authenticated=False
- **Sensor-Broadcast-to-ECDIS**: from="Serial-Ethernet-Converter", to="ECDIS", protocol="NMEA", is_encrypted=False, is_authenticated=False
- **Position**: from="Position-Receiver", to="Serial-Ethernet-Converter", protocol="NMEA", is_encrypted=False, is_authenticated=False
- **Heading-and-Speed**: from="Compass-and-Speed-Sensors", to="Serial-Ethernet-Converter", protocol="NMEA", is_encrypted=False, is_authenticated=False
- **AIS-Messages**: from="AIS-Transponder", to="Serial-Ethernet-Converter", protocol="NMEA", is_encrypted=False, is_authenticated=False
- **AIS-Reception**: from="Other-Ship-AIS", to="AIS-Transponder", protocol="VHF", is_encrypted=False, is_authenticated=False
- **GNSS-Signal**: from="GNSS-Satellites", to="Position-Receiver", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **Officer-to-Radar**: from="Deck Officer", to="Radar-Display", protocol="local", is_encrypted=False, is_authenticated=False
- **Officer-to-Workstation**: from="Deck Officer", to="Bridge-Workstation", protocol="local", is_encrypted=False, is_authenticated=True
- **Workstation-Network**: from="Bridge-Workstation", to="ECDIS", protocol="Ethernet", is_encrypted=False, is_authenticated=False
- **ECDIS-Update**: from="Maintenance Technician", to="ECDIS", protocol="USB", is_encrypted=False, is_authenticated=True, description="Periodic chart and software update"

## Protocol Styles
- **ASTERIX**: color=slateblue, line_style=solid
- **Ethernet**: color=steelblue, line_style=solid
- **GNSS**: color=goldenrod, line_style=dotted
- **NMEA**: color=teal, line_style=solid
- **VHF**: color=crimson, line_style=dotted
