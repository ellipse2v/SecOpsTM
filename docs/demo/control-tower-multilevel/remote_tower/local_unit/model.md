<!--
Source: SESAR JU, "Remote and Virtual Tower Security Risk Assessment", project 16.06.02,
edition 00.00.02 (EUROCONTROL SESAR Security Team), SESAR Solution 71:
https://sesarju.eu/sites/default/files/documents/solution/Sol71%203c_Single_Remote_Tower_Security_Assessment_Report.pdf
Servers are the supporting assets of the "Local unit" with the report's names (SA9.1 camera "N",
SA22 monitoring proxy/node, SA28 aerodrome equipment communications network). The report's
"Runway Approach Lights, Centre line, taxiway and stand route lighting" (SA7.1) is shared with the
conventional tower, so it is the Airfield-Lighting-System of ../../main.md, driven from here
through the protocol converters. Flows follow the report's description; it gives no flow list.
Level 2 of threatModel_Template/projects/control_tower: the Local-Unit node of ../model.md.
-->

# System Model: Remote tower local unit (aerodrome)

## Description
Equipment of the remote tower at the aerodrome. Fixed cameras (A/D visualisation system, camera
"N") and a pan-tilt-zoom unit with the binocular view film the manoeuvring area; a visual tracking
unit per camera builds visual tracks. Specific protocol converters and a data concentrator collect
the aerodrome sensors and drive the lighting. A radio gateway and a contingency VCS connect the
aerodrome radios. A monitoring proxy reports the status of every asset. Everything leaves through
the WAN connection to the remote tower centre.

## Context
bom_directory = BOM

## Boundaries
- **Camera Mast**: isTrusted=False
- **Local Equipment Shelter**: isTrusted=True

## Actors
- **Airport Personnel ROT**: boundary="Local Equipment Shelter", isTrusted=True
- **Local Technician**: boundary="Local Equipment Shelter", isTrusted=True

## Servers
- **A-D-Visualisation-Camera-N**: type="ip-camera", boundary="Camera Mast", machine=embedded, integrity="critical", availability="critical", description="A/D visualisation system, camera N (SA9.1): fixed panoramic cameras"
- **PTZ-Unit**: type="ptz-camera", boundary="Camera Mast", machine=embedded, integrity="high", description="Pan-tilt-zoom camera unit"
- **Binocular-View**: type="ptz-camera", boundary="Camera Mast", machine=embedded, description="Zoom view replacing the controller's binoculars"
- **Visual-Tracking-Unit**: type="server", boundary="Local Equipment Shelter", machine=embedded, integrity="high", description="Visual tracking unit VTU, unique per camera, creates visual tracks"
- **Aerodrome-Equipment-Communications-Network**: type="switch", boundary="Local Equipment Shelter", machine=physical, availability="critical", description="Aerodrome equipment communications network (SA28)"
- **Local-Network-Infrastructure-APT**: type="switch", boundary="Local Equipment Shelter", machine=physical, description="Local network infrastructure at the airport"
- **Specific-Protocol-Converters**: type="serial-gateway", boundary="Local Equipment Shelter", machine=embedded, integrity="critical", description="Specific protocol converters (APT): lighting, sensors and legacy interfaces"
- **Data-Concentrator-APT**: type="iot-gateway", boundary="Local Equipment Shelter", machine=embedded, integrity="high", description="Data concentrator (APT) for aerodrome sensors and surveillance"
- **Monitoring-Proxy-Node**: type="management-server", boundary="Local Equipment Shelter", machine=embedded, description="Monitoring proxy/node (APT) (SA22), reports asset status to the technical supervision"
- **Radio-Gateway-APT**: type="radio-transceiver", boundary="Local Equipment Shelter", machine=embedded, integrity="critical", availability="critical", description="Radio gateway (APT) towards the aerodrome VHF radios"
- **Contingency-VCS-APT**: type="voice-switch", boundary="Local Equipment Shelter", machine=embedded, availability="high", description="Contingency voice communication system (APT)"
- **Telephone-Landlines**: type="telephone-line", boundary="Local Equipment Shelter", machine=physical, availability="high", description="Telephone landlines (not AFTN) to airport services"
- **FIS-Display-APT**: type="display", boundary="Local Equipment Shelter", machine=physical, description="FIS for display and update of met and operational flight information"
- **WAN-Connection**: type="router", boundary="Local Equipment Shelter", machine=physical, availability="critical", description="WAN connection, local end"

## Data
- **Video-Stream**: classification="RESTRICTED"
- **Camera-Commands**: classification="RESTRICTED"
- **Surveillance-Data**: classification="PUBLIC"
- **Voice-Clearances**: classification="RESTRICTED"
- **MET-Data**: classification="PUBLIC"
- **Lighting-Commands**: classification="RESTRICTED"

## Dataflows
- **Camera-to-VTU**: from="A-D-Visualisation-Camera-N", to="Visual-Tracking-Unit", protocol="RTP", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **Camera-to-Network**: from="A-D-Visualisation-Camera-N", to="Aerodrome-Equipment-Communications-Network", protocol="RTP", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **PTZ-to-Network**: from="PTZ-Unit", to="Aerodrome-Equipment-Communications-Network", protocol="RTP", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **Binocular-to-Network**: from="Binocular-View", to="Aerodrome-Equipment-Communications-Network", protocol="RTP", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **VTU-to-Network**: from="Visual-Tracking-Unit", to="Aerodrome-Equipment-Communications-Network", protocol="TCP", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **Network-to-PTZ**: from="Aerodrome-Equipment-Communications-Network", to="PTZ-Unit", protocol="ONVIF", data="Camera-Commands", is_encrypted=False, is_authenticated=False
- **Network-to-Binocular**: from="Aerodrome-Equipment-Communications-Network", to="Binocular-View", protocol="ONVIF", data="Camera-Commands", is_encrypted=False, is_authenticated=False
- **Network-to-WAN**: from="Aerodrome-Equipment-Communications-Network", to="WAN-Connection", protocol="IP", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **WAN-to-Network**: from="WAN-Connection", to="Aerodrome-Equipment-Communications-Network", protocol="IP", data="Camera-Commands", is_encrypted=False, is_authenticated=False
- **WAN-to-Local-Infrastructure**: from="WAN-Connection", to="Local-Network-Infrastructure-APT", protocol="IP", is_encrypted=False, is_authenticated=False
- **Local-Infrastructure-to-WAN**: from="Local-Network-Infrastructure-APT", to="WAN-Connection", protocol="IP", is_encrypted=False, is_authenticated=False
- **Local-Infrastructure-to-Converters**: from="Local-Network-Infrastructure-APT", to="Specific-Protocol-Converters", protocol="TCP", data="Lighting-Commands", is_encrypted=False, is_authenticated=False
- **Concentrator-to-Local-Infrastructure**: from="Data-Concentrator-APT", to="Local-Network-Infrastructure-APT", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **Local-Infrastructure-to-Radio-Gateway**: from="Local-Network-Infrastructure-APT", to="Radio-Gateway-APT", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Radio-Gateway-to-Local-Infrastructure**: from="Radio-Gateway-APT", to="Local-Network-Infrastructure-APT", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Radio-Gateway-to-Contingency-VCS**: from="Radio-Gateway-APT", to="Contingency-VCS-APT", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Contingency-VCS-to-Radio-Gateway**: from="Contingency-VCS-APT", to="Radio-Gateway-APT", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Contingency-VCS-to-Landlines**: from="Contingency-VCS-APT", to="Telephone-Landlines", protocol="analog", is_encrypted=False, is_authenticated=False
- **Concentrator-to-FIS**: from="Data-Concentrator-APT", to="FIS-Display-APT", protocol="TCP", data="MET-Data", is_encrypted=False, is_authenticated=False
- **FIS-to-Concentrator**: from="FIS-Display-APT", to="Data-Concentrator-APT", protocol="TCP", data="MET-Data", is_encrypted=False, is_authenticated=False
- **Monitoring-to-Network**: from="Monitoring-Proxy-Node", to="Aerodrome-Equipment-Communications-Network", protocol="SNMP", is_encrypted=False, is_authenticated=False
- **Monitoring-to-Local-Infrastructure**: from="Monitoring-Proxy-Node", to="Local-Network-Infrastructure-APT", protocol="SNMP", is_encrypted=False, is_authenticated=False
- **Personnel-to-Contingency-VCS**: from="Airport Personnel ROT", to="Contingency-VCS-APT", protocol="local", is_encrypted=False, is_authenticated=True
- **Technician-to-Monitoring**: from="Local Technician", to="Monitoring-Proxy-Node", protocol="local", is_encrypted=False, is_authenticated=True

## Protocol Styles
- **RTP**: color=orange, line_style=solid
- **ONVIF**: color=orange, line_style=dashed
- **IP**: color=darkred, line_style=solid
- **TCP**: color=steelblue, line_style=solid
- **ASTERIX**: color=slateblue, line_style=solid
- **ED-137**: color=purple, line_style=solid
- **SNMP**: color=gray, line_style=dashed
- **analog**: color=gray, line_style=dotted
