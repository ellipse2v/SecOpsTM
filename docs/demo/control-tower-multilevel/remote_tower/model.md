<!--
Source: SESAR JU, "Remote and Virtual Tower Security Risk Assessment", project 16.06.02,
edition 00.00.02 (EUROCONTROL SESAR Security Team), SESAR Solution 71, connection model 2
(all data routed from the source):
https://sesarju.eu/sites/default/files/documents/solution/Sol71%203c_Single_Remote_Tower_Security_Assessment_Report.pdf
Servers are the supporting assets of the "RTC unit" with the report's names. The report gives the
assets and the 22 threats it assessed (see ../README.md), not the dataflows: the flows below follow
the report's description (video and sensor data routed over the WAN from the local unit).
Level 1 of threatModel_Template/projects/control_tower: the Remote-Tower-Centre node of ../main.md.
The local unit at the aerodrome is detailed in ./local_unit (level 2).
-->

# System Model: Remote tower centre (RTC unit)

## Description
Remote tower centre that gives aerodrome control service from outside the airfield. The visual
reproduction of the out-of-the-window view (OTW display and audio) is rebuilt by the visualisation
servers from the camera streams of the local unit. The central tracking unit is the common gateway
for all site sensors. The standard functions give communication, information and control, flight
data display, AIS and alarms. All data from the local unit comes over a wide-area network link.

## Context
bom_directory = BOM

## Boundaries
- **RTC Operations Room**: isTrusted=True
- **RTC Equipment Room**: isTrusted=True
- **Wide Area Network**: isTrusted=False

## Actors
- **RTC Technician**: boundary="RTC Equipment Room", isTrusted=True

## Servers
- **Client-Controller-Working-Position**: type="controller-position", boundary="RTC Operations Room", machine=physical, integrity="critical", availability="critical", description="Client (Controller) Working Position"
- **OTW-Display**: type="display", boundary="RTC Operations Room", machine=physical, integrity="critical", availability="critical", description="Out-the-window display: panoramic screens rebuilt from the cameras"
- **OTW-Audio-Presentation**: type="display", boundary="RTC Operations Room", machine=physical, description="Out-the-window audio presentation of the aerodrome sounds"
- **Display-Screens-Other-Than-OTW**: type="display", boundary="RTC Operations Room", machine=physical, description="Display screens other than OTW: weather, flight data, technical status"
- **Phone-Communications**: type="voice-switch", boundary="RTC Operations Room", machine=physical, availability="high", description="Phone communications between ATCO/AFISO in RTF and the remotely controlled tower and airport"
- **Remote-Tower-Centre-Software**: type="app-server", boundary="RTC Equipment Room", machine=physical, integrity="critical", description="Remote tower centre software (and hardware): moves aerodrome services between positions"
- **Servers-for-Visualization**: type="server", boundary="RTC Equipment Room", machine=physical, integrity="critical", availability="critical", description="Servers for visualization: stitch the camera streams into the OTW view"
- **Central-Tracking-Unit**: type="server", boundary="RTC Equipment Room", machine=physical, integrity="critical", description="Central tracking unit CTU, common gateway for all site sensors"
- **Standard-Functions**: type="app-server", boundary="RTC Equipment Room", machine=physical, integrity="high", description="Communication, information and control, flight data display, AIS, accident, incident and distress alarms"
- **ATC-Voice-Data-Recording**: type="backup", boundary="RTC Equipment Room", machine=physical, confidentiality="high", description="ATC and voice data recording"
- **Technical-Supervision-Tool**: type="management-server", boundary="RTC Equipment Room", machine=physical, description="Technical supervision software tool (SA25)"
- **Wide-Area-Network-Link**: type="router", boundary="Wide Area Network", machine=physical, availability="critical", description="Wide-area network link, RTC end"
- **Local-Unit**: submodel=./local_unit/model.md, type="server", boundary="Wide Area Network", machine=physical, integrity="critical", availability="critical", description="Local unit at the aerodrome: cameras, PTZ, tracking, radio gateway, contingency VCS, data concentrator"

## Data
- **Video-Stream**: classification="RESTRICTED"
- **Surveillance-Data**: classification="PUBLIC"
- **Flight-Data**: classification="RESTRICTED"
- **Voice-Clearances**: classification="RESTRICTED"
- **MET-Data**: classification="PUBLIC"
- **Camera-Commands**: classification="RESTRICTED"

## Dataflows
- **Local-Unit-to-WAN**: from="Local-Unit", to="Wide-Area-Network-Link", from_component="WAN-Connection", protocol="IP-WAN", data="Video-Stream", is_encrypted=False, is_authenticated=False, description="Camera video, tracks, sensor data and voice from the aerodrome"
- **WAN-to-Local-Unit**: from="Wide-Area-Network-Link", to="Local-Unit", to_component="WAN-Connection", protocol="IP-WAN", data="Camera-Commands", is_encrypted=False, is_authenticated=False, description="PTZ commands, radio keying, lighting commands"
- **WAN-to-Visualization**: from="Wide-Area-Network-Link", to="Servers-for-Visualization", protocol="RTP", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **WAN-to-CTU**: from="Wide-Area-Network-Link", to="Central-Tracking-Unit", protocol="ASTERIX", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **WAN-to-Phone**: from="Wide-Area-Network-Link", to="Phone-Communications", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Phone-to-WAN**: from="Phone-Communications", to="Wide-Area-Network-Link", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Visualization-to-OTW**: from="Servers-for-Visualization", to="OTW-Display", protocol="DisplayPort", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **Visualization-to-Audio**: from="Servers-for-Visualization", to="OTW-Audio-Presentation", protocol="RTP", is_encrypted=False, is_authenticated=False
- **CTU-to-Visualization**: from="Central-Tracking-Unit", to="Servers-for-Visualization", protocol="TCP", data="Surveillance-Data", is_encrypted=False, is_authenticated=False, description="Labels and tracks overlaid on the OTW view"
- **CTU-to-RTC-Software**: from="Central-Tracking-Unit", to="Remote-Tower-Centre-Software", protocol="TCP", data="Surveillance-Data", is_encrypted=False, is_authenticated=False
- **RTC-Software-to-CWP**: from="Remote-Tower-Centre-Software", to="Client-Controller-Working-Position", protocol="TCP", is_encrypted=False, is_authenticated=True
- **CWP-to-RTC-Software**: from="Client-Controller-Working-Position", to="Remote-Tower-Centre-Software", protocol="TCP", data="Camera-Commands", is_encrypted=False, is_authenticated=True, description="PTZ commands, binocular view, lighting and frequency selection"
- **RTC-Software-to-WAN**: from="Remote-Tower-Centre-Software", to="Wide-Area-Network-Link", protocol="TCP", data="Camera-Commands", is_encrypted=False, is_authenticated=False
- **CWP-to-Phone**: from="Client-Controller-Working-Position", to="Phone-Communications", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Standard-Functions-to-Screens**: from="Standard-Functions", to="Display-Screens-Other-Than-OTW", protocol="TCP", data="Flight-Data", is_encrypted=False, is_authenticated=False
- **Standard-Functions-to-CWP**: from="Standard-Functions", to="Client-Controller-Working-Position", protocol="TCP", data="Flight-Data", is_encrypted=False, is_authenticated=True
- **Phone-to-Recording**: from="Phone-Communications", to="ATC-Voice-Data-Recording", protocol="ED-137", data="Voice-Clearances", is_encrypted=False, is_authenticated=False
- **Visualization-to-Recording**: from="Servers-for-Visualization", to="ATC-Voice-Data-Recording", protocol="RTP", data="Video-Stream", is_encrypted=False, is_authenticated=False
- **Supervision-to-WAN**: from="Technical-Supervision-Tool", to="Wide-Area-Network-Link", protocol="SNMP", is_encrypted=False, is_authenticated=False, description="Status monitoring of every supporting asset"
- **Supervision-to-RTC-Software**: from="Technical-Supervision-Tool", to="Remote-Tower-Centre-Software", protocol="SNMP", is_encrypted=False, is_authenticated=False
- **Technician-to-Supervision**: from="RTC Technician", to="Technical-Supervision-Tool", protocol="local", is_encrypted=False, is_authenticated=True

## Protocol Styles
- **IP-WAN**: color=darkred, line_style=solid
- **RTP**: color=orange, line_style=solid
- **ASTERIX**: color=slateblue, line_style=solid
- **ED-137**: color=purple, line_style=solid
- **TCP**: color=steelblue, line_style=solid
- **SNMP**: color=gray, line_style=dashed
- **DisplayPort**: color=black, line_style=solid
