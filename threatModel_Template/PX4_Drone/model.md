<!--
Source: Kim et al., "Enhancing UAV Security through Comprehensive Vulnerability Analysis and an
ARM PSA-Based Architecture", Technical Gazette 32(5), 2025, https://doi.org/10.17559/TV-20241210002187
Built from section 2 (architecture, figures 1 to 5) only, not from its attack tables.
Expected threats: tooling/eval/fixtures/aviation/px4_drone/ground_truth.yaml
-->

# System Model: PX4 drone system

## Description
Drone running the PX4 autopilot, flown with a remote controller or from a ground control station
on a smartphone or a laptop over MAVLink, with a mission computer, a central mission server and
a firmware update server.

## Boundaries
- **Airborne**: isTrusted=True
- **Field Operations**: isTrusted=True
- **Satellites**: isTrusted=False
- **Operator Network**: isTrusted=True
- **Manufacturer Network**: isTrusted=False

## Actors
- **Drone Pilot**: boundary="Field Operations", isTrusted=True
- **UAV Developer**: boundary="Manufacturer Network", isTrusted=True

## Servers
- **Flight-Control-Board**: type="drone", boundary="Airborne", machine=embedded, description="PX4 autopilot firmware on NuttX: flight control, drivers, uORB message bus, parameter and log storage"
- **Mission-Computer**: type="drone", boundary="Airborne", machine=embedded, description="Companion computer for camera, payload and autonomous tasks"
- **GPS-Receiver**: type="sensor", boundary="Airborne", machine=embedded, description="Gives position to the flight control board"
- **Flight-Sensors**: type="sensor", boundary="Airborne", machine=embedded, description="IMU, barometer, anemometer, optical flow"
- **Motor-Controllers**: type="actuator", boundary="Airborne", machine=embedded, description="Electronic speed controllers and motors"
- **Remote-Controller**: type="remote-controller", boundary="Field Operations", machine=embedded, description="Handheld radio controller paired with the drone"
- **Smartphone-GCS**: type="mobile", boundary="Field Operations", machine=physical, description="Ground control application on a smartphone with its own GPS"
- **Laptop-GCS**: type="workstation", boundary="Field Operations", machine=physical, description="Ground control software on a laptop: mission planning, monitoring, data analysis"
- **GNSS-Satellites**: type="satellite", boundary="Satellites", machine=embedded, description="GNSS constellation"
- **Mission-Server**: type="server", boundary="Operator Network", machine=physical, description="Mission planning and coordination of several drones"
- **Update-Server**: type="server", boundary="Manufacturer Network", machine=physical, internet_facing=True, description="Publishes drone firmware and ground control applications"

## Data
- **Flight-Commands**: classification="RESTRICTED"
- **Telemetry-and-Video**: classification="RESTRICTED"
- **Firmware**: classification="RESTRICTED"

## Dataflows
- **Pilot-to-RC**: from="Drone Pilot", to="Remote-Controller", protocol="local", is_encrypted=False, is_authenticated=False
- **Pilot-to-Smartphone**: from="Drone Pilot", to="Smartphone-GCS", protocol="local", is_encrypted=False, is_authenticated=True
- **Pilot-to-Laptop**: from="Drone Pilot", to="Laptop-GCS", protocol="local", is_encrypted=False, is_authenticated=True
- **RC-Link**: from="Remote-Controller", to="Flight-Control-Board", protocol="RF", data="Flight-Commands", is_encrypted=False, is_authenticated=False
- **Smartphone-Commands**: from="Smartphone-GCS", to="Flight-Control-Board", protocol="MAVLink", data="Flight-Commands", is_encrypted=False, is_authenticated=False, description="MAVLink over Wi-Fi, message signing optional"
- **Laptop-Commands**: from="Laptop-GCS", to="Flight-Control-Board", protocol="MAVLink", data="Flight-Commands", is_encrypted=False, is_authenticated=False, description="MAVLink over telemetry radio, message signing optional"
- **Telemetry-to-Laptop**: from="Flight-Control-Board", to="Laptop-GCS", protocol="MAVLink", data="Telemetry-and-Video", is_encrypted=False, is_authenticated=False
- **Video-to-Smartphone**: from="Mission-Computer", to="Smartphone-GCS", protocol="WiFi", data="Telemetry-and-Video", is_encrypted=False, is_authenticated=False
- **Mission-to-FCB**: from="Mission-Computer", to="Flight-Control-Board", protocol="MAVLink", data="Flight-Commands", is_encrypted=False, is_authenticated=False
- **GNSS-to-Drone**: from="GNSS-Satellites", to="GPS-Receiver", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **GNSS-to-Smartphone**: from="GNSS-Satellites", to="Smartphone-GCS", protocol="GNSS", is_encrypted=False, is_authenticated=False
- **GPS-to-FCB**: from="GPS-Receiver", to="Flight-Control-Board", protocol="serial", is_encrypted=False, is_authenticated=False
- **Sensors-to-FCB**: from="Flight-Sensors", to="Flight-Control-Board", protocol="I2C", is_encrypted=False, is_authenticated=False
- **FCB-to-Motors**: from="Flight-Control-Board", to="Motor-Controllers", protocol="PWM", is_encrypted=False, is_authenticated=False
- **Mission-Plans**: from="Mission-Server", to="Laptop-GCS", protocol="HTTPS", data="Flight-Commands", is_encrypted=True, is_authenticated=True
- **Developer-to-Update-Server**: from="UAV Developer", to="Update-Server", protocol="HTTPS", data="Firmware", is_encrypted=True, is_authenticated=True
- **Firmware-Download**: from="Update-Server", to="Laptop-GCS", protocol="HTTPS", data="Firmware", is_encrypted=True, is_authenticated=False
- **App-Download**: from="Update-Server", to="Smartphone-GCS", protocol="HTTPS", is_encrypted=True, is_authenticated=False
- **Firmware-Install**: from="Laptop-GCS", to="Flight-Control-Board", protocol="USB", data="Firmware", is_encrypted=False, is_authenticated=False

## Protocol Styles
- **GNSS**: color=goldenrod, line_style=dotted
- **HTTPS**: color=darkgreen, line_style=solid
- **MAVLink**: color=purple, line_style=solid
- **RF**: color=crimson, line_style=dotted
- **WiFi**: color=darkorange, line_style=dotted
