<!--
Source: Chen et al., "An Analysis and Simulation of Security Risks in Radar Networks from the
Perspective of Cybersecurity", Sensors 25(17), 5239, 2025, https://doi.org/10.3390/s25175239
Built from its architecture (radar sites, fusion centre, links).
Expected threats: tooling/eval/fixtures/aviation/radar_network/ground_truth.yaml
-->

# System Model: Centralized radar network

## Description
Several radar sites send their plots to a fusion centre, which builds a unified air picture and
tells the sites where to look. Fixed sites use fibre, the mobile site uses a wireless link.

## Boundaries
- **Radar Sites**: isTrusted=True
- **Fusion Centre Site**: isTrusted=True

## Actors
- **Radar Operator**: boundary="Fusion Centre Site", isTrusted=True
- **Maintenance Technician**: boundary="Radar Sites", isTrusted=True

## Servers
- **Fixed-Radar**: type="radar", boundary="Radar Sites", machine=physical, description="Fixed radar site: detection and preprocessing"
- **Mobile-Radar**: type="radar", boundary="Radar Sites", machine=physical, description="Mobile radar site: detection and preprocessing"
- **Fusion-Centre**: type="server", boundary="Fusion Centre Site", machine=physical, description="Alignment, association and track filtering; unified track display"

## Data
- **Radar-Plots**: classification="RESTRICTED"
- **Detection-Orders**: classification="RESTRICTED"

## Dataflows
- **Fixed-Plots**: from="Fixed-Radar", to="Fusion-Centre", protocol="TCP", data="Radar-Plots", is_encrypted=False, is_authenticated=False, description="Fibre link"
- **Fixed-Feedback**: from="Fusion-Centre", to="Fixed-Radar", protocol="TCP", data="Detection-Orders", is_encrypted=False, is_authenticated=False, description="Fibre link"
- **Mobile-Plots**: from="Mobile-Radar", to="Fusion-Centre", protocol="Radio", data="Radar-Plots", is_encrypted=False, is_authenticated=False
- **Mobile-Feedback**: from="Fusion-Centre", to="Mobile-Radar", protocol="Radio", data="Detection-Orders", is_encrypted=False, is_authenticated=False
- **Operator-Display**: from="Radar Operator", to="Fusion-Centre", protocol="local", is_encrypted=False, is_authenticated=True
- **Radar-Maintenance**: from="Maintenance Technician", to="Fixed-Radar", protocol="Ethernet", is_encrypted=False, is_authenticated=True, description="Maintenance interface and software updates"

## Protocol Styles
- **Ethernet**: color=steelblue, line_style=solid
- **Radio**: color=crimson, line_style=dotted
- **TCP**: color=steelblue, line_style=solid
