<!--
Sources:
- INL CyOTE, "Case Study: Ukraine 2015" (30 June 2022),
  https://cyote.inl.gov/content/uploads/24/2025/12/CyOTE-Case-Study_Ukraine-2015.pdf
  (business network, domain controllers, VPN into the SCADA network without two-factor
  authentication, DMS servers and HMIs, serial-to-Ethernet converters to substations, UPS)
- E-ISAC / SANS ICS, "Analysis of the Cyber Attack on the Ukrainian Power Grid" (18 March 2016)
- MITRE ATT&CK campaign C0028 "2015 Ukraine Electric Power Attack",
  https://attack.mitre.org/campaigns/C0028/
- Ground truth: tooling/eval/fixtures/ukraine/ukraine_2015/ground_truth.yaml
This model describes the architecture only. The incident's techniques were not used to
build it, so that it can serve as a benchmark.
-->

# System Model: Regional power distribution utility (Ukraine, December 2015)

## Description
Generic reconstruction of a regional electricity distribution company of the kind attacked
on 23 December 2015 in western Ukraine: a corporate business network with e-mail and a
Windows domain, a VPN that lets staff reach the SCADA network of the control centre, a
distribution management system (DMS) operated from dispatcher HMIs, uninterruptible power
supplies for the control centre, a telephone call centre for customers, and serial-to-Ethernet
converters that connect the control centre to the RTUs and breakers of the substations.

Its expected techniques are in tooling/eval/fixtures/ukraine (`python -m tooling.eval.ukraine_benchmark`).

## Context
gdaf_context = context/ukraine2015_context.yaml

## Boundaries
- **Internet**: isTrusted=False, traversal_difficulty=low
- **Corporate Network**: isTrusted=True, traversal_difficulty=low
- **SCADA Control Centre**: isTrusted=True, traversal_difficulty=medium
- **Substations**: isTrusted=True, traversal_difficulty=medium

## Actors
- **Remote Attacker**: boundary="Internet", authenticity=none, isTrusted=False
- **Office Employee**: boundary="Corporate Network", authenticity=credentials, isTrusted=True
- **Dispatcher**: boundary="SCADA Control Centre", authenticity=credentials, isTrusted=True
- **Customer**: boundary="Internet", authenticity=none, isTrusted=False

## Servers
- **Corporate-Mail-Server**: type="mail-server", boundary="Corporate Network", internet_facing=True
- **Office-Workstations**: type="workstation", boundary="Corporate Network"
- **Corporate-Domain-Controller**: type="domain-controller", boundary="Corporate Network", credentials_stored=True
- **Remote-Access-VPN**: type="vpn-gateway", boundary="Corporate Network", internet_facing=True, credentials_stored=True
- **Call-Centre-Telephony**: type="server", boundary="Corporate Network", internet_facing=True
- **SCADA-DMS-Server**: type="scada", boundary="SCADA Control Centre", credentials_stored=True
- **Dispatcher-HMI**: type="scada", boundary="SCADA Control Centre"
- **Control-Centre-UPS**: type="ups", boundary="SCADA Control Centre"
- **Serial-to-Ethernet-Converter**: type="serial-gateway", boundary="Substations"
- **Substation-RTU**: type="rtu", boundary="Substations"
- **Breaker-Controller**: type="ied", boundary="Substations"

## Dataflows
- **Inbound-Email**: from="Remote Attacker", to="Corporate-Mail-Server", protocol="SMTP", is_encrypted=False, is_authenticated=False
- **Mail-to-Workstation**: from="Corporate-Mail-Server", to="Office-Workstations", protocol="SMTP", is_encrypted=False, is_authenticated=True
- **Employee-Office-Work**: from="Office Employee", to="Office-Workstations", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Workstation-to-Domain**: from="Office-Workstations", to="Corporate-Domain-Controller", protocol="Kerberos", is_encrypted=True, is_authenticated=True
- **VPN-Login**: from="Office Employee", to="Remote-Access-VPN", protocol="IPsec", is_encrypted=True, authentication="credentials"
- **Internet-to-VPN**: from="Remote Attacker", to="Remote-Access-VPN", protocol="IPsec", is_encrypted=True, is_authenticated=False
- **VPN-to-DMS**: from="Remote-Access-VPN", to="SCADA-DMS-Server", protocol="RDP", is_encrypted=True, authentication="credentials"
- **Dispatcher-Console**: from="Dispatcher", to="Dispatcher-HMI", protocol="RDP", is_encrypted=True, authentication="credentials"
- **HMI-to-DMS**: from="Dispatcher-HMI", to="SCADA-DMS-Server", protocol="TCP", is_encrypted=False, is_authenticated=True
- **DMS-to-Converter**: from="SCADA-DMS-Server", to="Serial-to-Ethernet-Converter", protocol="IEC-104", is_encrypted=False, is_authenticated=False
- **Converter-to-RTU**: from="Serial-to-Ethernet-Converter", to="Substation-RTU", protocol="Serial", is_encrypted=False, is_authenticated=False
- **RTU-to-Breaker**: from="Substation-RTU", to="Breaker-Controller", protocol="IEC-101", is_encrypted=False, is_authenticated=False
- **DMS-to-UPS-Management**: from="SCADA-DMS-Server", to="Control-Centre-UPS", protocol="HTTP", is_encrypted=False, authentication="credentials"
- **Customer-Calls**: from="Customer", to="Call-Centre-Telephony", protocol="SIP", is_encrypted=False, is_authenticated=False

## Data
- **Breaker-Commands**: classification="SENSITIVE"
- **Domain-Credentials**: classification="SECRET"
