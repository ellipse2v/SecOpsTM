<!--
Sources:
- MITRE, "Detection Engineering in Industrial Control Systems. Ukraine 2016 Attack:
  Sandworm Team and Industroyer Case Study" (2022),
  https://www.mitre.org/sites/default/files/2022-04/pr-22-0094-detection-engineering-in-industrial-control-systems-ukraine-2016-attack-case-study.pdf
  (IT network, ICS enterprise layer with Windows Server 2003 SQL/historian hosts, ICS
  endpoints that talk to RTUs and breakers over IEC 60870-5-101/104, IEC 61850 and OPC DA,
  Siemens protection relays)
- INL, "Precursor analysis report: Industroyer targeting Ukraine electric power transport
  utility (Ukrenergo) 2016", https://www.osti.gov/biblio/3030053
- INL CyOTE, "Case Study: Industroyer2" (2022 attack on a Ukrainian high-voltage substation operator),
  https://cyote.inl.gov/content/uploads/24/2025/12/CyOTE-Case-Study_Industroyer2.pdf
- MITRE ATT&CK campaigns C0025 (2016) and C0034 (2022),
  https://attack.mitre.org/campaigns/C0025/ and https://attack.mitre.org/campaigns/C0034/
- Ground truth: tooling/eval/fixtures/ukraine/ukraine_2016/ and ukraine_2022/
This model describes the architecture only. The incidents' techniques were not used to
build it, so that it can serve as a benchmark.
-->

# System Model: Power transmission operator and substation (Ukraine, 2016 and 2022)

## Description
Generic reconstruction of an electricity transmission operator of the kind attacked in
December 2016 (Kyiv, Industroyer) and April 2022 (Industroyer2): a corporate IT network
with a Windows domain and a VPN, an ICS enterprise layer with its own domain controller,
SQL/historian servers and the ICS workstations that run the control software, an OPC server,
and substations whose RTUs, protection relays and breakers are reached over IEC 60870-5-104,
IEC 61850 and serial IEC 60870-5-101 links.

Its expected techniques are in tooling/eval/fixtures/ukraine (`python -m tooling.eval.ukraine_benchmark`).

## Context
gdaf_context = context/transmission_context.yaml

## Boundaries
- **Internet**: isTrusted=False, traversal_difficulty=low
- **Corporate IT Network**: isTrusted=True, traversal_difficulty=low
- **ICS Enterprise Network**: isTrusted=True, traversal_difficulty=medium
- **Substation Network**: isTrusted=True, traversal_difficulty=medium

## Actors
- **Remote Attacker**: boundary="Internet", authenticity=none, isTrusted=False
- **IT Employee**: boundary="Corporate IT Network", authenticity=credentials, isTrusted=True
- **Grid Operator**: boundary="ICS Enterprise Network", authenticity=credentials, isTrusted=True

## Servers
- **Corporate-Workstations**: type="workstation", boundary="Corporate IT Network"
- **Corporate-Domain-Controller**: type="domain-controller", boundary="Corporate IT Network", credentials_stored=True
- **Remote-Access-VPN**: type="vpn-gateway", boundary="Corporate IT Network", internet_facing=True, credentials_stored=True
- **ICS-Domain-Controller**: type="domain-controller", boundary="ICS Enterprise Network", credentials_stored=True
- **SQL-Historian-Server**: type="data-historian", boundary="ICS Enterprise Network", credentials_stored=True
- **ICS-Workstation**: type="engineering-workstation", boundary="ICS Enterprise Network"
- **OPC-Server**: type="scada", boundary="ICS Enterprise Network"
- **Substation-RTU**: type="rtu", boundary="Substation Network"
- **Protection-Relay**: type="ied", boundary="Substation Network"
- **Serial-Breaker-Gateway**: type="serial-gateway", boundary="Substation Network"

## Dataflows
- **Internet-to-VPN**: from="Remote Attacker", to="Remote-Access-VPN", protocol="HTTPS", is_encrypted=True, is_authenticated=False
- **Employee-Workstation**: from="IT Employee", to="Corporate-Workstations", protocol="HTTPS", is_encrypted=True, is_authenticated=True
- **Workstation-to-Domain**: from="Corporate-Workstations", to="Corporate-Domain-Controller", protocol="Kerberos", is_encrypted=True, is_authenticated=True
- **Workstation-to-VPN**: from="Corporate-Workstations", to="Remote-Access-VPN", protocol="HTTPS", is_encrypted=True, authentication="credentials"
- **VPN-to-Historian**: from="Remote-Access-VPN", to="SQL-Historian-Server", protocol="SQL", is_encrypted=False, authentication="credentials"
- **Historian-to-ICS-Workstation**: from="SQL-Historian-Server", to="ICS-Workstation", protocol="SMB", is_encrypted=False, authentication="credentials"
- **ICS-Workstation-to-Domain**: from="ICS-Workstation", to="ICS-Domain-Controller", protocol="Kerberos", is_encrypted=True, is_authenticated=True
- **Operator-Console**: from="Grid Operator", to="ICS-Workstation", protocol="RDP", is_encrypted=True, authentication="credentials"
- **Workstation-to-OPC**: from="ICS-Workstation", to="OPC-Server", protocol="OPC-DA", is_encrypted=False, is_authenticated=False
- **Workstation-to-RTU**: from="ICS-Workstation", to="Substation-RTU", protocol="IEC-104", is_encrypted=False, is_authenticated=False
- **Workstation-to-Relay**: from="ICS-Workstation", to="Protection-Relay", protocol="IEC-61850", is_encrypted=False, is_authenticated=False
- **RTU-to-Breakers**: from="Substation-RTU", to="Serial-Breaker-Gateway", protocol="IEC-101", is_encrypted=False, is_authenticated=False

## Data
- **Breaker-Commands**: classification="SENSITIVE"
- **Domain-Credentials**: classification="SECRET"
