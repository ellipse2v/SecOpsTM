# Stateful attack paths and the corrections that cut the most of them (2026-12-12)

Measured without an LLM on main 8ae925f + this change, `python -m tooling.eval.path_quality`
and `threat_analysis.core.remediation.plan` on every template with a GDAF context.
The held-out space cases (ROSAT, OPS-SAT) are left out of this table, as is the debate smoke test.

## What changed

- **Controls take techniques away** (`control_gates` in `config/technique_states.yaml`):
  no AiTM or sniffing on an encrypted dataflow, no brute force on an MFA server. Before,
  a hop could always "get an account" by brute force or AiTM, so no control could close a path.
- **Infeasible routes are dropped**: a route where some hop cannot get its lead technique's
  preconditions is not an attack path (`AttackScenario.feasible`, `GDAFEngine.infeasible_paths`).
- **Remediation plan** (`core/remediation.py`): the 3 corrections (MFA, authenticate or
  encrypt a dataflow, patch, detection) that cut the most paths, each measured by replaying the
  stateful engine, then verified by a full new search with the three applied.

## Effect on the existing paths

Path quality is unchanged or better (unmet preconditions stay at 0 on every template). On
UAV_Drone_System brute force disappears from MFA-protected hops (T1110 9 leads → 4, replaced by
phishing). LLM_RAG_Application loses one route that became infeasible (77 → 76 scenarios).
The SpaceSec, Ukraine ICS, ACSE-Eval, aviation and web benchmarks give exactly the same scores
as before.

## Remediation plan per template

*Basis*: which paths count (`unacceptable` = above `acceptable_risk_score`, `high` = HIGH or
above when none is unacceptable, `all` = no threshold, only infeasibility cuts).
*Estimated*: share cut, counting the paths each correction cuts on its own on the existing routes.
*Verified*: share cut after a full new search with the 3 corrections applied. *New routes*:
paths the attacker switches to after the corrections.

| Template | Basis | Paths | Estimated | Verified | New routes | Objectives closed | Corrections |
|---|---|---|---|---|---|---|---|
| Advanced_Cloud_WebApp | unacceptable | 3 | 67% | 100% | 0 | 2 | Authenticate dataflow CICDToProductSvc; Authenticate dataflow DevOpsToCICD; Patch the known CVEs of CI/CD Server |
| CI_CD_Pipeline | unacceptable | 7 | 100% | 86% | 0 | 2 | Raise detection on ArtifactRegistry to high; Patch the known CVEs of Git Repository; Authenticate dataflow Webhook Trigger |
| Cloud_Native_Architecture | high | 6 | 83% | 100% | 0 | 4 | Authenticate dataflow API Request; Authenticate dataflow Function Invocation; Authenticate dataflow Client Request |
| Data_Warehouse_Data_Lake | unacceptable | 7 | 86% | 86% | 0 | 2 | Authenticate dataflow Load to Raw Storage; Encrypt dataflow Access Raw Data; Patch the known CVEs of DataLakehouse |
| IP_Camera_Surveillance | unacceptable | 3 | 67% | 100% | 0 | 1 | Patch the known CVEs of RTSP-Relay; Encrypt dataflow Thermal-to-NVR; Patch the known CVEs of NVR-Main |
| IoT | unacceptable | 16 | 31% | 31% | 0 | 0 | Authenticate dataflow Admin to Device Mgmt; Authenticate dataflow Local Maintenance; Authenticate dataflow Sensor Data |
| Kubernetes_Helm_Cluster | high | 3 | 67% | 67% | 0 | 0 | Authenticate dataflow Developer kubectl; Authenticate dataflow CI/CD Helm Deploy; Raise detection on kube-apiserver to high |
| LLM_RAG_Application | unacceptable | 3 | 33% | 33% | 0 | 0 | Authenticate dataflow Load Chat UI; Enforce MFA on API Gateway |
| Microservices_Architecture | high | 8 | 25% | 100% | 0 | 4 | Authenticate dataflow API Request; Authenticate dataflow Client Request; Authenticate dataflow Sync Request |
| Mobile_Application | unacceptable | 4 | 100% | 100% | 0 | 3 | Authenticate dataflow API Data Request; Authenticate dataflow Auth Request; Authenticate dataflow Payment Request |
| On-Prem_Enterprise_Network | unacceptable | 26 | 27% | 38% | 1 | 0 | Patch the known CVEs of Jump Server; Patch the known CVEs of Core Database Cluster; Patch the known CVEs of SIEM Server |
| Power_Distribution_Utility | high | 5 | 0% | 80% | 0 | 1 | Authenticate dataflow VPN-to-DMS; Raise detection on SCADA-DMS-Server to high; Raise detection on Remote-Access-VPN to high |
| Power_Transmission_Substation | high | 5 | 0% | 60% | 0 | 1 | Authenticate dataflow VPN-to-Historian; Authenticate dataflow Historian-to-ICS-Workstation; Authenticate dataflow Workstation-to-RTU |
| Satellite_Broadband_Network | all | 6 | 0% | 0% | 0 | 0 | Raise detection on Remote-Access-VPN to high; Raise detection on Network-Management-Server to high; Encrypt dataflow NMS-to-Command |
| Satellite_Ground_Segment | unacceptable | 12 | 50% | 50% | 0 | 0 | Raise detection on TTC-Frontend to high; Raise detection on TLM-Receiver to high; Patch the known CVEs of TLM-Receiver |
| Serverless_AWS_Lambda | high | 6 | 67% | 67% | 0 | 0 | Encrypt dataflow WebSocket to Handler; Raise detection on Lambda — API Handler to high; Authenticate dataflow Handler to SQS |
| Simple_Monolithic_Web_Application | unacceptable | 5 | 0% | 100% | 0 | 3 | Authenticate dataflow Web Request; Authenticate dataflow HTTP/S Request; Patch the known CVEs of LoadBalancer |
| Spacecraft_Flight_Software | all | 2 | 0% | 0% | 0 | 0 | Authenticate dataflow Internal-Bus; Encrypt dataflow Internal-Bus; Raise detection on Spacecraft-Communication-Module to high |
| Three_Tier_Architecture | unacceptable | 1 | 100% | 100% | 0 | 1 | Patch the known CVEs of WebServer |
| Traditional_Enterprise_Network | unacceptable | 3 | 0% | 0% | 0 | 0 | Patch the known CVEs of DomainController; Encrypt dataflow User Authentication; Encrypt dataflow Admin Management |
| UAV_Drone_System | unacceptable | 15 | 87% | 80% | 1 | 1 | Enforce MFA on RC Plus Controller; Authenticate dataflow Firmware Update OTA; Enforce MFA on Aircraft Flight Controller |
| Zero_Trust | unacceptable | 7 | 57% | 86% | 0 | 3 | Patch the known CVEs of Policy Engine; Authenticate dataflow Auth Request; Authenticate dataflow Access Request |

## Limits

- Every server defaults to `mfa_enabled=True`, so "Enforce MFA" only shows up where a model
  says `mfa_enabled=False`.
- Exploitation (T1190, T1210) is never blocked: at design time an unknown vulnerability is
  always possible. Patching only removes the known CVEs' exploit prior and CVE technique boost,
  so it lowers risk rather than closing a path.
- When no path is above a threshold (`all`), only infeasibility cuts a path, which is rare:
  the plan then ranks corrections by the risk they remove.
- "Authenticate dataflow" can be proposed for a user's public flow (a login on the public
  site), which is not always possible. The attacker's own flow is never proposed.
