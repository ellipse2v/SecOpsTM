# SecOpsTM — CLI combination matrix

Total: 124 cases — 122 OK, 2 unexpected

| Status | Case | Command | Exit | Expected | Files | Time (s) | Notes |
|---|---|---|---|---|---|---|---|
| ✅ | `cli_help` | `--help` | 0 | [0] | 0 | 0.5 |  |
| ✅ | `cli_version` | `--version` | 0 | [0] | 0 | 0.4 |  |
| ✅ | `cli_bad_arg` | `--output-format pdf` | 2 | [2] | 0 | 0.4 |  |
| ✅ | `cli_default_model_noai` | `--no-ai` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `template_Advanced_Cloud_WebApp` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai` | 0 | [0] | 19 | 2.4 |  |
| ✅ | `template_CI_CD_Pipeline` | `--model-file threatModel_Template/CI_CD_Pipeline/model.md --no-ai` | 0 | [0] | 20 | 2.4 |  |
| ✅ | `template_Cloud_Native_Architecture` | `--model-file threatModel_Template/Cloud_Native_Architecture/model.md --no-ai` | 0 | [0] | 20 | 2.4 |  |
| ✅ | `template_Data_Warehouse_Data_Lake` | `--model-file threatModel_Template/Data_Warehouse_Data_Lake/model.md --no-ai` | 0 | [0] | 23 | 2.4 |  |
| ✅ | `template_GDAF_Debate_Smoke_Test` | `--model-file threatModel_Template/GDAF_Debate_Smoke_Test/model.md --no-ai` | 0 | [0] | 13 | 2.2 |  |
| ✅ | `template_IP_Camera_Surveillance` | `--model-file threatModel_Template/IP_Camera_Surveillance/model.md --no-ai` | 0 | [0] | 16 | 2.3 |  |
| ✅ | `template_IoT` | `--model-file threatModel_Template/IoT/model.md --no-ai` | 0 | [0] | 34 | 2.3 |  |
| ✅ | `template_Kubernetes_Helm_Cluster` | `--model-file threatModel_Template/Kubernetes_Helm_Cluster/model.md --no-ai` | 0 | [0] | 21 | 2.4 |  |
| ✅ | `template_LLM_RAG_Application` | `--model-file threatModel_Template/LLM_RAG_Application/model.md --no-ai` | 0 | [0] | 97 | 3.5 |  |
| ✅ | `template_Microservices_Architecture` | `--model-file threatModel_Template/Microservices_Architecture/model.md --no-ai` | 0 | [0] | 20 | 2.3 |  |
| ✅ | `template_Mobile_Application` | `--model-file threatModel_Template/Mobile_Application/model.md --no-ai` | 0 | [0] | 22 | 2.2 |  |
| ✅ | `template_On-Prem_Enterprise_Network` | `--model-file threatModel_Template/On-Prem_Enterprise_Network/model.md --no-ai` | 0 | [0] | 39 | 3.0 |  |
| ✅ | `template_Satellite_Ground_Segment` | `--model-file threatModel_Template/Satellite_Ground_Segment/model.md --no-ai` | 0 | [0] | 72 | 2.6 |  |
| ✅ | `template_Serverless_AWS_Lambda` | `--model-file threatModel_Template/Serverless_AWS_Lambda/model.md --no-ai` | 0 | [0] | 22 | 2.5 |  |
| ✅ | `template_Simple_Monolithic_Web_Application` | `--model-file threatModel_Template/Simple_Monolithic_Web_Application/model.md --no-ai` | 0 | [0] | 17 | 2.1 |  |
| ✅ | `template_Three_Tier_Architecture` | `--model-file threatModel_Template/Three_Tier_Architecture/model.md --no-ai` | 0 | [0] | 16 | 2.1 |  |
| ✅ | `template_Traditional_Enterprise_Network` | `--model-file threatModel_Template/Traditional_Enterprise_Network/model.md --no-ai` | 0 | [0] | 15 | 2.1 |  |
| ✅ | `template_UAV_Drone_System` | `--model-file threatModel_Template/UAV_Drone_System/model.md --no-ai` | 0 | [0] | 22 | 2.7 |  |
| ✅ | `template_Zero_Trust` | `--model-file threatModel_Template/Zero_Trust/model.md --no-ai` | 0 | [0] | 20 | 2.4 |  |
| ✅ | `format_all` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format all` | 0 | [0] | 19 | 2.3 |  |
| ✅ | `format_html` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format html` | 0 | [0] | 11 | 2.1 |  |
| ✅ | `format_json` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `format_stix` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format stix` | 0 | [0] | 2 | 1.4 |  |
| ✅ | `stdout_json` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --stdout` | 0 | [0] | 11 | 2.3 | stdout is valid JSON |
| ✅ | `output_file_json` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json --output-file te` | 0 | [0] | 12 | 2.2 |  |
| ✅ | `output_file_html` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format html --output-file te` | 0 | [0] | 12 | 2.2 |  |
| ✅ | `output_file_all` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-file test_runs/2026-12-02/ca` | 0 | [0] | 20 | 2.2 |  |
| ✅ | `output_file_stix` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format stix --output-file te` | 0 | [0] | 2 | 1.4 |  |
| ✅ | `navigator` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --navigator` | 0 | [0] | 20 | 2.3 |  |
| ✅ | `sarif` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --sarif` | 0 | [0] | 20 | 2.3 |  |
| ✅ | `attack_flow` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --attack-flow` | 0 | [0] | 25 | 2.2 |  |
| ✅ | `all_extras` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --navigator --sarif --attack-flow` | 0 | [0] | 27 | 2.2 |  |
| ✅ | `json_plus_extras` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json --navigator --sa` | 0 | [0] | 19 | 2.2 |  |
| ✅ | `stdout_plus_extras` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --stdout --navigator --sarif` | 0 | [0] | 13 | 2.2 |  |
| ✅ | `loglevel_DEBUG` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json --log-level DEBU` | 0 | [0] | 11 | 2.3 |  |
| ✅ | `loglevel_INFO` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json --log-level INFO` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `loglevel_WARNING` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json --log-level WARN` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `loglevel_ERROR` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json --log-level ERRO` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `loglevel_CRITICAL` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --output-format json --log-level CRIT` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `implemented_mitigations` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --implemented-mitigations-file tests/` | 0 | [0] | 19 | 2.3 |  |
| ✅ | `cve_definitions` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --cve-definitions-file tests/cve_defi` | 0 | [0] | 19 | 2.3 |  |
| ✅ | `mitig_and_cve` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --implemented-mitigations-file tests/` | 0 | [0] | 19 | 2.5 |  |
| ❌ | `missing_mitig_file` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --implemented-mitigations-file nope.t` | 0 | [1, 2] | 19 | 2.5 |  |
| ✅ | `project_example_1` | `--project threatModel_Template/projects/example_1 --no-ai` | 0 | [0] | 98 | 2.0 |  |
| ✅ | `project_example_2` | `--project threatModel_Template/projects/example_2 --no-ai` | 0 | [0] | 131 | 2.6 |  |
| ✅ | `project_example_3` | `--project threatModel_Template/projects/example_3 --no-ai` | 0 | [0] | 247 | 5.7 |  |
| ✅ | `project_example_4` | `--project threatModel_Template/projects/example_4 --no-ai` | 0 | [0] | 176 | 3.3 |  |
| ✅ | `project_all_extras` | `--project threatModel_Template/projects/example_1 --no-ai --navigator --sarif --attack-flow` | 0 | [0] | 99 | 2.0 |  |
| ✅ | `project_format_html` | `--project threatModel_Template/projects/example_1 --no-ai --output-format html` | 0 | [0] | 98 | 2.0 |  |
| ✅ | `project_format_json` | `--project threatModel_Template/projects/example_1 --no-ai --output-format json` | 0 | [0] | 98 | 2.1 |  |
| ✅ | `project_format_stix` | `--project threatModel_Template/projects/example_1 --no-ai --output-format stix` | 0 | [0] | 98 | 2.0 |  |
| ✅ | `project_stdout` | `--project threatModel_Template/projects/example_1 --no-ai --stdout` | 0 | [0] | 98 | 2.0 |  |
| ✅ | `project_empty` | `--project test_runs/2026-12-02/fixtures/empty_project --no-ai` | 1 | [1, 2] | 0 | 0.4 | [91m2026-12-02 23:50:54,173 - ERROR - ❌ --project: no main.md or model.md in /home/user/SecOpsTM/test_runs/2026-12-02/fixtures/empty_project[0m |
| ✅ | `iac_terraform` | `--terraform-path test_runs/2026-12-02/fixtures/terraform --no-ai` | 0 | [0] | 14 | 1.8 |  |
| ✅ | `iac_terraform_file` | `--terraform-path test_runs/2026-12-02/fixtures/terraform/main.tf --no-ai` | 0 | [0] | 14 | 1.9 |  |
| ✅ | `iac_docker_compose` | `--docker-compose-path test_runs/2026-12-02/fixtures/docker-compose.yml --no-ai` | 0 | [0] | 15 | 1.8 |  |
| ✅ | `iac_ansible_generic_infrastructure` | `--ansible-path tests/ansible_playbooks/generic_infrastructure/complex_network_topology_playbook.yml --no-ai` | 0 | [0] | 35 | 2.4 |  |
| ✅ | `iac_ansible_simple_web_server` | `--ansible-path tests/ansible_playbooks/simple_web_server/simple_web_server.yml --no-ai` | 0 | [0] | 12 | 2.0 |  |
| ✅ | `iac_ansible_three_tier_web_app` | `--ansible-path tests/ansible_playbooks/three_tier_web_app/three_tier_web_app.yml --no-ai` | 0 | [0] | 14 | 2.0 |  |
| ✅ | `iac_terraform_extras` | `--terraform-path test_runs/2026-12-02/fixtures/terraform --no-ai --navigator --sarif --attack-flow` | 0 | [0] | 20 | 2.0 |  |
| ✅ | `iac_terraform_missing` | `--terraform-path test_runs/2026-12-02/fixtures/nope --no-ai` | 1 | [1, 2] | 0 | 0.5 | [91m2026-12-02 23:51:17,429 - ERROR - ❌ IaC path does not exist: /home/user/SecOpsTM/test_runs/2026-12-02/fixtures/nope[0m |
| ✅ | `err_missing_model` | `--model-file nope.md --no-ai` | 1 | [1, 2] | 0 | 0.5 |  /home/user/SecOpsTM/nope.md). In /home/user/SecOpsTM: CONTRIBUTING.md, CONTRIBUTING_ASSET_TYPES.md, DOCKER_HUB.md, README.md, ROADMAP_SUMMARY.md (+15 more)[0m |
| ✅ | `err_broken_model` | `--model-file test_runs/2026-12-02/fixtures/broken_model.md --no-ai` | 1 | [0, 1, 2] | 1 | 0.6 | [91m2026-12-02 23:51:20,664 - ERROR - ❌ Model validation failed.[0m ; [91m2026-12-02 23:51:20,664 - ERROR -   - Dataflow 'X' refers to a non-existent 'from' element: 'Nope'.[0m |
| ✅ | `ai_default_nokey` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json` | 0 | [0] | 11 | 23.0 | :29,103 - ERROR - [0.605s] AI health check FAILED — model=anthropic/claude-haiku-4-5-20251001 url=(provider default for anthropic/claude-haiku-4-5-20251001)[0m ; THROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_IDENTITY_TOKEN_FILE` (or `ANTHROP |
| ✅ | `ai_no_rag` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json --no-rag` | 0 | [0] | 11 | 6.4 | :50,660 - ERROR - [0.299s] AI health check FAILED — model=anthropic/claude-haiku-4-5-20251001 url=(provider default for anthropic/claude-haiku-4-5-20251001)[0m ; THROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_IDENTITY_TOKEN_FILE` (or `ANTHROP |
| ✅ | `ai_profile_quality` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json --no-rag --ai-profile qu` | 0 | [0] | 11 | 6.4 | :58,114 - ERROR - [0.308s] AI health check FAILED — model=anthropic/claude-haiku-4-5-20251001 url=(provider default for anthropic/claude-haiku-4-5-20251001)[0m ; THROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_IDENTITY_TOKEN_FILE` (or `ANTHROP |
| ✅ | `ai_profile_perf` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json --no-rag --ai-profile pe` | 0 | [0] | 11 | 6.5 | :05,798 - ERROR - [0.333s] AI health check FAILED — model=anthropic/claude-haiku-4-5-20251001 url=(provider default for anthropic/claude-haiku-4-5-20251001)[0m ; THROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_IDENTITY_TOKEN_FILE` (or `ANTHROP |
| ✅ | `ai_fail_on_error` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json --no-rag --fail-on-ai-er` | 3 | [3, 4, 5, 6, 7, 8, 9, 10] | 11 | 6.3 | :13,206 - ERROR - [0.310s] AI health check FAILED — model=anthropic/claude-haiku-4-5-20251001 url=(provider default for anthropic/claude-haiku-4-5-20251001)[0m ; THROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_IDENTITY_TOKEN_FILE` (or `ANTHROP |
| ✅ | `ai_noai_fail_on_error` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json --no-ai --fail-on-ai-err` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `ai_config_package` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json --no-ai --ai-config-file` | 0 | [0] | 11 | 2.2 |  |
| ✅ | `ai_config_missing` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --output-format json --no-ai --ai-config-file` | 0 | [0, 1, 2] | 11 | 2.3 |  |
| ✅ | `diff_same` | `--diff test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json test` | 0 | [0] | 0 | 0.4 |  |
| ✅ | `diff_different_models` | `--diff test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json test` | 1 | [1] | 0 | 0.4 |  |
| ✅ | `diff_with_mitigations` | `--diff test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json test` | 0 | [0, 1] | 0 | 0.5 |  |
| ✅ | `diff_missing` | `--diff test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json nope` | 2 | [2] | 0 | 0.4 | [91m2026-12-02 23:54:54,484 - ERROR - --diff: failed to load reports: [Errno 2] No such file or directory: 'nope.json'[0m |
| ✅ | `gate_CRITICAL` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [0, 1] | 0 | 0.4 |  |
| ✅ | `gate_HIGH` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [0, 1] | 0 | 0.5 |  |
| ✅ | `gate_MEDIUM` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [0, 1] | 0 | 0.5 |  |
| ✅ | `gate_LOW` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [0, 1] | 0 | 0.5 |  |
| ✅ | `gate_baseline_same` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 0 | [0] | 0 | 0.4 |  |
| ✅ | `gate_baseline_other` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [0, 1] | 0 | 0.5 |  |
| ✅ | `gate_accepted_all` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 0 | [0] | 0 | 0.5 |  |
| ✅ | `gate_accepted_half` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [0, 1] | 0 | 0.4 |  |
| ✅ | `gate_baseline_and_accepted` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [0, 1] | 0 | 0.5 |  |
| ✅ | `gate_missing` | `--gate nope.json` | 2 | [2] | 0 | 0.4 | [91m2026-12-02 23:56:11,716 - ERROR - --gate: failed to load report nope.json: [Errno 2] No such file or directory: 'nope.json'[0m |
| ✅ | `validate_Advanced_Cloud_WebApp` | `validate --model-dir threatModel_Template/Advanced_Cloud_WebApp` | 0 | [0, 1] | 0 | 0.1 |  |
| ✅ | `validate_CI_CD_Pipeline` | `validate --model-dir threatModel_Template/CI_CD_Pipeline` | 0 | [0, 1] | 0 | 0.1 |  |
| ✅ | `validate_Cloud_Native_Architecture` | `validate --model-dir threatModel_Template/Cloud_Native_Architecture` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Data_Warehouse_Data_Lake` | `validate --model-dir threatModel_Template/Data_Warehouse_Data_Lake` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_GDAF_Debate_Smoke_Test` | `validate --model-dir threatModel_Template/GDAF_Debate_Smoke_Test` | 0 | [0, 1] | 0 | 0.1 |  |
| ✅ | `validate_IP_Camera_Surveillance` | `validate --model-dir threatModel_Template/IP_Camera_Surveillance` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_IoT` | `validate --model-dir threatModel_Template/IoT` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Kubernetes_Helm_Cluster` | `validate --model-dir threatModel_Template/Kubernetes_Helm_Cluster` | 0 | [0, 1] | 0 | 0.1 |  |
| ✅ | `validate_LLM_RAG_Application` | `validate --model-dir threatModel_Template/LLM_RAG_Application` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Microservices_Architecture` | `validate --model-dir threatModel_Template/Microservices_Architecture` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Mobile_Application` | `validate --model-dir threatModel_Template/Mobile_Application` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_On-Prem_Enterprise_Network` | `validate --model-dir threatModel_Template/On-Prem_Enterprise_Network` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Satellite_Ground_Segment` | `validate --model-dir threatModel_Template/Satellite_Ground_Segment` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Serverless_AWS_Lambda` | `validate --model-dir threatModel_Template/Serverless_AWS_Lambda` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Simple_Monolithic_Web_Application` | `validate --model-dir threatModel_Template/Simple_Monolithic_Web_Application` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Three_Tier_Architecture` | `validate --model-dir threatModel_Template/Three_Tier_Architecture` | 0 | [0, 1] | 0 | 0.1 |  |
| ✅ | `validate_Traditional_Enterprise_Network` | `validate --model-dir threatModel_Template/Traditional_Enterprise_Network` | 0 | [0, 1] | 0 | 0.1 |  |
| ✅ | `validate_UAV_Drone_System` | `validate --model-dir threatModel_Template/UAV_Drone_System` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_Zero_Trust` | `validate --model-dir threatModel_Template/Zero_Trust` | 0 | [0, 1] | 0 | 0.3 |  |
| ✅ | `validate_project_example_1` | `validate --model-dir threatModel_Template/projects/example_1 --verbose` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_project_example_2` | `validate --model-dir threatModel_Template/projects/example_2 --verbose` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_project_example_3` | `validate --model-dir threatModel_Template/projects/example_3 --verbose` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_project_example_4` | `validate --model-dir threatModel_Template/projects/example_4 --verbose` | 0 | [0, 1] | 0 | 0.2 |  |
| ✅ | `validate_empty` | `validate --model-dir test_runs/2026-12-02/fixtures/empty_project` | 1 | [1, 2] | 0 | 0.1 |  |
| ✅ | `demo_list` | `demo --list` | 0 | [0] | 0 | 0.1 |  |
| ✅ | `demo_cloud` | `demo --no-browser` | 0 | [0] | 19 | 2.4 |  |
| ✅ | `demo_onprem` | `demo on-prem --no-browser` | 0 | [0] | 39 | 3.2 |  |
| ✅ | `demo_ai_nokey` | `demo --no-browser --ai` | 0 | [0, 1, 3] | 19 | 14.2 | :34,359 - ERROR - [0.680s] AI health check FAILED — model=anthropic/claude-haiku-4-5-20251001 url=(provider default for anthropic/claude-haiku-4-5-20251001)[0m ; THROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_IDENTITY_TOKEN_FILE` (or `ANTHROP |
| ✅ | `demo_bad` | `demo nope --no-browser` | 2 | [1, 2] | 0 | 0.1 |  |
| ✅ | `download_data_noforce` | `download-data` | 0 | [0] | 0 | 0.1 |  |
| ✅ | `server_simple` | `--server --port 5101 --model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai` | server | ['up'] | 23 | None | {"GET /": 200, "GET /simple": 200, "GET /graphical": 404, "GET /diff": 200, "GET /api/models": 200, "GET /api/ai_status": 200, "GET /api/data_dictionary": 200, "GET /api/workspaces": 200, "POST /api/validate_markdown": 200, "POST /api/markdown_to_json": 200, "POST /api/update": 200, "POST /api/expor |
| ✅ | `server_graphical` | `--server --port 5102 --model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --graphical-edit` | server | ['up'] | 24 | None | {"GET /": 200, "GET /simple": 200, "GET /graphical": 200, "GET /diff": 200, "GET /api/models": 200, "GET /api/ai_status": 200, "GET /api/data_dictionary": 200, "GET /api/workspaces": 200, "POST /api/validate_markdown": 200, "POST /api/markdown_to_json": 200, "POST /api/update": 200, "POST /api/expor |
| ❌ | `gate_not_a_report` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/gdaf/gdaf_summary.json --fail-on LOW` | 0 | [2] | 0 | 0.4 |  |
| ✅ | `gate_accepted_bad_field` | `--gate test_runs/2026-12-02/cases/format_json/2026-12-02_23-49-08/mitre_analysis_2026-12-02_23-49-08.json --fa` | 1 | [1, 2] | 0 | 0.4 |  |
| ✅ | `missing_cve_file` | `--model-file threatModel_Template/Advanced_Cloud_WebApp/model.md --no-ai --cve-definitions-file nope.yml` | 0 | [0, 1, 2] | 19 | 2.5 |  |
