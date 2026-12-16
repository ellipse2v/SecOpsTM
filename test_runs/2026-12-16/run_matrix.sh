#!/bin/bash
# Usage: run_matrix.sh RESULTS_DIR
R=$1; S=$(dirname $(readlink -f $0)); REPO=/home/user/SecOpsTM; T=$REPO/threatModel_Template
mkdir -p "$R"; : > "$R/results.tsv"
mkdir -p $R/compose $R/badmodel
python3 -c "import re,sys;src=open('$REPO/tests/test_docker_compose_plugin.py').read();print(re.search(r'SAMPLE_COMPOSE = \"\"\"(.*?)\"\"\"',src,re.S).group(1))" > $R/compose/docker-compose.yml
printf '## Servers\n- **Web**: boundary=Nowhere, type=\n## Dataflows\n- **F**: from="Ghost", to="Web", protocol="HTTPS"\n' > $R/badmodel/model.md
run() { # name expected_codes cmd...
  local name=$1 exp=$2; shift 2
  local d="$R/$name"; mkdir -p "$d"; cd "$d"
  local s=$(date +%s)
  timeout 900 "$@" > stdout.txt 2> stderr.txt; local rc=$?
  local e=$(( $(date +%s) - s ))
  local st=FAIL; [[ ",$exp," == *",$rc,"* ]] && st=PASS
  local tb=$(grep -c "Traceback" stderr.txt stdout.txt | awk -F: '{s+=$2}END{print s}')
  [[ $tb -gt 0 && $st == PASS ]] && st=WARN_TRACEBACK
  local nfiles=$(find . -type f ! -name 'std*.txt' | wc -l)
  printf "%s\t%s\t%s\t%s\t%ss\t%s\t%s\n" "$name" "$st" "$rc" "$exp" "$e" "$nfiles" "$*" | tee -a "$R/results.tsv"
  cd "$R"
}
M=$T/threat_model.md
NOAI=--no-ai
# --- basic & formats
run 01_version 0 secopstm --version
run 02_help 0 secopstm --help
run 03_default_ai_nokey 0,3 secopstm --model-file $M
run 04_noai_all 0 secopstm --model-file $M $NOAI
run 05_noai_html 0 secopstm --model-file $M $NOAI --output-format html
run 06_noai_json 0 secopstm --model-file $M $NOAI --output-format json
run 07_noai_stix 0 secopstm --model-file $M $NOAI --output-format stix
run 08_noai_stdout 0 secopstm --model-file $M $NOAI --stdout
run 09_noai_json_outfile 0 secopstm --model-file $M $NOAI --output-format json --output-file $R/09_noai_json_outfile/report.json
run 10_noai_html_outfile 0 secopstm --model-file $M $NOAI --output-format html --output-file $R/10_noai_html_outfile/report.html
run 11_noai_stix_outfile 0 secopstm --model-file $M $NOAI --output-format stix --output-file $R/11_noai_stix_outfile/bundle.json
run 12_noai_all_extras 0 secopstm --model-file $M $NOAI --navigator --sarif --attack-flow
run 13_noai_navigator 0 secopstm --model-file $M $NOAI --navigator
run 14_noai_sarif 0 secopstm --model-file $M $NOAI --sarif
run 15_noai_attackflow 0 secopstm --model-file $M $NOAI --attack-flow
run 16_noai_json_extras 0 secopstm --model-file $M $NOAI --output-format json --navigator --sarif
run 17_stdout_extras 0 secopstm --model-file $M $NOAI --stdout --sarif --navigator
run 18_noai_loglevel_debug 0 secopstm --model-file $M $NOAI --output-format json --log-level DEBUG
run 19_noai_loglevel_error 0 secopstm --model-file $M $NOAI --output-format json --log-level ERROR
# --- AI flags without key
run 20_norag_ai_nokey 0,3 secopstm --model-file $M --no-rag --output-format json
run 21_ai_perf_nokey 0,3 secopstm --model-file $M --no-rag --ai-profile perf --output-format json
run 22_ai_quality_nokey 0,3 secopstm --model-file $M --no-rag --ai-profile quality --output-format json
run 23_failonaierror_nokey 3 secopstm --model-file $M --no-rag --fail-on-ai-error --output-format json
run 24_noai_failonaierror 0 secopstm --model-file $M $NOAI --fail-on-ai-error --output-format json
run 25_ai_config_file 0,3 secopstm --model-file $M --no-rag --ai-config-file $REPO/config/ai_config.yaml --output-format json
# --- mitigations/cve
run 26_mitig_cve 0 secopstm --model-file $M $NOAI --implemented-mitigations-file $REPO/tests/implemented_mitigations.txt --cve-definitions-file $REPO/tests/cve_definitions.yml
# --- compliance
run 27_ebios_en 0 secopstm --model-file $T/Kubernetes_Helm_Cluster/model.md $NOAI --ebios-rm
run 28_ebios_fr 0 secopstm --model-file $T/Kubernetes_Helm_Cluster/model.md $NOAI --ebios-rm --compliance-lang fr
run 29_sparta 0 secopstm --model-file $T/Satellite_Ground_Segment/model.md $NOAI --sparta
run 30_ebios_sparta_fr_all 0 secopstm --model-file $T/Satellite_Ground_Segment/model.md $NOAI --ebios-rm --sparta --compliance-lang fr --navigator --sarif --attack-flow
run 31_ebios_nocontext 0,1,2 secopstm --model-file $M $NOAI --ebios-rm
run 32_sparta_nonspace 0,1,2 secopstm --model-file $M $NOAI --sparta
# --- project mode
run 33_project 0 secopstm --project $T/projects/example_1 $NOAI
run 34_project_json 0 secopstm --project $T/projects/example_1 $NOAI --output-format json
run 35_project_cc 0 secopstm --project $T/projects/control_tower $NOAI --navigator --sarif
# --- IaC
run 36_terraform 0 secopstm --terraform-path $REPO/tests/fixtures/terraform/plan.json $NOAI
run 37_ansible 0 secopstm --ansible-path $REPO/tests/ansible_playbooks/three_tier_web_app/three_tier_web_app.yml $NOAI
run 38_compose 0 secopstm --docker-compose-path $R/compose/docker-compose.yml $NOAI
run 39_import_tf_stdout 0 secopstm import terraform $REPO/tests/fixtures/terraform/plan.json
run 40_import_tf_file 0 secopstm import terraform $REPO/tests/fixtures/terraform/plan.json -o $R/40_import_tf_file/model.md --title "Imported TF"
run 41_import_tf_nobom 0 secopstm import terraform $REPO/tests/fixtures/terraform/plan.json -o $R/41_import_tf_nobom/model.md --no-bom
run 42_import_tf_noforce 1,2 secopstm import terraform $REPO/tests/fixtures/terraform/plan.json -o $R/40_import_tf_file/model.md
run 43_import_tf_force 0 secopstm import terraform $REPO/tests/fixtures/terraform/plan.json -o $R/40_import_tf_file/model.md --force
run 44_validate_imported 0 secopstm validate --model-dir $R/40_import_tf_file -v
run 45_analyse_imported 0 secopstm --model-file $R/40_import_tf_file/model.md $NOAI
run 46_drift_same 0 secopstm drift --model $R/40_import_tf_file/model.md --terraform $REPO/tests/fixtures/terraform/plan.json --json $R/46_drift_same/drift.json --sarif $R/46_drift_same/drift.sarif
run 47_drift_other 1 secopstm drift --model $M --terraform $REPO/tests/fixtures/terraform/plan.json --json $R/47_drift_other/drift.json
run 48_drift_failnone 0 secopstm drift --model $M --terraform $REPO/tests/fixtures/terraform/plan.json --fail-on none
run 49_drift_failerror 0,1 secopstm drift --model $M --terraform $REPO/tests/fixtures/terraform/plan.json --fail-on error
# --- validate
run 50_validate_template 0 secopstm validate --model-dir $T/Kubernetes_Helm_Cluster
run 51_validate_project 0 secopstm validate --model-dir $T/projects/example_1 --verbose
run 52_validate_bad 1,2 secopstm validate --model-dir $R/badmodel
run 53_analyse_bad 1,2 secopstm --model-file $R/badmodel/model.md $NOAI
run 54_missing_file 1,2 secopstm --model-file /nonexistent.md $NOAI
# --- diff & gate
J=$R/06_noai_json; BJ=$(ls $J/output/*/*.json 2>/dev/null | grep -i report | head -1)
J2=$(ls $R/45_analyse_imported/output/*/*.json 2>/dev/null | grep -i report | head -1)
echo "BJ=$BJ J2=$J2" >> $R/results.tsv
run 55_diff_text 0 secopstm --diff $BJ $J2
run 56_diff_md 0 secopstm --diff $BJ $J2 --diff-format markdown
run 57_diff_json 0 secopstm --diff $BJ $J2 --diff-format json
run 58_diff_same 0 secopstm --diff $BJ $BJ
run 59_gate_critical 0,1 secopstm --gate $BJ
run 60_gate_high 1 secopstm --gate $BJ --fail-on HIGH
run 61_gate_low 1 secopstm --gate $BJ --fail-on LOW
run 62_gate_baseline_self 0 secopstm --gate $BJ --fail-on LOW --baseline $BJ
python3 $S/mk_accepted.py $BJ $R/accepted.yaml
run 63_gate_accepted 0 secopstm --gate $BJ --fail-on HIGH --accepted-risks $R/accepted.yaml
# --- demo
run 64_demo_list 0 secopstm demo --list
run 65_demo_cloud 0 secopstm demo --no-browser
run 66_demo_onprem 0 secopstm demo on-prem --no-browser
run 67_demo_ai_nokey 0,3 secopstm demo --ai --no-browser
# --- all templates
for d in $T/*/; do n=$(basename $d); f=$(ls $d/model.md $d/main.md 2>/dev/null|head -1); [ -n "$f" ] && run "tpl_$n" 0 secopstm --model-file $f $NOAI --navigator --sarif; done
