#!/bin/bash
# Usage: run_matrix.sh RESULTS_DIR
R=$1; S=$(dirname $(readlink -f $0)); REPO=/home/user/SecOpsTM; T=$REPO/threatModel_Template
mkdir -p "$R"; : > "$R/results2.tsv"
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
  printf "%s\t%s\t%s\t%s\t%ss\t%s\t%s\n" "$name" "$st" "$rc" "$exp" "$e" "$nfiles" "$*" | tee -a "$R/results2.tsv"
  cd "$R"
}
M=$T/threat_model.md
run 36b_terraform_tf 0 secopstm --terraform-path $R/tf/main.tf --no-ai
run 36c_terraform_dir 0 secopstm --terraform-path $R/tf --no-ai
run 36d_import_tf_file 0 secopstm import terraform $R/tf/main.tf -o $R/36d_import_tf_file/model.md
run 37b_ansible_simple 0 secopstm --ansible-path $REPO/tests/ansible_playbooks/simple_web_server/simple_web_server.yml --no-ai --output-format json
run 37c_ansible_complex 0 secopstm --ansible-path $REPO/tests/ansible_playbooks/generic_infrastructure/complex_network_topology_playbook.yml --no-ai --sarif
run 38b_compose_sarif_nav 0 secopstm --docker-compose-path $R/compose/docker-compose.yml --no-ai --navigator --sarif --attack-flow
run 68_project_ebios 0 secopstm --project $T/projects/example_1 --no-ai --ebios-rm --navigator
run 69_project_stdout 0 secopstm --project $T/projects/example_1 --no-ai --stdout
run 70_terraform_json 0 secopstm --terraform-path $R/tf/main.tf --no-ai --output-format json
# --- diff & gate
J=$R/06_noai_json; BJ=$(ls $J/output/*/*.json 2>/dev/null | grep mitre_analysis | head -1)
J2=$(ls $R/45_analyse_imported/output/*/*.json 2>/dev/null | grep mitre_analysis | head -1)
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
