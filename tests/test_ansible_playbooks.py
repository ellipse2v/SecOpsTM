# Copyright 2025 ellipse2v
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import os
import pytest
import subprocess

def find_playbooks(directory):
    """Find all YAML files in a directory."""
    playbooks = []
    for root, _, files in os.walk(directory):
        for file in files:
            if file.endswith((".yml", ".yaml")):
                playbooks.append(os.path.join(root, file))
    return playbooks

@pytest.mark.parametrize("playbook_path", find_playbooks("tests/ansible_playbooks"))
def test_ansible_playbook_syntax(playbook_path):
    """Test the syntax of each Ansible playbook."""
    try:
        subprocess.run(
            ["ansible-playbook", "--syntax-check", playbook_path],
            capture_output=True,
            text=True,
            check=True
        )
    except FileNotFoundError:
        pytest.fail("ansible-playbook command not found. Please ensure Ansible is installed and in your PATH.")
    except subprocess.CalledProcessError as e:
        pytest.fail(f"Syntax check failed for {playbook_path}: {e.stderr}")