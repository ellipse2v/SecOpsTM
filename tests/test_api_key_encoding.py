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


"""API keys with an accented letter or invisible characters (issue reported 2026-12-24).

A key travels in an HTTP header, which only carries ASCII. A non-ASCII key used to
fail deep inside httpx ("'ascii' codec can't encode character") after litellm's
retries; it must now be refused up front with a message that names the variable.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from threat_analysis.ai_engine.ai_runtime import InvalidApiKeyError, read_api_key
from threat_analysis.ai_engine.providers.litellm_client import LiteLLMClient

ENV = "SECOPSTM_TEST_API_KEY"


def test_unset_key_is_none(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    assert read_api_key(ENV) is None


def test_ascii_key_is_returned_unchanged(monkeypatch):
    monkeypatch.setenv(ENV, "sk-abc123")
    assert read_api_key(ENV) == "sk-abc123"


@pytest.mark.parametrize("raw", [
    "\ufeffsk-abc123",        # BOM from a key file saved by a Windows editor
    "  sk-abc123\r\n",        # trailing newline from a key file
    "sk-abc123\u00a0",        # no-break space from a web page copy
    "\u200bsk-abc123\u200b",  # zero-width spaces
])
def test_invisible_characters_are_stripped(monkeypatch, raw):
    monkeypatch.setenv(ENV, raw)
    assert read_api_key(ENV) == "sk-abc123"


def test_accented_key_is_refused_without_leaking_it(monkeypatch):
    monkeypatch.setenv(ENV, "sk-abcé123")
    with pytest.raises(InvalidApiKeyError) as exc:
        read_api_key(ENV)
    message = str(exc.value)
    assert ENV in message
    assert "position 7" in message
    assert "abc" not in message and "é" not in message


def test_only_api_key_variables_are_read(monkeypatch):
    # The *_API_KEY name check from api_key_from_env still applies.
    monkeypatch.setenv("SECOPSTM_TEST_TOKEN", "sk-abc123")
    assert read_api_key("SECOPSTM_TEST_TOKEN") is None


def test_invalid_key_is_a_value_error():
    # RAG initialisation failures are caught as ValueError by the AI service.
    assert issubclass(InvalidApiKeyError, ValueError)


def test_litellm_client_disables_ai_without_network_call(tmp_path, monkeypatch, caplog):
    config = tmp_path / "ai_config.yaml"
    config.write_text(
        "ai_providers:\n"
        "  openai:\n"
        "    enabled: true\n"
        "    model: gpt-4o-mini\n"
        f"    api_key_env: {ENV}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(ENV, "sk-abcé123")
    fake_litellm = MagicMock()
    fake_litellm.acompletion = AsyncMock()
    with patch("importlib.import_module", return_value=fake_litellm), \
         patch.object(LiteLLMClient, "check_connection", new=AsyncMock(return_value=True)) as check:
        client = asyncio.run(LiteLLMClient.create(config_path=config))
    assert client.ai_online is False
    check.assert_not_awaited()
    assert any(ENV in r.getMessage() and "non-ASCII" in r.getMessage() for r in caplog.records)


def test_litellm_client_uses_cleaned_key(tmp_path, monkeypatch):
    config = tmp_path / "ai_config.yaml"
    config.write_text(
        "ai_providers:\n"
        "  openai:\n"
        "    enabled: true\n"
        "    model: gpt-4o-mini\n"
        f"    api_key_env: {ENV}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(ENV, "\ufeffsk-abc123\n")
    with patch("importlib.import_module", return_value=MagicMock()), \
         patch.object(LiteLLMClient, "check_connection", new=AsyncMock(return_value=True)):
        client = asyncio.run(LiteLLMClient.create(config_path=config))
    assert client.ai_online is True
    import os
    assert os.environ[ENV] == "sk-abc123"
