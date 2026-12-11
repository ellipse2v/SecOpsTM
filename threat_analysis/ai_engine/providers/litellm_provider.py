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

import logging
from pathlib import Path
from typing import Any, AsyncGenerator, Dict, List, Optional
from .base_provider import BaseLLMProvider
from .litellm_client import LiteLLMClient
from ..prompts.stride_prompts import build_component_prompt, build_batch_prompt
from threat_analysis.ai_engine.prompt_loader import get as _get_prompt
from threat_analysis.core.ai_threat_grounding import scrub_placeholders
import json

class LiteLLMProvider(BaseLLMProvider):
    """Provider for multiple LLMs via LiteLLM"""

    def __init__(self, config: Dict, forced_provider: Optional[str] = None, config_path: Optional[Path] = None):
        # We don't use the config directly here, as LiteLLMClient loads it from ai_config.yaml
        # But we might want to override some settings if needed.
        self._client = None
        self._config = config
        # Takes precedence over SECOPSTM_FORCE_PROVIDER — see LiteLLMClient.create().
        self._forced_provider = forced_provider
        # The ai_config.yaml the caller selected; None → LiteLLMClient's default location.
        self._config_path = config_path

    async def _get_client(self):
        if self._client is None:
            self._client = await LiteLLMClient.create(
                forced_provider=self._forced_provider, config_path=self._config_path,
            )
        return self._client

    async def check_connection(self) -> bool:
        client = await self._get_client()
        return await client.check_connection()

    async def generate_threats(self, component: Dict, context: Dict) -> List[Dict]:
        client = await self._get_client()
        prompt = build_component_prompt(component, context)
        
        try:
            async for chunk in client.generate_content(
                prompt=prompt,
                system_prompt=_get_prompt("stride_analysis", "system"),
                output_format="json"
            ):
                if isinstance(chunk, list):
                    # Model returned a JSON array directly — each element is a threat.
                    return chunk
                if isinstance(chunk, dict):
                    # Model wrapped threats under a key — try common keys.
                    for key in ("threats", "threat_list", "results", "items"):
                        if key in chunk and isinstance(chunk[key], list):
                            return chunk[key]
                    # Dict with no known list key — treat it as a single threat.
                    return [chunk]
                if isinstance(chunk, str) and chunk.startswith("Error:"):
                    logging.warning(
                        "generate_threats: LLM returned error string for '%s': %s",
                        component.get("name", "?"), chunk[:200],
                    )
            return []
        except Exception as e:
            logging.error(f"Error generating threats via LiteLLM: {e}")
            return []

    async def generate_threats_batch(
        self,
        components: List[Dict],
        context: Dict,
    ) -> Dict[str, List[Dict]]:
        """Generates STRIDE threats for multiple components in a single LLM call.

        Returns a dict mapping ``component_name`` → ``list[threat_dict]``.
        Components whose names are absent from the LLM response get empty lists
        (handled by the caller).  Returns an empty dict on hard failure so the
        caller can fall back to individual calls.
        """
        client = await self._get_client()
        prompt = build_batch_prompt(components, context)

        def _parse_batch(raw) -> Dict[str, List[Dict]]:
            """Turn a list-of-dicts response into a name→threats mapping.

            Handles three response shapes:
            1. A bare JSON array: ``[{"component": ..., "threats": [...]}, ...]``
            2. A dict with a known wrapper key: ``{"components": [...]}`` or ``{"results": [...]}``
            3. A dict with any single list value (arbitrary wrapper key from LLM): ``{"data": [...]}``
            """
            result: Dict[str, List[Dict]] = {}
            if isinstance(raw, list):
                items = raw
            elif isinstance(raw, dict):
                # Try known wrapper keys first
                items = raw.get("components") or raw.get("results")
                if not isinstance(items, list):
                    # Fallback: look for the first list value in the dict (handles arbitrary wrappers)
                    items = next(
                        (v for v in raw.values() if isinstance(v, list)),
                        []
                    )
            else:
                items = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = item.get("component", "")
                threats = item.get("threats", [])
                if name and isinstance(threats, list):
                    result[name] = threats
            if not result:
                logging.debug("_parse_batch: no component entries found in response (raw type=%s)", type(raw).__name__)
            return result

        # Token budget per component: configurable, default 600 (not 2000 — too slow on free tiers).
        # Cap at 4× provider max_tokens to avoid absurdly large requests.
        try:
            provider_max = int(client.provider_config.get("max_tokens", 4096))
        except (TypeError, ValueError):
            provider_max = 4096
        ai_cfg = client.ai_config.get("threat_generation", {})
        tokens_per_component = int(ai_cfg.get("batch_tokens_per_component", 600))
        batch_max_tokens = min(
            max(len(components) * tokens_per_component, provider_max),
            provider_max * 4,
        )

        # Batch calls may need more time than single calls; scale by a configurable factor.
        base_timeout = float(client.provider_config.get("timeout", 60))
        batch_timeout_factor = float(ai_cfg.get("batch_timeout_factor", 2.0))
        batch_timeout = base_timeout * batch_timeout_factor

        try:
            async for chunk in client.generate_content(
                prompt=prompt,
                system_prompt=_get_prompt("stride_analysis", "system"),
                output_format="json",
                max_tokens=batch_max_tokens,
                timeout=batch_timeout,
            ):
                if isinstance(chunk, (list, dict)):
                    parsed = _parse_batch(chunk)
                    logging.debug(
                        "generate_threats_batch: chunk type=%s keys=%s → %d components parsed",
                        type(chunk).__name__,
                        list(chunk.keys()) if isinstance(chunk, dict) else "N/A (list)",
                        len(parsed),
                    )
                    return parsed
                elif isinstance(chunk, str) and chunk.startswith("Error:"):
                    logging.warning("generate_threats_batch: LLM returned error string: %s", chunk[:200])
            logging.warning("generate_threats_batch: no parseable chunk received — returning {}")
            return {}
        except Exception as e:
            logging.error("Error in batch threat generation: %s", e)
            return {}

    async def generate_ciso_triage(self, prompt: str, system_prompt: str) -> Dict:
        """Calls the LLM with the CISO persona and returns the parsed briefing."""
        client = await self._get_client()
        try:
            provider_max = int(client.provider_config.get("max_tokens", 4096))
        except (TypeError, ValueError):
            provider_max = 4096
        ciso_min = int(client.ai_config.get("threat_generation", {}).get("ciso_triage_min_tokens", 2000))
        ciso_max_tokens = max(ciso_min, provider_max)
        try:
            async for chunk in client.generate_content(
                prompt=prompt,
                system_prompt=system_prompt,
                output_format="json",
                max_tokens=ciso_max_tokens,
            ):
                if isinstance(chunk, dict):
                    return scrub_placeholders(chunk)
            # generate_content logged why; say which step lost its answer.
            logging.warning("CISO triage: no usable answer from the LLM, triage left out")
            return {}
        except Exception as exc:
            logging.error("CISO triage generation failed: %s", exc)
            return {}

    async def generate_soc_analysis(self, batch_prompt: str, system_prompt: str) -> List[Dict]:
        """Calls the LLM with the SOC analyst persona and returns parsed results."""
        client = await self._get_client()
        try:
            async for chunk in client.generate_content(
                prompt=batch_prompt,
                system_prompt=system_prompt,
                output_format="json",
            ):
                if isinstance(chunk, list):
                    return chunk
                if isinstance(chunk, dict):
                    # Some providers may wrap the array in a dict
                    return chunk.get("results", chunk.get("threats", []))
                if isinstance(chunk, str) and chunk.startswith("Error:"):
                    # JSON extraction/parsing failed (e.g. truncated response) —
                    # previously fell through to `return []` silently, with no log at
                    # all, making SOC enrichment failures indistinguishable from "no
                    # threats to analyze" or "provider offline".
                    logging.warning("generate_soc_analysis: LLM returned error string: %s", chunk[:200])
                    return []
            logging.warning("generate_soc_analysis: no parseable chunk received — returning []")
            return []
        except Exception as exc:
            logging.error("SOC analysis generation failed: %s", exc)
            return []

    async def generate_json(
        self, prompt: str, system_prompt: str, temperature: Optional[float] = None, review: bool = False,
    ) -> Any:
        """One call, parsed JSON back. ``review`` selects the provider's ``review_model``."""
        client = await self._get_client()
        model = client.provider_config.get("review_model") if review else None
        async for chunk in client.generate_content(
            prompt=prompt, system_prompt=system_prompt, output_format="json", stream=False,
            temperature=temperature, model=model,
        ):
            if isinstance(chunk, (dict, list)):
                return chunk
            logging.warning("LLM JSON call failed: %s", str(chunk)[:200])
        return {}

    async def generate_debate_turn(self, prompt: str, system_prompt: str, temperature: Optional[float] = None) -> Dict:
        """Calls the LLM with a Red or Blue debate persona and returns the parsed turn."""
        client = await self._get_client()
        try:
            async for chunk in client.generate_content(
                prompt=prompt,
                system_prompt=system_prompt,
                output_format="json",
                temperature=temperature,
            ):
                if isinstance(chunk, dict):
                    return scrub_placeholders(chunk)
            return {}
        except Exception as exc:
            logging.error("Red/Blue debate turn generation failed: %s", exc)
            return {}

    async def generate_attack_path_narrative(self, prompt: str, system_prompt: str) -> Dict:
        """Calls the LLM with the attack-path-narrative persona and returns the parsed result.

        Grounding/ID-leakage rejection is the caller's responsibility (report_generator.py) —
        this method only handles the LLM call and JSON parsing, same as the other optional
        provider methods.
        """
        client = await self._get_client()
        try:
            async for chunk in client.generate_content(
                prompt=prompt,
                system_prompt=system_prompt,
                output_format="json",
            ):
                if isinstance(chunk, dict):
                    return chunk
            return {}
        except Exception as exc:
            logging.error("Attack path narrative generation failed: %s", exc)
            return {}

    async def generate_markdown(
        self,
        prompt: str,
        markdown: Optional[str] = None,
    ) -> AsyncGenerator[str, None]:
        """Streams DSL Markdown from a natural language prompt."""
        client = await self._get_client()
        user_prompt = f"User request: {prompt}"
        if markdown:
            user_prompt += f"\n\nExisting Threat Model to update/expand:\n{markdown}"
        try:
            async for chunk in client.generate_content(
                prompt=user_prompt,
                system_prompt=_get_prompt("dsl_generation", "system"),
                stream=True,
            ):
                yield chunk
        except Exception as e:
            logging.error(f"Error generating markdown via LiteLLM: {e}")
            yield f"Error: {e}"
