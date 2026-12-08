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

from abc import ABC, abstractmethod
from typing import Any, AsyncGenerator, Dict, List, Optional


class BaseLLMProvider(ABC):
    @abstractmethod
    async def check_connection(self) -> bool:
        """Checks if the LLM provider is reachable and responsive."""
        pass

    @abstractmethod
    async def generate_threats(
        self,
        component: Dict,
        context: Dict,
    ) -> List[Dict]:
        """Generates STRIDE threats for a component."""
        pass

    @abstractmethod
    async def generate_markdown(
        self,
        prompt: str,
        markdown: Optional[str] = None,
    ) -> AsyncGenerator[str, None]:
        """Streams DSL Markdown from a natural language prompt.

        This is an async generator — callers must use ``async for chunk in ...``.
        Each yielded value is a string token from the LLM stream.
        """
        raise NotImplementedError
        yield  # pragma: no cover — makes this an abstract async generator

    async def generate_ciso_triage(
        self,
        prompt: str,
        system_prompt: str,
    ) -> Dict:
        """Generates a CISO-level risk briefing from the full threat landscape.

        Optional — providers that do not override this return an empty dict,
        which causes the CISO triage section to be omitted from the report.

        Args:
            prompt:        User-facing prompt containing the threat summary.
            system_prompt: CISO analyst system instruction from prompts.yaml.

        Returns:
            A dict with keys: ``posture_score``, ``posture_label``,
            ``top_findings``, ``quick_wins``, ``narrative``.
            Returns ``{}`` on failure or when not overridden.
        """
        return {}

    async def generate_soc_analysis(
        self,
        batch_prompt: str,
        system_prompt: str,
    ) -> List[Dict]:
        """Generates SOC detection analysis for a batch of threats.

        Optional — providers that do not override this return an empty list,
        which causes ``AIService._enrich_with_soc_analysis`` to skip silently.

        Args:
            batch_prompt:  User-facing prompt containing the threat batch and
                           the compressed model digest.
            system_prompt: SOC analyst system instruction from prompts.yaml.

        Returns:
            A list of dicts, one per threat, each containing:
            ``threat_id``, ``detectability``, ``missing_logs``,
            ``siem_rules``, ``iocs``.
        """
        return []

    async def generate_json(
        self, prompt: str, system_prompt: str, temperature: Optional[float] = None, review: bool = False,
    ) -> Any:
        """One call, parsed JSON back. ``review`` selects the provider's ``review_model``.

        Optional — returns an empty dict on failure or when not overridden.
        """
        return {}

    async def generate_debate_turn(
        self,
        prompt: str,
        system_prompt: str,
        temperature: Optional[float] = None,
    ) -> Dict:
        """Generates one Red or Blue turn in an adversarial debate round.

        Optional — providers that do not override this return an empty dict,
        which causes RedBlueDebateEngine to skip the turn gracefully.

        Args:
            prompt:        Role-specific user prompt (grounding + prior turn summary).
            system_prompt: Red or Blue persona system instruction from prompts.yaml.

        Returns:
            A dict with keys: ``viability_score`` and role-specific keys
            (``techniques_attempted``/``failed_alternatives`` for Red,
            ``techniques_blocked``/``detection_gaps`` for Blue), plus
            ``rationale`` and ``evidence``. Returns ``{}`` on failure or when
            not overridden.
        """
        return {}

    async def generate_attack_path_narrative(
        self,
        prompt: str,
        system_prompt: str,
    ) -> Dict:
        """Generates a short grounded narrative for an already-computed discovered
        attack path (AttackFlowGenerator.get_paths_summary — hops/techniques/targets
        are fixed before this call, the model explains them, it does not design them).

        Optional — providers that do not override this return an empty dict, which
        causes the narrative to be omitted for that path.

        Args:
            prompt:        Path-specific user prompt (grounding facts for one path).
            system_prompt: Narrative persona system instruction from prompts.yaml.

        Returns:
            A dict with keys ``narrative`` and ``business_impact``. Returns ``{}``
            on failure or when not overridden. Callers must reject any response
            containing an ID pattern (T####, CVE-, CAPEC-, D3-) — the persona is
            instructed never to emit one, so any that appear are a grounding
            violation, not a fact to trust.
        """
        return {}
