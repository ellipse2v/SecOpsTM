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
import re
import yaml
import logging
import queue
import json
import asyncio
import threading
from pathlib import Path
from typing import Optional, List, Dict, Any
from threat_analysis.utils import extract_json_from_llm_response, resolve_model_relative_path
from pytm import Threat  # Keep original Threat import for direct pytm usage where needed
from threat_analysis.core.models_module import ExtendedThreat, is_adversary_actor
from threat_analysis.core.ai_cache import AIThreatCache
from threat_analysis.custom_threats import RuleBasedThreatGenerator
from threat_analysis.core.ai_threat_grounding import contains_placeholder, score_grounding
from threat_analysis.core.threat_vote import vote as threat_vote
from threat_analysis.core.asset_technique_mapper import AssetTechniqueMapper
from threat_analysis.core.attack_candidates import (
    candidate_techniques, filter_attack_ids, format_candidates,
)
from threat_analysis.ai_engine.ai_runtime import (
    PERF_CONFIDENCE_THRESHOLD,
    PROFILE_PERF,
    resolve_profile,
    detect_provider_from_env,
    run_stats,
    select_provider,
)
from threat_analysis.ai_engine.rag_service import RAGThreatGenerator
from threat_analysis.ai_engine.prompt_loader import section as _get_prompt_section
from threat_analysis.core.system_review import review_system
from threat_analysis.core.threat_knowledge import reference_section
from threat_analysis.ai_engine.providers.base_provider import BaseLLMProvider
from threat_analysis.ai_engine.providers.litellm_provider import LiteLLMProvider


_RAG_BUILD_CMD = "python tooling/build_vector_store.py"
_RAG_DEPS_CMD = "pip install -r requirements.txt"

# AI threats with the same STRIDE category and techniques kept across one model.
_MAX_SAME_AI_THREAT = 2


def _log_rag_init_failure(exc: Exception) -> None:
    """Log a RAG init failure with actionable instructions."""
    msg = str(exc)
    if "No module named" in msg:
        missing = msg.replace("No module named ", "").strip("'\"")
        logging.warning(
            "RAG unavailable — missing dependency '%s'. "
            "1) Install deps: %s  2) Build knowledge base: %s",
            missing, _RAG_DEPS_CMD, _RAG_BUILD_CMD,
        )
    elif "Vector store not found" in msg or "FileNotFoundError" in type(exc).__name__:
        logging.warning(
            "RAG unavailable — vector store not built yet. "
            "1) Install deps: %s  2) Build knowledge base: %s",
            _RAG_DEPS_CMD, _RAG_BUILD_CMD,
        )
    else:
        logging.warning(
            "RAG unavailable (%s). "
            "1) Install deps: %s  2) Build knowledge base: %s",
            exc, _RAG_DEPS_CMD, _RAG_BUILD_CMD,
        )


class AIService:
    # Class-level persistent background event loop for sync wrappers (P2).
    _sync_loop: Optional[asyncio.AbstractEventLoop] = None
    _sync_loop_lock = threading.Lock()

    def __init__(self, config_path: str, ai_status_event_queue: Optional[queue.Queue] = None,
                 force_disable_rag: bool = False):
        self.provider: Optional[BaseLLMProvider] = None
        self.rag_generator = None
        self.ai_online = False
        self._config_path = config_path
        self.ai_config = self._load_ai_config(config_path)
        self.ai_status_event_queue = ai_status_event_queue
        # CLI --no-rag override — skips the RAG pre-warm (chromadb+embeddings, can take
        # minutes cold) regardless of rag.enabled in ai_config.yaml. Component-level AI
        # enrichment is unaffected — only system-level RAG threats are skipped.
        self._force_disable_rag = force_disable_rag
        self.rate_limit_sleep: float = self.ai_config.get(
            "threat_generation", {}
        ).get("rate_limit_sleep", 0.0)
        self.max_concurrent: int = self.ai_config.get(
            "threat_generation", {}
        ).get("max_concurrent_ai_requests", 1)
        # 0 = no limit
        self.max_threats_per_component: int = int(self.ai_config.get(
            "threat_generation", {}
        ).get("max_threats_per_component", 0))
        self.profile: str = resolve_profile(self.ai_config)
        self.confidence_threshold: float = float(self.ai_config.get(
            "threat_generation", {}
        ).get("confidence_threshold", 0.0))
        # 0 = no threshold (always run RAG when otherwise enabled).
        self.rag_min_components: int = int(self.ai_config.get(
            "rag", {}
        ).get("min_components", 0))
        _st = self.ai_config.get("threat_generation", {}).get("sync_timeouts", {})
        self._rag_prewarm_timeout: float = float(_st.get("rag_prewarm", 300))
        self._rag_sync_timeout: float = float(_st.get("rag_sync", 120))
        self._markdown_sync_timeout: float = float(_st.get("markdown_sync", 180))
        # Semaphore is created in init_ai() where the event loop is active.
        self._ai_semaphore: Optional[asyncio.Semaphore] = None


    @staticmethod
    def _validate_ai_config(config: Dict[str, Any]) -> List[str]:
        """Validates AI configuration structure and returns a list of warning messages.

        Uses only stdlib Python — no jsonschema dependency.
        Designed for graceful degradation: warnings are logged, no exceptions raised.

        Args:
            config: Parsed ai_config.yaml as a dict.

        Returns:
            A list of human-readable warning strings (empty list means config is valid).
        """
        warnings: List[str] = []

        providers = config.get("ai_providers")
        if not isinstance(providers, dict) or not providers:
            warnings.append(
                "ai_providers is missing or empty — no LLM provider is configured."
            )
        else:
            enabled_providers = [
                name for name, cfg in providers.items()
                if isinstance(cfg, dict) and cfg.get("enabled")
            ]
            if not enabled_providers and not detect_provider_from_env(providers):
                # Not a misconfiguration: no key set means rule engine only.
                logging.info(
                    "No provider has 'enabled: true' and no provider API key is set "
                    "(e.g. NVIDIA_NIM_API_KEY): AI features off, rule engine only."
                )
            for name in enabled_providers:
                cfg = providers[name]
                if not cfg.get("model"):
                    warnings.append(
                        f"Provider '{name}' is enabled but has no 'model' defined."
                    )

        threat_gen = config.get("threat_generation", {})
        if isinstance(threat_gen, dict):
            rate_sleep = threat_gen.get("rate_limit_sleep")
            if rate_sleep is not None:
                try:
                    if float(rate_sleep) < 0:
                        warnings.append(
                            f"threat_generation.rate_limit_sleep={rate_sleep!r} is negative; "
                            "expected a non-negative number."
                        )
                except (TypeError, ValueError):
                    warnings.append(
                        f"threat_generation.rate_limit_sleep={rate_sleep!r} is not a valid number."
                    )

            max_concurrent = threat_gen.get("max_concurrent_ai_requests")
            if max_concurrent is not None:
                try:
                    if int(max_concurrent) < 1:
                        warnings.append(
                            f"threat_generation.max_concurrent_ai_requests={max_concurrent!r} "
                            "must be >= 1."
                        )
                except (TypeError, ValueError):
                    warnings.append(
                        f"threat_generation.max_concurrent_ai_requests={max_concurrent!r} "
                        "is not a valid integer."
                    )

        return warnings

    def _new_rag_generator(self) -> RAGThreatGenerator:
        """RAG generator bound to the same ai_config.yaml as this service, not the CWD's."""
        return RAGThreatGenerator(ai_config_path=str(self._config_path))

    def _load_ai_config(self, config_path: str) -> Dict[str, Any]:
        """Loads AI configuration from ai_config.yaml."""
        if not os.path.exists(config_path):
            logging.error(f"AI config file not found: {config_path}. Cannot initialize AI features.")
            return {}
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)
        except yaml.YAMLError as e:
            logging.error(f"Error parsing AI config YAML from {config_path}: {e}")
            return {}

        for warning in self._validate_ai_config(config or {}):
            logging.warning("[ai_config] %s", warning)

        return config or {}

    def _load_context(self, threat_model=None) -> Dict[str, Any]:
        """Build global AI context from the DSL ## Context keys on the threat model.

        Keys accepted directly in ## Context (priority: DSL > context/*.yaml):
          system_description, sector, deployment_environment, data_sensitivity,
          internet_facing, user_base, compliance_requirements, integrations

        config/context.yaml has been removed — all context is now per-model.
        """
        if threat_model is None:
            return {}
        ctx_cfg = getattr(threat_model, "context_config", {})
        _AI_KEYS = {
            "system_description", "sector", "deployment_environment",
            "data_sensitivity", "internet_facing", "user_base",
            "compliance_requirements", "integrations",
        }
        return {k: v for k, v in ctx_cfg.items() if k in _AI_KEYS}

    def _load_model_context(self, threat_model) -> Dict[str, Any]:
        """Load the model-specific GDAF context file and extract AI-relevant fields.

        Uses the same resolution order as utils.resolve_gdaf_context():
          1. gdaf_context key in ## Context DSL section (relative to model file)
          2. {model_dir}/context/*.yaml auto-discovery
          3. Returns {} if nothing found (no fallback to config/context.yaml —
              that is loaded separately by _load_context()).

        Extracted fields merged into the AI prompt context:
          sector, compliance_requirements, data_sensitivity,
          deployment_environment, internet_facing,
          threat_actor_profiles (formatted summary), business_goals_to_protect.
        """
        ctx_cfg = getattr(threat_model, "context_config", {})
        dsl_path = ctx_cfg.get("gdaf_context")
        model_path = getattr(threat_model, "_model_file_path", None)

        context_path = None
        if dsl_path:
            p = resolve_model_relative_path(dsl_path, model_path)
            if p is not None and p.is_file():
                context_path = p
            if context_path is None:
                logging.debug("AI: gdaf_context '%s' declared but not found; skipping model context enrichment.", dsl_path)
        if context_path is None and model_path:
            context_dir = Path(model_path).parent / "context"
            if context_dir.exists():
                yaml_files = sorted(context_dir.glob("*.yaml")) + sorted(context_dir.glob("*.yml"))
                if yaml_files:
                    context_path = yaml_files[0]

        if context_path is None:
            return {}

        try:
            with open(context_path, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f) or {}
            logging.info("AI: enriching prompts with model context from %s", context_path)

            # Format threat actor profiles as a concise block for the prompt
            threat_actors = data.get("threat_actors", [])
            actor_lines: List[str] = []
            for ta in threat_actors:
                name = ta.get("name", "Unknown")
                soph = ta.get("sophistication", "medium")
                entry = ta.get("entry_preference", "")
                ttps = ta.get("known_ttps", [])
                ttp_str = (", ".join(ttps[:6]) + ("…" if len(ttps) > 6 else "")) if ttps else "all techniques"
                line = f"- **{name}** (sophistication: {soph}"
                if entry:
                    line += f", entry: {entry}"
                line += f") — TTPs: {ttp_str}"
                actor_lines.append(line)

            goals = data.get("business_goals_to_protect", [])
            goals_str = "\n".join(f"- {g}" for g in goals) if goals else ""

            return {
                "sector": data.get("sector", ""),
                "compliance_requirements": data.get("compliance_requirements", []),
                "data_sensitivity": data.get("data_sensitivity", ""),
                "deployment_environment": data.get("deployment_environment", ""),
                "internet_facing": data.get("internet_facing"),
                "threat_actor_profiles": "\n".join(actor_lines),
                "business_goals_to_protect": goals_str,
            }
        except Exception as e:
            logging.warning("AI: could not load model context from %s: %s", context_path, e)
            return {}

    async def init_ai(self):
        """Initializes the AI services."""
        logging.info("Initializing AI services...")

        # Resolve enabled provider config and instantiate LiteLLMProvider
        provider_name, enabled_config = select_provider(self.ai_config)

        # Pre-warm RAG in a background thread immediately, in parallel with the AI connection
        # check.  RAGThreatGenerator loads chromadb + embeddings (~26s cold) which is independent
        # of litellm being available (~64s cold import).  By the time check_connection() returns,
        # RAG components will already be loaded — net savings ≈ 26s on first startup.
        # run_in_executor returns an asyncio.Future that can be awaited without blocking the loop.
        rag_enabled = (not self._force_disable_rag) and self.ai_config.get("rag", {}).get("enabled", False)
        if provider_name is None:
            # No provider, no RAG use: do not load chromadb and the embedding model.
            rag_enabled = False
        if self._force_disable_rag:
            logging.info("RAG disabled by --no-rag.")
        rag_task: Optional[asyncio.Future] = None
        if rag_enabled:
            logging.info("RAG pre-warm started (parallel to AI connection check).")
            loop = asyncio.get_running_loop()
            rag_task = loop.run_in_executor(None, self._new_rag_generator)

        self.provider = LiteLLMProvider(enabled_config, config_path=Path(self._config_path))
        self.ai_online = await self.provider.check_connection()

        # Semaphore must be created inside the active event loop (not in __init__).
        self._ai_semaphore = asyncio.Semaphore(self.max_concurrent)
        logging.info("AI semaphore initialized with max_concurrent=%d.", self.max_concurrent)

        # Collect RAG pre-warm result (or fall back to synchronous init)
        if rag_enabled and self.ai_online:
            if rag_task is not None:
                try:
                    self.rag_generator = await asyncio.wait_for(rag_task, timeout=self._rag_prewarm_timeout)
                    logging.info("RAG service initialized (pre-warmed).")
                except Exception as e:
                    logging.warning("RAG pre-warm failed (%s); retrying synchronously.", e)
                    try:
                        self.rag_generator = self._new_rag_generator()
                        logging.info("RAG service initialized (synchronous fallback).")
                    except Exception as e2:
                        _log_rag_init_failure(e2)
                        self.rag_generator = None
            else:
                try:
                    self.rag_generator = self._new_rag_generator()
                    logging.info("RAG service initialized.")
                except Exception as e:
                    _log_rag_init_failure(e)
                    self.rag_generator = None
        else:
            if rag_task is not None:
                rag_task.cancel()
            if rag_enabled and not self.ai_online:
                logging.info("RAG service skipped: AI provider is offline.")
            else:
                logging.info("RAG service disabled in config.")
            self.rag_generator = None

        if self.ai_status_event_queue:
            data = {"ai_online": self.ai_online}
            self.ai_status_event_queue.put(f"event: ai_status\ndata: {json.dumps(data)}\n\n")

        logging.info(f"AI services initialized. Online: {self.ai_online}")

    async def generate_markdown_from_prompt(self, prompt: str, markdown: Optional[str] = None):
        """Streams DSL Markdown from a natural language prompt (async generator)."""
        if not self.ai_online or not self.provider:
            yield "Error: AI server is offline."
            return
        async for chunk in self.provider.generate_markdown(prompt, markdown):
            yield chunk

    @classmethod
    def _get_sync_loop(cls) -> asyncio.AbstractEventLoop:
        """Returns (or lazily starts) a persistent background event loop.

        A single daemon thread running loop.run_forever() is reused across all
        calls, avoiding the overhead of creating a new thread + event loop per
        invocation (P2 fix).
        """
        if cls._sync_loop is None or cls._sync_loop.is_closed():
            with cls._sync_loop_lock:
                if cls._sync_loop is None or cls._sync_loop.is_closed():
                    loop = asyncio.new_event_loop()
                    t = threading.Thread(
                        target=loop.run_forever,
                        daemon=True,
                        name="ai-sync-loop",
                    )
                    t.start()
                    cls._sync_loop = loop
        return cls._sync_loop

    async def _collect_markdown_chunks(self, prompt: str, markdown: Optional[str]) -> List[str]:
        """Collects all streamed chunks from generate_markdown_from_prompt into a list."""
        chunks: List[str] = []
        async for chunk in self.generate_markdown_from_prompt(prompt, markdown):
            chunks.append(chunk)
        return chunks

    def generate_rag_threats_sync(self, threat_model) -> List[ExtendedThreat]:
        """Sync wrapper around _generate_rag_threats.

        Submits the coroutine to the persistent background event loop and blocks
        until the result is ready.  Safe to call from sync Flask routes.
        Returns an empty list when the RAG generator is unavailable.
        """
        if not self.rag_generator:
            return []
        future = asyncio.run_coroutine_threadsafe(
            self._generate_rag_threats(threat_model),
            self._get_sync_loop(),
        )
        try:
            return future.result(timeout=self._rag_sync_timeout)
        except Exception as exc:
            logging.warning("generate_rag_threats_sync failed: %s", exc)
            return []

    def generate_markdown_from_prompt_sync(self, prompt: str, markdown: Optional[str] = None):
        """Sync wrapper around generate_markdown_from_prompt.

        Submits the coroutine to the persistent background event loop via
        run_coroutine_threadsafe(), then blocks until the result is ready.
        This is safe to call from inside an already-running asyncio loop
        (e.g. Flask async routes) because the coroutine runs in a separate loop.
        """
        logging.debug("Generating markdown from prompt (sync)...")
        future = asyncio.run_coroutine_threadsafe(
            self._collect_markdown_chunks(prompt, markdown),
            self._get_sync_loop(),
        )
        try:
            chunks = future.result(timeout=self._markdown_sync_timeout)
        except Exception as exc:
            logging.warning("generate_markdown_from_prompt_sync failed: %s", exc)
            return iter(["Error: AI generation failed or timed out."])
        return iter(chunks)

    @staticmethod
    def _count_components(threat_model) -> int:
        """Counts actors + servers across the main model and any sub-models —
        matches what _generate_rag_threats actually sends as RAG context."""
        count = len(threat_model.actors) + len(threat_model.servers)
        for sub in getattr(threat_model, "sub_models", []):
            count += len(sub.actors) + len(sub.servers)
        return count

    @staticmethod
    def rag_queries(threat_model, limit: int = 40) -> List[str]:
        """One retrieval query per server, actor and protocol dataflow of the model and
        its sub-models, e.g. "vpn-gateway Remote-Access-VPN in Corporate Network:
        internet_facing, credentials_stored" or "IEC-104 traffic from DMS to RTU"."""
        skip = {"name", "object", "boundary", "business_value", "type", "description"}

        def _describe(item) -> str:
            el = item.get("object") if isinstance(item, dict) else item
            attrs = item if isinstance(item, dict) else {}
            kind = attrs.get("type") or getattr(el, "stereotype", "") or el.__class__.__name__
            name = attrs.get("name") or getattr(el, "name", "")
            boundary = getattr(attrs.get("boundary"), "name", "")
            desc = attrs.get("description") or getattr(el, "description", "") or ""
            traits = [k if v is True else f"{k}={v}" for k, v in attrs.items()
                      if k not in skip and v not in (None, False, "", [], {})
                      and isinstance(v, (bool, str, int, float))]
            text = f"{kind} {name}" + (f" in {boundary}" if boundary else "")
            details = ", ".join(t for t in [str(desc)[:300]] + traits if t)
            return f"{text}: {details}" if details else text

        queries: List[str] = []
        for tm in [threat_model] + list(getattr(threat_model, "sub_models", [])):
            for item in list(tm.servers) + list(tm.actors):
                if item is not None and not isinstance(item, str):
                    queries.append(_describe(item))
            for flow in tm.dataflows:
                proto = getattr(flow, "protocol", "") or ""
                if not proto:
                    continue
                src = getattr(getattr(flow, "source", None), "name", "")
                dst = getattr(getattr(flow, "sink", None), "name", "")
                plain = "" if getattr(flow, "is_encrypted", False) else ", unencrypted"
                queries.append(f"{proto} traffic from {src} to {dst} ({getattr(flow, 'name', '')}{plain})")
        return list(dict.fromkeys(q for q in queries if q.strip()))[:limit]

    async def _generate_rag_threats(self, threat_model) -> List[ExtendedThreat]: # Return List[ExtendedThreat]
        """
        Generates system-level threats using the RAG service.

        A2: includes sub-model content so RAG receives the full project context
        and can identify cross-model / cross-boundary threats.
        """
        if not self.rag_generator:
            return []

        component_count = self._count_components(threat_model)
        if self.rag_min_components > 0 and component_count < self.rag_min_components:
            logging.info(
                "Skipping system-level RAG (%d components < rag.min_components=%d).",
                component_count, self.rag_min_components,
            )
            return []

        logging.debug("Generating system-level threats using RAG...")

        def _model_markdown(tm, label: str = "") -> str:
            """Render a single ThreatModel as Markdown for RAG context."""
            header = label or tm.tm.name
            md = f"# System Model: {header}\n\n"
            md += f"## Description\n\n{tm.tm.description}\n\n"
            md += "## Components\n\n"
            # Actors and servers may be stored as dicts (with 'object' key) or as objects
            def _to_obj(item):
                if isinstance(item, dict):
                    return item.get('object') or item.get('name')
                return item

            actors_objs = [_to_obj(a) for a in tm.actors]
            servers_objs = [_to_obj(s) for s in tm.servers]
            elements = [e for e in (actors_objs + servers_objs + list(tm.dataflows)) if e is not None]
            for element in elements:
                name = getattr(element, 'name', str(element))
                md += f"### {name}\n\n"
                md += f"- **Type:** {element.stereotype if hasattr(element, 'stereotype') else element.__class__.__name__}\n"
                md += f"- **Description:** {getattr(element, 'description', '')}\n"
                if hasattr(element, 'protocol'):
                    md += f"- **Protocol:** {element.protocol}\n"
                md += "\n"
            return md

        # Main model markdown
        tm_markdown_content = _model_markdown(threat_model)

        # Append sub-model content when running in project mode (cross-model context)
        for sub in getattr(threat_model, "sub_models", []):
            try:
                tm_markdown_content += "\n---\n\n" + _model_markdown(sub, label=f"Sub-model: {sub.tm.name}")
            except Exception as exc:
                logging.warning("Could not append sub-model to RAG context: %s", exc)

        rag_cfg = self.ai_config.get("rag", {})
        _top_k = int(rag_cfg.get("top_k_examples", 5))
        queries = self.rag_queries(threat_model) if rag_cfg.get("per_element_queries", True) else None
        rag_generated_threats_json = self.rag_generator.generate_threats(
            tm_markdown_content,
            k=int(rag_cfg.get("top_k_per_element", 3)) if queries else _top_k,
            queries=queries,
            max_documents=int(rag_cfg.get("max_documents", 15)),
        )
        
        pytm_rag_threats = []
        severity_map = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        likelihood_map = {"high": 5, "medium": 3, "low": 1}

        for threat_json in rag_generated_threats_json:
            if not isinstance(threat_json, dict):
                logging.warning("RAG: skipping non-dict item in threat list: %r", threat_json)
                continue
            if contains_placeholder(threat_json):
                run_stats.add("dropped_placeholder")
                logging.warning("RAG: dropped '%s' — it cites a placeholder identifier.",
                                threat_json.get('name', '?'))
                continue
            try:
                description = f"(RAG-LLM) {threat_json.get('name', 'N/A')}: {threat_json.get('description', '')}"
                likelihood = likelihood_map.get(threat_json.get('likelihood', 'medium').lower(), 3)
                impact = severity_map.get(threat_json.get('impact', 'medium').lower(), 3)
                new_threat = ExtendedThreat(
                    SID=threat_json.get('name', 'Generic RAG Threat'),
                    description=description,
                    category=threat_json.get('category', 'Generic RAG Threat'),
                    impact=impact,
                    source="LLM",
                )
                # pytm's own `likelihood` field is a validated str (e.g. "High"); our
                # 1-5 severity score is a distinct, SecOpsTM-only signal, so it's kept
                # under its own attribute rather than colliding with pytm's field.
                new_threat.likelihood_score = likelihood
                new_threat.capec_ids = [
                    c for c in threat_json.get('capec_ids', [])
                    if isinstance(c, str) and c.upper().startswith('CAPEC-')
                ]
                new_threat.ai_details = threat_json
                new_threat.confidence = float(threat_json.get('confidence', 0.75))
                pytm_rag_threats.append(new_threat)
            except Exception as exc:
                logging.warning("RAG: failed to build ExtendedThreat from %r: %s", threat_json, exc)

        logging.debug(f"Generated {len(pytm_rag_threats)} system-level RAG threats.")
        return pytm_rag_threats

    async def _enrich_with_ai_threats(self, threat_model, ai_status_event_queue: Optional[queue.Queue] = None,
                                      project_threats: Optional[List[str]] = None):
        """Enriches model components with AI-generated threats.

        ``project_threats``: in a project, what the system review reported at the levels
        already done ("- model | component | category | title"); this level's are appended.

        Pipeline:
          1. RAG system-level threats (unchanged)
          2. Build component_details for all elements (actors + servers + boundaries)
             — dataflows are excluded (2a): their threats are covered by source/sink servers
          3. Apply cached threats immediately (no LLM call)
          4. Batch uncached elements (3a): one LLM call per batch of batch_size components
             — falls back to individual calls when provider lacks generate_threats_batch
          5. SOC analysis pass
        """
        # 1. System-level RAG threats — isolated in its own try/except so a RAG-side bug
        # (e.g. a malformed prompt template) degrades to "no RAG threats" instead of
        # aborting the per-component enrichment below, which is the main value driver.
        gen_cfg = self.ai_config.get("threat_generation", {}) or {}
        system_scope = gen_cfg.get("ai_scope", "component") == "system"
        # In system scope the RAG pass used to be skipped, so a built vector store was
        # loaded and never queried. It now runs unless rag.with_system_review is false.
        rag_in_system = bool(self.ai_config.get("rag", {}).get("with_system_review", True))
        if self.ai_online and self.rag_generator and (not system_scope or rag_in_system):
            try:
                system_rag_threats = await self._generate_rag_threats(threat_model)
            except Exception as exc:
                logging.warning("System-level RAG threat generation failed (non-fatal): %s", exc)
                system_rag_threats = []
            if not hasattr(threat_model.tm, 'global_threats_llm'):
                threat_model.tm.global_threats_llm = []
            threat_model.tm.global_threats_llm.extend(system_rag_threats)
            logging.debug("Appended %d global RAG threats.", len(system_rag_threats))

        # Build shared context
        dsl_ctx = self._load_context(threat_model)
        model_ctx = self._load_model_context(threat_model)
        has_internet_facing = (
            dsl_ctx.get("internet_facing") is not None
            or model_ctx.get("internet_facing") is not None
        )
        context: Dict[str, Any] = {
            **{k: v for k, v in model_ctx.items() if v not in (None, "", [], {})},
            **{k: v for k, v in dsl_ctx.items() if v not in (None, "", [], {})},
            "system_description": (
                dsl_ctx.get("system_description")
                or model_ctx.get("system_description", "")
                or threat_model.tm.description
            ),
            "internet_facing": (
                dsl_ctx.get("internet_facing") or model_ctx.get("internet_facing")
                if has_internet_facing
                else any(s.get('is_public') for s in threat_model.servers)
            ),
        }
        context.setdefault("data_sensitivity", "High")
        if model_ctx.get("sector"):
            logging.info("AI: prompt context enriched — sector=%s  compliance=%s  actors=%d",
                         model_ctx["sector"],
                         model_ctx.get("compliance_requirements", []),
                         len(model_ctx.get("threat_actor_profiles", "").splitlines()))

        # 2a: actors + servers + boundaries only — dataflows excluded. An adversary
        # actor is where threats come from, not an asset: the attacks it carries out
        # are analysed on the components its flows reach (their inbound flows name it).
        adversaries = [a['name'] for a in threat_model.actors if is_adversary_actor(a)]
        if adversaries:
            logging.info("AI: skipping adversary actor(s) %s — threat sources, not assets",
                         ", ".join(adversaries))
        all_elements = (
            [a['object'] for a in threat_model.actors if not is_adversary_actor(a)]
            + [s['object'] for s in threat_model.servers]
        )
        # Boundaries are not analysed: a zone is not an asset, and its threats repeated
        # those of the components inside it.

        # What the rules already report, so that the LLM adds to it instead of repeating it.
        rule_engine = RuleBasedThreatGenerator(threat_model)
        try:
            rule_threats = rule_engine.generate_threats()
        except Exception as exc:
            logging.warning("AI: rule threats unavailable for the prompts (non-fatal): %s", exc)
            rule_threats = []
        known_by_component: Dict[str, List[Dict]] = {}
        for t in rule_threats:
            known_by_component.setdefault(str(t["component"]), []).append(t)

        for element in all_elements:
            if not hasattr(element, 'threats'):
                element.threats = []

        total_elements = len(all_elements)
        processed_elements = 0

        # Lookup maps: object → DSL props dict
        _server_props_map = {s['object']: s for s in threat_model.servers}
        _actor_props_map = {a['object']: a for a in threat_model.actors}
        _boundary_props_map = {
            b_info['boundary']: b_info
            for b_info in threat_model.boundaries.values()
            if b_info.get('boundary') is not None
        }
        _KNOWN_PROPS = {
            'name', 'object', 'boundary', 'business_value', 'type', 'machine',
            'waf', 'ids', 'ips', 'redundant', 'confidentiality', 'integrity',
            'availability', 'encryption', 'auth_protocol', 'mfa_enabled', 'tags',
            'description', 'submodel', 'color', 'isTrusted', 'authenticity',
            'businessValue', 'is_public', 'is_authenticated', 'is_encrypted',
            'protocol', 'type_',
        }

        def _flow_desc(df) -> str:
            """Rich single-line description of a dataflow including all security attributes."""
            parts = [f"{df.source.name} \u2192 {df.sink.name}"]
            if getattr(df, 'protocol', None):
                parts.append(f"[{df.protocol}]")
            flags = []
            if getattr(df, 'is_encrypted', False):
                flags.append("encrypted")
            if getattr(df, 'vpn', False):
                flags.append("VPN")
            auth_type = getattr(df, 'authentication', None)
            if auth_type and str(auth_type).lower() not in ('none', 'false', ''):
                flags.append(f"auth={auth_type}")
            elif getattr(df, 'is_authenticated', False):
                flags.append("authenticated")
            authz_type = getattr(df, 'authorization', None)
            if authz_type and str(authz_type).lower() not in ('none', 'false', ''):
                flags.append(f"authz={authz_type}")
            if getattr(df, 'ip_filtered', False):
                flags.append("IP-filtered")
            if getattr(df, 'readonly', False):
                flags.append("read-only")
            if getattr(df, 'integrity_protected', None) is True:
                flags.append("signed messages")
            elif getattr(df, 'integrity_protected', None) is False:
                flags.append("no message integrity")
            if flags:
                parts.append(f"({', '.join(flags)})")
            data_objs = getattr(df, 'data', []) or []
            if data_objs:
                labels = []
                for d in data_objs:
                    cls = getattr(d, 'classification', None)
                    if cls is not None:
                        cls_name = cls.name if hasattr(cls, 'name') else str(cls)
                        label = f"{d.name}:{cls_name}"
                    else:
                        label = d.name
                    # The data flags the model declares (they were never shown to the model)
                    traits = [word for attr, word in (
                        ('isPII', 'personal data'), ('isPassword', 'password'),
                        ('isCryptographicKey', 'cryptographic key'), ('isCredentials', 'credentials'),
                        ('isIntegrityCritical', 'integrity-critical'),
                        ('isConfidentialityCritical', 'confidentiality-critical'),
                    ) if getattr(d, attr, False) is True]
                    life = getattr(d, 'credentialsLife', None)
                    life = getattr(life, 'name', life)
                    if isinstance(life, str) and life.upper() in ('HARDCODED', 'LONG', 'MANUAL'):
                        traits.append(f"{life.lower()} credentials")
                    labels.append(f"{label} ({', '.join(traits)})" if traits else label)
                parts.append(f"data=[{', '.join(labels)}]")
            src_trusted = getattr(getattr(df.source, 'inBoundary', None), 'isTrusted', None)
            sink_trusted = getattr(getattr(df.sink, 'inBoundary', None), 'isTrusted', None)
            if src_trusted is not None and sink_trusted is not None and src_trusted != sink_trusted:
                direction = "trusted\u2192untrusted" if src_trusted else "untrusted\u2192trusted"
                parts.append(f"[TRUST CROSSING: {direction}]")
            return " ".join(parts)

        # 2b: trust self.ai_online — no live ping before every run
        if not self.provider or not self.ai_online:
            logging.warning("AI enrichment skipped: provider not available.")
            return

        if self._ai_semaphore is None:
            self._ai_semaphore = asyncio.Semaphore(self.max_concurrent)

        _model_path = getattr(threat_model, '_model_file_path', None)
        cache = AIThreatCache(
            _model_path if isinstance(_model_path, (str, Path)) else None
        )
        _progress_lock = asyncio.Lock()

        # ── Inner helpers ──────────────────────────────────────────────────────────

        ai_seen: Dict[Any, int] = {}  # (category, technique families) → AI threats kept

        def _build_component_details(element) -> Dict:
            """Extract a component_details dict from a model element."""
            props = (
                _server_props_map.get(element)
                or _actor_props_map.get(element)
                or _boundary_props_map.get(element)
                or {}
            )
            is_boundary_element = element.__class__.__name__ in ("SecOpsBoundary", "Boundary")
            is_actor = element in _actor_props_map
            if is_boundary_element:
                trusted = getattr(element, 'isTrusted', False)
                b_type = props.get('type', '')
                type_prefix = f"{b_type}, " if b_type else ""
                trust_boundary_str = f"Self ({type_prefix}{'TRUSTED' if trusted else 'UNTRUSTED'})"
                elem_type = f"Trust Boundary ({type_prefix}{'Trusted' if trusted else 'Untrusted'})"
            else:
                boundary_obj = getattr(element, 'inBoundary', None)
                if boundary_obj:
                    trusted = getattr(boundary_obj, 'isTrusted', False)
                    trust_boundary_str = (
                        f"{boundary_obj.name} ({'TRUSTED' if trusted else 'UNTRUSTED'})"
                    )
                else:
                    trust_boundary_str = "None assigned"
                elem_type = (
                    props.get('type')
                    or (element.stereotype if getattr(element, 'stereotype', None) else None)
                    or element.__class__.__name__
                )
                if is_actor and "actor" not in str(elem_type).lower():
                    elem_type = f"Actor ({elem_type})"
            machine_type = str(props.get('machine', getattr(element, 'machine', 'unknown')))

            def _declared(key: str) -> Any:
                """The DSL value, or None: a default is not a fact about this component."""
                value = props.get(key, getattr(element, key, None))
                return None if value in (None, "", "unknown", "N/A") else value

            cia_parts = [
                f"{label}: {_declared(key)}"
                for label, key in (("Confidentiality", "confidentiality"),
                                   ("Integrity", "integrity"), ("Availability", "availability"))
                if _declared(key) is not None
            ]
            cia_triad = " | ".join(cia_parts) or "Not specified"
            controls_parts = []
            # WAF, IDS and the like protect infrastructure, not a person.
            if not is_actor:
                for label, key in (("WAF", "waf"), ("IDS", "ids"), ("IPS", "ips"),
                                   ("Redundant", "redundant")):
                    if _declared(key) is not None:
                        controls_parts.append(f"{label}: {'Yes' if _declared(key) else 'No'}")
                if _declared('encryption') is not None:
                    controls_parts.append(f"Encryption at rest: {_declared('encryption')}")
            if _declared('auth_protocol') is not None:
                controls_parts.append(f"Auth protocol: {_declared('auth_protocol')}")
            if _declared('mfa_enabled') is not None:
                controls_parts.append(f"MFA: {'Yes' if _declared('mfa_enabled') else 'No'}")
            security_controls = " | ".join(controls_parts) or "None declared in the model"
            raw_tags = props.get('tags', getattr(element, 'tags', None))
            if isinstance(raw_tags, list):
                technology_tags = ", ".join(str(t) for t in raw_tags) if raw_tags else "N/A"
            elif isinstance(raw_tags, str):
                technology_tags = raw_tags.strip('[]') or "N/A"
            else:
                technology_tags = "N/A"
            authenticity = props.get('authenticity', None)
            auth_detail = (
                authenticity if authenticity
                else ("Yes" if getattr(element, 'is_authenticated', False) else "No")
            )
            business_value = props.get('business_value', getattr(element, 'businessValue', None))
            extra_props = {k: v for k, v in props.items() if k not in _KNOWN_PROPS}
            extra_properties = (
                " | ".join(f"{k}={v}" for k, v in extra_props.items()) if extra_props else "None"
            )
            description = (
                props.get('description', '') or getattr(element, 'description', '') or ""
            )
            inbound_flows = [df for df in threat_model.dataflows if getattr(df, 'sink', None) is element]
            outbound_flows = [df for df in threat_model.dataflows if getattr(df, 'source', None) is element]
            inbound = [_flow_desc(df) for df in inbound_flows]
            outbound = [_flow_desc(df) for df in outbound_flows]

            # Closed list of ATT&CK IDs the LLM may label this element's threats with
            # (see core/attack_candidates.py), and the few-shot examples to show.
            mapper = AssetTechniqueMapper()
            type_key = "actor" if is_actor else mapper._normalize_type(
                str(props.get('type') or elem_type or "")
            )
            services = sorted({
                str(getattr(df, 'protocol', '') or '').lower()
                for df in inbound_flows if getattr(df, 'protocol', None)
            })
            candidates = candidate_techniques(
                type_key,
                is_actor=is_actor,
                asset_attrs={
                    "is_authenticated": any(
                        str(getattr(df, 'authentication', '') or '').lower() not in ('', 'none')
                        or getattr(df, 'is_authenticated', False) for df in inbound_flows
                    ),
                    "is_encrypted": bool(inbound_flows) and all(
                        getattr(df, 'is_encrypted', False) for df in inbound_flows
                    ),
                    "mfa_enabled": props.get('mfa_enabled', False),
                    "tags": props.get('tags', []),
                },
                services=services,
                credentials_stored=bool(props.get('credentials_stored', False)),
                cloud_managed=element in _server_props_map and rule_engine._is_cloud_managed(props),
            )
            known = known_by_component.get(str(element.name), [])
            connected = set()
            for df in inbound_flows + outbound_flows:
                other = df.source if df.sink is element else df.sink
                connected |= {str(getattr(df, 'name', '') or ''), str(other.name)}
                connected |= {str(d.name) for d in getattr(df, 'data', []) or []}
            return {
                "name": element.name,
                "type": elem_type,
                "machine_type": machine_type,
                "technology_tags": technology_tags,
                "description": description,
                "protocol": getattr(element, "protocol", None),
                "trust_boundary": trust_boundary_str,
                "is_public": getattr(element, 'is_public', False),
                "authentication": auth_detail,
                "cia_triad": cia_triad,
                "security_controls": security_controls,
                "business_value": str(business_value) if business_value else "Not specified",
                "extra_properties": extra_properties,
                "inbound_flows": "\n".join(f"  - {f}" for f in inbound) if inbound else "  None",
                "outbound_flows": "\n".join(f"  - {f}" for f in outbound) if outbound else "  None",
                "attack_candidates": format_candidates(candidates),
                "attack_candidate_ids": [tid for tid, _ in candidates],
                "example_type": type_key,
                "known_threats": "\n".join(f"- {t['stride_category']}: {t['description']}" for t in known) or "- none",
                "known_attack_ids": sorted({i for t in known for i in t["attack_ids"]}),
                "connected_names": sorted(connected - {""}),
            }

        def _apply_threats_to_element(element, ai_threats_json: List[Dict], details: Dict) -> None:
            """Convert a list of threat dicts to ExtendedThreat objects on element.

            Each threat's ``confidence`` is replaced by a grounded value derived from
            what it gets right about this component (see ai_threat_grounding) — the
            LLM's self-reported number is not trusted (docs/evaluation.md).
            """
            severity_map = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
            likelihood_map = {"high": 5, "medium": 3, "low": 1}

            candidates = [t for t in (ai_threats_json or []) if isinstance(t, dict)]
            kept = [t for t in candidates if not contains_placeholder(t)]
            if len(kept) < len(candidates):
                run_stats.add("dropped_placeholder", len(candidates) - len(kept))
                logging.warning("AI filter: %s — dropped %d threat(s) citing a placeholder identifier",
                                details["name"], len(candidates) - len(kept))
            candidates = kept
            for t in candidates:
                g = score_grounding(t, details)
                # keep the LLM's original number once; re-derivation on a cache hit
                # must not clobber it with the already-derived value
                t.setdefault("llm_confidence", t.get("confidence"))
                t["confidence"] = g.confidence
                t["grounding_flags"] = g.flags
                t["grounding_signals"] = g.signals
            threshold = self.confidence_threshold
            if self.profile == PROFILE_PERF:
                threshold = min(threshold, PERF_CONFIDENCE_THRESHOLD)
            if threshold > 0:
                kept = [
                    t for t in candidates
                    if float(t.get("confidence", 1.0) or 1.0) >= threshold
                ]
                if len(kept) < len(candidates):
                    run_stats.add("dropped_low_confidence", len(candidates) - len(kept))
                    logging.info("AI filter: %s — dropped %d/%d threat(s) below confidence %.2f (%s profile)",
                                 details["name"], len(candidates) - len(kept), len(candidates),
                                 threshold, self.profile)
                candidates = kept
            if self.max_threats_per_component > 0:
                candidates = sorted(
                    candidates, key=lambda t: float(t.get("confidence", 0.0) or 0.0), reverse=True
                )[: self.max_threats_per_component]

            for threat_json in candidates:
                # Computed once so the ExtendedThreat and the log line below always agree —
                # the LLM occasionally drops 'title' under batch token pressure, and
                # logging the raw (missing) field previously printed "Added AI threat
                # 'None' to ..." even though the threat itself got a sensible default.
                title = threat_json.get('title') or 'Unknown AI Threat'
                threat_desc = f"(AI) {title}: {threat_json.get('description', '')}"
                business_impact = threat_json.get('business_impact', {})
                sev_raw = business_impact.get('severity', 'medium') if isinstance(business_impact, dict) else 'medium'
                severity = severity_map.get(str(sev_raw).lower(), 3)
                likelihood = likelihood_map.get(
                    str(threat_json.get('likelihood', 'medium')).lower(), 3
                )
                new_threat = ExtendedThreat(
                    SID=title,
                    description=threat_desc,
                    category=threat_json.get('category', 'Unknown'),
                    impact=severity,
                    source="AI",
                )
                # See RAG threat construction above: pytm's `likelihood` field is a
                # validated str, so our numeric score lives under its own attribute.
                new_threat.likelihood_score = likelihood
                new_threat.capec_ids = [
                    c for c in threat_json.get('capec_ids', [])
                    if isinstance(c, str) and re.fullmatch(r'CAPEC-\d+', c, re.IGNORECASE)
                ]
                # ATT&CK IDs must come from the element's candidate list: an ID outside
                # it is dropped, and so is a threat left with none.
                attack_ids, off_list = filter_attack_ids(
                    threat_json.get('attack_ids'), details.get("attack_candidate_ids", [])
                )
                if off_list:
                    run_stats.add("dropped_off_list_attack_id", len(off_list))
                    logging.info("AI filter: %s — '%s' cited %s outside its candidate list",
                                 details["name"], title, ", ".join(off_list))
                if not attack_ids and (off_list or self.confidence_threshold > 0):
                    # No technique of this component fits: CAPEC would attach unrelated ones.
                    run_stats.add("dropped_low_confidence")
                    continue
                families = {i.split(".")[0] for i in attack_ids}
                known = {i.split(".")[0] for i in details.get("known_attack_ids", [])}
                if families and families <= known:
                    run_stats.add("dropped_duplicate")
                    logging.info("AI filter: %s — '%s' repeats a rule threat", details["name"], title)
                    continue
                # The same idea on every component is a checklist, not an analysis.
                repeat_key = (threat_json.get('category'), tuple(sorted(families)))
                if families and ai_seen.get(repeat_key, 0) >= _MAX_SAME_AI_THREAT:
                    run_stats.add("dropped_duplicate")
                    logging.info("AI filter: %s — '%s' repeats other AI threats", details["name"], title)
                    continue
                ai_seen[repeat_key] = ai_seen.get(repeat_key, 0) + 1
                new_threat.attack_ids = attack_ids
                new_threat.ai_details = threat_json
                new_threat.confidence = float(threat_json.get('confidence', 0.5))
                new_threat.grounding_flags = list(threat_json.get('grounding_flags', []))
                new_threat.grounding_signals = list(threat_json.get('grounding_signals', []))
                element.threats.append(new_threat)
                logging.info(
                    "Added AI threat '%s' to %s (confidence %.1f, %d flag(s))",
                    title, element.name, new_threat.confidence, len(new_threat.grounding_flags),
                )

        async def _update_progress(name: str) -> None:
            nonlocal processed_elements
            async with _progress_lock:
                processed_elements += 1
                progress = (processed_elements / total_elements) * 100
            if ai_status_event_queue:
                data = {
                    "status": "ai_enrichment_progress",
                    "progress": progress,
                    "message": f"Enriching {name} ({processed_elements}/{total_elements})...",
                }
                ai_status_event_queue.put(f"event: ai_progress\ndata: {json.dumps(data)}\n\n")

        if system_scope:
            await self._review_system(
                threat_model, context, [(e, _build_component_details(e)) for e in all_elements],
                rule_threats, cache, int(gen_cfg.get("max_system_threats", 5)), project_threats,
            )
            for element in all_elements:
                await _update_progress(str(element.name))
            await self._enrich_with_soc_analysis(threat_model, ai_status_event_queue)
            return

        # ── 3. Build all component details + split cached / uncached ──────────────

        # Self-consistency vote (core/threat_vote.py): N generations per component,
        # keep threats found in a majority of them. Off (1) by default: N× the calls.
        vote_runs = max(1, int(gen_cfg.get("vote_runs", 1) or 1))
        vote_min = gen_cfg.get("vote_min_agreement")
        vote_min = int(vote_min) if vote_min else None

        Prepared = List  # alias for readability
        all_prepared: Prepared = []
        for element in all_elements:
            details = _build_component_details(element)
            # A voted result is a different artefact from a single generation.
            h = AIThreatCache.compute_hash(
                details if vote_runs == 1 else {**details, "_vote": [vote_runs, vote_min]}
            )
            cached = cache.get(h)
            all_prepared.append((element, details, h, cached))

        # Apply cached immediately (no LLM)
        for element, details, h, cached in all_prepared:
            if cached is not None:
                logging.debug("AI cache HIT  %-32s [%s]  (%d threats)",
                              details["name"], h[:8], len(cached))
                _apply_threats_to_element(element, cached, details)
                await _update_progress(details["name"])

        uncached = [(elem, det, h) for elem, det, h, cached in all_prepared if cached is None]

        # ── 4. Batch enrichment for uncached elements (3a) ────────────────────────

        batch_size: int = self.ai_config.get("threat_generation", {}).get("batch_size", 5)
        provider_name = type(self.provider).__name__

        async def _enrich_batch(batch: List) -> None:
            """Send one batch of components to the LLM and distribute results.

            On a total batch failure (empty result — almost always a `max_tokens`
            truncation on a multi-component response), retries as two smaller
            batches before dropping to one call per component: `generate_threats_batch`
            floors its token request at the provider's own `max_tokens`, so a
            smaller batch gets a proportionally bigger per-component share of that
            same floor and often avoids the truncation that sank the full batch.
            On a partial success (some components missing from the response —
            same failure mode, just cut off mid-list instead of before the first
            valid entry), the missing ones are retried individually rather than
            cached as threat-free.
            """
            components = [det for _, det, _ in batch]
            elem_by_name = {det["name"]: (elem, h, det) for elem, det, h in batch}

            async with self._ai_semaphore:
                results: Dict[str, List[Dict]] = await self.provider.generate_threats_batch(
                    components, context
                )
                if self.rate_limit_sleep > 0:
                    await asyncio.sleep(self.rate_limit_sleep)

            # Distribute results back to elements
            for comp_name, threats_json in results.items():
                # An empty list is an answer: nothing specific applies to this component.
                if comp_name in elem_by_name:
                    elem, h, det = elem_by_name[comp_name]
                    cache.put(h, comp_name, provider_name, threats_json)
                    _apply_threats_to_element(elem, threats_json, det)
                    await _update_progress(det["name"])
                    logging.debug("AI cache MISS %-32s [%s]  → stored %d threats (batch)",
                                  comp_name, h[:8], len(threats_json))

            missing = [(elem, det, h) for elem, det, h in batch if det["name"] not in results]
            if not missing:
                return

            async def _retry_smaller(sub_batch: List) -> None:
                # A sub-batch of 1 that reached here already failed as part of a
                # larger batch — escalate straight to the individual-call path
                # instead of re-issuing generate_threats_batch for a singleton
                # (which would just repeat the same failure forever).
                if len(sub_batch) == 1:
                    elem, det, h = sub_batch[0]
                    await _enrich_one_fallback(elem, det, h)
                else:
                    await _enrich_batch(sub_batch)

            if not results and len(batch) > 1:
                # Total batch failure — almost always the multi-component response got
                # truncated. missing == batch here (nothing parsed at all).
                logging.warning(
                    "Batch enrichment returned empty for %d component(s) — retrying as smaller batches",
                    len(missing),
                )
                mid = len(missing) // 2
                await asyncio.gather(_retry_smaller(missing[:mid]), _retry_smaller(missing[mid:]))
            else:
                for elem, det, h in missing:
                    logging.warning(
                        "Batch: no threats returned for '%s' — falling back to an individual call.",
                        det["name"],
                    )
                await asyncio.gather(*[_enrich_one_fallback(elem, det, h) for elem, det, h in missing])

        async def _enrich_one_fallback(elem, det: Dict, h: str) -> None:
            """Individual enrichment — used when provider lacks generate_threats_batch."""
            async with self._ai_semaphore:
                threats_json = await self.provider.generate_threats(det, context)
                if self.rate_limit_sleep > 0:
                    await asyncio.sleep(self.rate_limit_sleep)
            if not threats_json:
                run_stats.component_failed(det["name"])
                logging.warning("AI enrichment: no threats for '%s' — not cached, next run retries it.",
                                det["name"])
            cache.put(h, det["name"], provider_name, threats_json or [])
            logging.debug("AI cache MISS %-32s [%s]  → stored %d threats",
                          det["name"], h[:8], len(threats_json or []))
            _apply_threats_to_element(elem, threats_json, det)
            await _update_progress(det["name"])

        async def _enrich_one_voted(elem, det: Dict, h: str) -> None:
            """vote_runs independent generations for one component, then a vote."""
            runs: List[List[Dict]] = []
            for _ in range(vote_runs):
                async with self._ai_semaphore:
                    out = await self.provider.generate_threats(det, context)
                    if self.rate_limit_sleep > 0:
                        await asyncio.sleep(self.rate_limit_sleep)
                runs.append(out or [])
            if not any(runs):
                run_stats.component_failed(det["name"])
                logging.warning("AI vote: no threats for '%s' in %d run(s) — not cached.",
                                det["name"], vote_runs)
                await _update_progress(det["name"])
                return
            voted = threat_vote(runs, vote_min)
            per_run = round(sum(len(r) for r in runs) / len(runs))
            run_stats.add("dropped_by_vote", max(0, per_run - len(voted)))
            logging.info("AI vote: %s — %s threat(s) per run, %d kept",
                         det["name"], [len(r) for r in runs], len(voted))
            cache.put(h, det["name"], provider_name, voted)
            _apply_threats_to_element(elem, voted, det)
            await _update_progress(det["name"])

        if uncached and vote_runs > 1:
            logging.info("AI enrichment: voting over %d generations per component (%d component(s))",
                         vote_runs, len(uncached))
            await asyncio.gather(*[_enrich_one_voted(e, d, h) for e, d, h in uncached])
        elif uncached:
            if batch_size > 1 and hasattr(self.provider, "generate_threats_batch"):
                batches = [
                    uncached[i: i + batch_size]
                    for i in range(0, len(uncached), batch_size)
                ]
                logging.info(
                    "AI batch enrichment: %d components → %d batch(es) of up to %d",
                    len(uncached), len(batches), batch_size,
                )
                await asyncio.gather(*[_enrich_batch(b) for b in batches])
            else:
                await asyncio.gather(*[_enrich_one_fallback(e, d, h) for e, d, h in uncached])

        # Persist cache
        cache.save()
        if cache.hits + cache.misses > 0:
            logging.info("AI cache: %s", cache.summary())
        logging.info("AI run so far (%s profile): %s", self.profile, run_stats.summary())

        # SOC persona pass — runs after component enrichment so all AI threats are available.
        await self._enrich_with_soc_analysis(threat_model, ai_status_event_queue)

    async def _review_system(
        self, threat_model, context: Dict[str, Any], elements: List, rule_threats: List[Dict],
        cache: AIThreatCache, limit: int, project_threats: Optional[List[str]] = None,
    ) -> None:
        """Attach the threats the rules miss to their components (core/system_review.py).

        ``project_threats`` (other levels of the project) is shown to the review, which
        leaves out the same events, and receives this level's threats.
        """
        details = [d for _, d in elements]
        name = str(threat_model.tm.name)
        elsewhere = list(project_threats or [])
        use_cards = bool((self.ai_config.get("threat_generation") or {}).get("reference_cards", False))
        # The limit and the prompts change the answer: a cached review made with others is stale.
        key = AIThreatCache.compute_hash({"system": name, "context": str(context), "components": details,
                                          "reference_cards": use_cards, "limit": limit,
                                          "elsewhere": elsewhere,
                                          "prompts": _get_prompt_section("system_review")})
        threats = cache.get(key)
        if threats is None:
            try:
                references = await asyncio.to_thread(
                    reference_section, name, details, self.ai_config) if use_cards else "- none"
                async with self._ai_semaphore:
                    threats = await review_system(
                        self.provider, name, context, details, rule_threats, limit, references, elsewhere)
            except Exception as exc:
                logging.warning("AI system review failed (non-fatal): %s", exc)
                return
            cache.put(key, name, type(self.provider).__name__, threats)
            cache.save()
        if project_threats is not None:
            project_threats.extend(f"- {name} | {t['component']} | {t['category']} | {t['title']}" for t in threats)
        by_name = {str(d["name"]): e for e, d in elements}
        levels = {"critical": 5, "high": 4, "medium": 3, "low": 2}
        for t in threats:
            impact = t.get("business_impact")
            severity = impact.get("severity") if isinstance(impact, dict) else impact
            threat = ExtendedThreat(
                SID=str(t["title"]), description=f"(AI) {t['title']}: {t.get('description', '')}",
                category=t["category"], impact=levels.get(str(severity).lower(), 3), source="AI",
            )
            threat.likelihood_score = {"high": 5, "low": 1}.get(str(t.get("likelihood")).lower(), 3)
            threat.capec_ids = []
            threat.attack_ids = t["attack_ids"]
            threat.attack_ids_reviewed = True
            threat.ai_details = t
            threat.confidence = t["confidence"]
            by_name[t["component"]].threats.append(threat)
        logging.info("AI run so far (%s profile): %s", self.profile, run_stats.summary())

    # ------------------------------------------------------------------
    # SOC Analyst enrichment
    # ------------------------------------------------------------------

    @staticmethod
    def _compress_model_for_soc(threat_model) -> str:
        """Returns a compact JSON string digest of the model for SOC prompt context.

        Includes boundary trust, key dataflows, and component types — enough for
        the SOC persona to reason about log sources without sending the full markdown.
        """
        boundaries = [
            {"name": name, "trusted": b_info.get("isTrusted", True)}
            for name, b_info in threat_model.boundaries.items()
        ]
        flows = []
        for df in threat_model.dataflows:
            src = getattr(df.source, "name", "?")
            dst = getattr(df.sink, "name", "?")
            proto = getattr(df, "protocol", "") or ""
            flags = []
            if getattr(df, "is_encrypted", False):
                flags.append("enc")
            if getattr(df, "is_authenticated", False):
                flags.append("auth")
            flag_str = "+" + "+".join(flags) if flags else ""
            flows.append(f"{src} → {dst} [{proto}{flag_str}]")
        def _name_from(d: dict) -> str:
            if isinstance(d, dict):
                if "name" in d:
                    return d["name"]
                obj = d.get("object")
                if obj is not None:
                    return getattr(obj, "name", "")
            return getattr(d, "name", "")

        components = (
            [{"name": _name_from(a), "type": "Actor"} for a in threat_model.actors]
            + [{"name": _name_from(s), "type": "Server"} for s in threat_model.servers]
        )
        digest = {
            "boundaries": boundaries,
            "flows": flows[:20],  # cap to avoid token overflow
            "components": components[:30],
        }
        return json.dumps(digest, separators=(",", ":"))

    async def _enrich_with_soc_analysis(
        self,
        threat_model,
        ai_status_event_queue: Optional[queue.Queue] = None,
        batch_size: int = 8,
    ) -> None:
        """Adds SOC detection analysis to each AI-generated threat.

        Collects all ExtendedThreat objects with source="AI" from the model,
        batches them, calls the SOC analyst persona, and stores the result in
        ``threat.ai_details["soc_analysis"]``.  Silently skipped when:
        - AI is offline
        - provider does not implement generate_soc_analysis (returns [])
        - no AI threats are present
        """
        if not self.ai_online or not self.provider:
            return

        from threat_analysis.ai_engine.prompt_loader import get as _get_prompt

        # Collect all AI threats across all model elements
        all_ai_threats = []
        elements = (
            [a["object"] for a in threat_model.actors]
            + [s["object"] for s in threat_model.servers]
            + threat_model.dataflows
            + [
                b_info["boundary"]
                for b_info in threat_model.boundaries.values()
                if b_info.get("boundary") is not None
            ]
        )
        for elem in elements:
            for t in getattr(elem, "threats", []):
                if getattr(t, "source", "pytm") == "AI":
                    all_ai_threats.append(t)

        if not all_ai_threats:
            logging.debug("SOC pass: no AI threats found — skipping.")
            return

        try:
            system_prompt = _get_prompt("soc_analyst", "system")
            batch_template = _get_prompt("soc_analyst", "batch_template")
        except KeyError as exc:
            logging.warning("SOC pass: prompt key missing (%s) — skipping.", exc)
            return

        model_digest = self._compress_model_for_soc(threat_model)
        total_batches = (len(all_ai_threats) + batch_size - 1) // batch_size
        logging.info(
            "SOC pass: %d AI threats → %d batch(es) of %d",
            len(all_ai_threats),
            total_batches,
            batch_size,
        )

        for batch_idx in range(total_batches):
            batch = all_ai_threats[batch_idx * batch_size:(batch_idx + 1) * batch_size]
            # Build a compact representation of this batch for the prompt
            threats_list = []
            for i, t in enumerate(batch):
                ai_det = getattr(t, "ai_details", {}) or {}
                threats_list.append({
                    "id": f"t-{batch_idx * batch_size + i}",
                    "title": ai_det.get("title", getattr(t, "description", "")[:80]),
                    "stride_category": getattr(t, "category", "Unknown"),
                    "target": getattr(
                        getattr(t, "target", None), "name",
                        ai_det.get("target", "Unknown"),
                    ),
                    "description": ai_det.get("description", "")[:200],
                    "attack_scenario": ai_det.get("attack_scenario", "")[:300],
                })

            batch_prompt = (
                batch_template
                .replace("<<model_digest>>", model_digest)
                .replace("<<threats_batch>>", json.dumps(threats_list, indent=2))
            )

            try:
                async with self._ai_semaphore:
                    soc_results = await self.provider.generate_soc_analysis(
                        batch_prompt, system_prompt
                    )
                    if self.rate_limit_sleep > 0:
                        await asyncio.sleep(self.rate_limit_sleep)
            except Exception as exc:
                logging.warning("SOC pass: batch %d failed: %s", batch_idx, exc)
                continue

            if not isinstance(soc_results, list):
                logging.warning("SOC pass: unexpected response type %s for batch %d", type(soc_results), batch_idx)
                continue

            # Map results back to threats by position (threat_id = "t-N")
            result_by_id = {
                r.get("threat_id", ""): r
                for r in soc_results
                if isinstance(r, dict)
            }
            for i, t in enumerate(batch):
                threat_id = f"t-{batch_idx * batch_size + i}"
                soc = result_by_id.get(threat_id)
                if soc:
                    if not hasattr(t, "ai_details") or t.ai_details is None:
                        t.ai_details = {}
                    t.ai_details["soc_analysis"] = {
                        "detectability": soc.get("detectability", "unknown"),
                        "missing_logs": soc.get("missing_logs", []),
                        "siem_rules": [
                            r for r in soc.get("siem_rules", []) if not contains_placeholder(r)
                        ],
                        "iocs": [i for i in soc.get("iocs", []) if not contains_placeholder(i)],
                    }
                    logging.debug(
                        "SOC pass: enriched '%s' — detectability=%s",
                        getattr(t, "SID", threat_id),
                        soc.get("detectability"),
                    )

            if ai_status_event_queue:
                data = {
                    "status": "soc_enrichment_progress",
                    "progress": ((batch_idx + 1) / total_batches) * 100,
                    "message": f"SOC analysis: batch {batch_idx + 1}/{total_batches}",
                }
                ai_status_event_queue.put(f"event: ai_progress\ndata: {json.dumps(data)}\n\n")
