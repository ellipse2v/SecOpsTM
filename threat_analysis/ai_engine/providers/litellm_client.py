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

import asyncio
import logging
import yaml
from pathlib import Path
from typing import Dict, List, Any, Optional
import os
import json
import time
import importlib
from threat_analysis.ai_engine.ai_runtime import InvalidApiKeyError, read_api_key, resolve_profile, run_stats, select_provider, thinking_params
from threat_analysis.utils import extract_json_from_llm_response

PROJECT_ROOT = Path(__file__).resolve().parents[3]

class LiteLLMClient:
    def __init__(self):
        self.ai_config = {}
        self.model_name = ""
        self.stream = False
        self.ai_online = False
        self.client = None
        self.provider_config = {}
        self.api_base = None
        self.ssl_verify = True
        self._litellm_module = None

    @staticmethod
    async def create(forced_provider: Optional[str] = None, config_path: Optional[Path] = None):
        """Creates and asynchronously initializes the LiteLLMClient.

        `forced_provider`, when given, takes precedence over the
        SECOPSTM_FORCE_PROVIDER env var — the env var is process-global, so it
        cannot safely select a per-instance provider across concurrent threads
        (the evaluation harness's parallel_merge mode runs one thread per
        provider). Pass it explicitly there instead of relying on the env var.

        `config_path` is the ai_config.yaml the caller selected (e.g. the action's
        `ai-config-file` input). It must be honoured: falling back to the working
        directory's config/ai_config.yaml would send prompts and the API key to
        whatever endpoint the repository being analysed declares there.
        """
        client = LiteLLMClient()
        await client._load_ai_config(forced_provider, config_path)
        return client

    async def _load_ai_config(self, forced_provider: Optional[str] = None, config_path: Optional[Path] = None):
        """Loads AI configuration from ai_config.yaml and initializes LiteLLM."""
        start_time = time.time()
        logging.info(f"[{time.time() - start_time:.4f}s] Loading AI configuration...")
        try:
            with open(Path(config_path) if config_path else Path.cwd() / "config" / "ai_config.yaml", 'r') as f:
                self.ai_config = yaml.safe_load(f)
            logging.info(f"[{time.time() - start_time:.4f}s] AI configuration loaded.")

            # Provider selection: first `enabled: true` wins, unless
            # SECOPSTM_FORCE_PROVIDER names a provider present in the config
            # (used for A/B provider comparison and the evaluation harness —
            # see docs/evaluation.md). A forced provider need not be enabled.
            provider_name, self.provider_config = select_provider(self.ai_config, forced_provider)

            if self.provider_config:
                # Prevent LiteLLM from fetching the model cost map from the internet.
                # Must be set BEFORE importing litellm so it is picked up during module init.
                os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

                # Propagate SSL certificate to the underlying HTTP transports (httpx / requests)
                # used by LiteLLM internally (e.g. for any residual network calls).
                _ssl_cert = self.ai_config.get("ssl_cert_file") or self.provider_config.get("ssl_verify")
                if isinstance(_ssl_cert, str) and os.path.isfile(_ssl_cert):
                    os.environ.setdefault("SSL_CERT_FILE", _ssl_cert)
                    os.environ.setdefault("REQUESTS_CA_BUNDLE", _ssl_cert)
                    logging.info("Enterprise SSL cert applied to HTTP transports: %s", _ssl_cert)

                # Dynamically import litellm only if an AI provider is enabled
                try:
                    self._litellm_module = importlib.import_module("litellm")
                    # Suppress LiteLLM's startup noise and telemetry-style network calls.
                    self._litellm_module.suppress_debug_info = True
                    self._litellm_module.set_verbose = False
                    logging.debug(f"[{time.time() - start_time:.4f}s] litellm module dynamically imported.")
                except ImportError as e:
                    logging.error("[%.4fs] Failed to import litellm: %s. AI features disabled.", time.time() - start_time, e)
                    return

                self.model_name = f"{provider_name}/{self.provider_config.get('model')}"
                if provider_name == "ollama":
                    self.model_name = f"ollama/{self.provider_config.get('model')}"

                self.stream = self.provider_config.get('stream', False)
                
                if provider_name == "ollama":
                    ollama_host = self.provider_config.get('host', 'http://localhost:11434')
                    os.environ['OLLAMA_API_BASE'] = ollama_host
                    logging.debug(f"[{time.time() - start_time:.4f}s] LiteLLM configured for Ollama at {ollama_host} using model {self.model_name}")
                
                # Handle API keys from environment variables
                api_key_env = self.provider_config.get('api_key_env')
                if api_key_env:
                    try:
                        api_key = read_api_key(api_key_env)
                    except InvalidApiKeyError as e:
                        # Stop here: the health check would only fail deep in httpx,
                        # after litellm's retries, with an unreadable encoding error.
                        logging.error("%s AI features disabled.", e)
                        self.ai_online = False
                        return
                    if api_key:
                        # LiteLLM uses environment variables for many providers (OPENAI_API_KEY, ANTHROPIC_API_KEY, etc.)
                        # but we can also pass it explicitly if needed, or just ensure it's in os.environ.
                        # For Gemini via LiteLLM, it usually expects GEMINI_API_KEY or GOOGLE_API_KEY.
                        # We ensure it's set in the environment if it's not already the standard name.
                        os.environ[api_key_env] = api_key
                        if provider_name == "gemini":
                            os.environ["GEMINI_API_KEY"] = api_key
                            os.environ["GOOGLE_API_KEY"] = api_key
                        
                        logging.debug(f"[{time.time() - start_time:.4f}s] API key set from environment variable: {api_key_env}")
                    else:
                        logging.warning(f"[{time.time() - start_time:.4f}s] API key environment variable {api_key_env} is not set.")

                # Handle Custom API Base (Internal enterprise host)
                self.api_base = self.provider_config.get('api_base')
                if self.api_base:
                    logging.info(f"[{time.time() - start_time:.4f}s] Custom API base configured for {provider_name}: {self.api_base}")

                # Handle SSL verification setting
                self.ssl_verify = self.provider_config.get('ssl_verify', True)
                if self.ssl_verify is False:
                    logging.warning("SSL verification DISABLED for %s (ssl_verify: false in ai_config.yaml).", provider_name)
                elif isinstance(self.ssl_verify, str):
                    logging.info("Using custom SSL certificate: %s", self.ssl_verify)

                logging.info(f"[{time.time() - start_time:.4f}s] Checking AI server status...")
                self.ai_online = await self.check_connection()
                if self.ai_online:
                    logging.info(f"[{time.time() - start_time:.4f}s] AI server (LiteLLM via {provider_name}) is online. AI features enabled.")
                else:
                    logging.warning(f"[{time.time() - start_time:.4f}s] AI server (LiteLLM via {provider_name}) is offline. AI features disabled.")
            else:
                logging.info(f"[{time.time() - start_time:.4f}s] No AI provider enabled and no provider API key set: AI features disabled.")

        except FileNotFoundError:
            logging.error(f"[{time.time() - start_time:.4f}s] config/ai_config.yaml not found. AI features disabled.")
        except Exception as e:
            logging.error(f"[{time.time() - start_time:.4f}s] Error initializing LiteLLMClient: {e}", exc_info=True)

    @staticmethod
    def _log_ssl_error(e: Exception, context: str) -> None:
        """Logs SSL/TLS errors with diagnostic details to help trace enterprise certificate issues."""
        import ssl as _ssl
        err_str = str(e)
        err_type = type(e).__name__
        # Detect SSL-related exceptions by type name or message content
        ssl_keywords = ("ssl", "certificate", "cert", "tls", "handshake", "verify", "x509", "hostname")
        is_ssl = any(kw in err_str.lower() or kw in err_type.lower() for kw in ssl_keywords)
        if is_ssl:
            logging.error(
                "[SSL] %s — %s: %s", context, err_type, err_str,
                stack_info=False,
            )
            # Log environment CA bundle settings to confirm which cert file is in use
            for env_var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
                val = os.environ.get(env_var)
                if val:
                    logging.error("[SSL] %s=%s", env_var, val)
                else:
                    logging.warning("[SSL] %s not set (system default CA bundle will be used)", env_var)
            # Log Python's default CA file for comparison
            try:
                logging.error("[SSL] Python default cafile: %s", _ssl.get_default_verify_paths().cafile)
                logging.error("[SSL] Python default capath: %s", _ssl.get_default_verify_paths().capath)
            except Exception:
                pass
        else:
            logging.error("[LLM] %s — %s: %s", context, err_type, err_str)

    async def check_connection(self) -> bool:
        """Checks if the configured AI model is available via LiteLLM."""
        check_start_time = time.time()
        if not self.model_name or not self._litellm_module:
            return False
        target = self.api_base or f"(provider default for {self.model_name})"
        logging.info("AI health check — model=%s  url=%s  ssl_verify=%s",
                     self.model_name, target, self.ssl_verify)
        try:
            if self.ssl_verify is not True:
                self._litellm_module.ssl_verify = self.ssl_verify
            await self._litellm_module.acompletion(
                model=self.model_name,
                messages=[{"role": "user", "content": "hi"}],
                max_tokens=1,
                timeout=self.provider_config.get('timeout', 10),
                stream=False,
                api_base=self.api_base,
            )
            logging.info("[%.3fs] AI health check OK — %s", time.time() - check_start_time, self.model_name)
            self.ai_online = True
            return True
        except Exception as e:
            if type(e).__name__ == "RateLimitError":
                # The server answered. Real calls retry; turning AI off would lose the whole run.
                logging.warning("AI health check rate-limited — %s is reachable", self.model_name)
                self.ai_online = True
                return True
            logging.error("[%.3fs] AI health check FAILED — model=%s url=%s",
                          time.time() - check_start_time, self.model_name, target)
            self._log_ssl_error(e, f"check_connection({self.model_name})")
            self.ai_online = False
            run_stats.add("offline_checks")
            return False

    async def _acompletion(self, params: Dict[str, Any]):
        """Calls litellm, retrying transient errors but never a timeout.

        litellm's own num_retries also re-runs a timed-out request from scratch, which
        cost 12-17 minutes per call on a slow model. The batch fallback already retries
        a timed-out call as smaller requests, so it is the better retry.
        """
        module = self._litellm_module
        retries = params.pop("num_retries", 0)
        transient = tuple(
            exc for exc in (
                getattr(module, name, None)
                for name in ("RateLimitError", "APIConnectionError", "InternalServerError",
                             "ServiceUnavailableError")
            ) if isinstance(exc, type)
        )
        for attempt in range(retries + 1):
            try:
                return await module.acompletion(**params, num_retries=0)
            except transient as e:
                if attempt == retries:
                    raise
                delay = min(2 ** (attempt + 1), 30)
                logging.warning("LLM call failed (%s), retry %d/%d in %ds",
                                type(e).__name__, attempt + 1, retries, delay)
                await asyncio.sleep(delay)

    async def generate_content(self, prompt: str, system_prompt: str, stream: Optional[bool] = None, output_format: str = "text", max_tokens: Optional[int] = None, timeout: Optional[float] = None, temperature: Optional[float] = None, model: Optional[str] = None):
        """
        Generates content using LiteLLM.
        Can yield chunks if streaming is enabled.
        output_format can be "text" or "json".
        max_tokens overrides the provider config value when provided (useful for batch calls).
        timeout overrides the provider config value when provided (useful for batch calls).
        temperature overrides the provider config value when provided (0.0 = greedy —
        used by the Red/Blue debate to reduce run-to-run variance).
        model names another model of the same provider for this call.
        """
        if not self.ai_online or not self._litellm_module:
            raise RuntimeError("AI server is not available or litellm not loaded. This feature is disabled.")

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt}
        ]

        effective_max_tokens = max_tokens or self.provider_config.get('max_tokens', 4096)
        effective_timeout = timeout if timeout is not None else self.provider_config.get('timeout', 30)
        effective_temperature = temperature if temperature is not None else self.provider_config.get('temperature', 0.7)
        completion_params = {
            "model": f"{self.model_name.split('/')[0]}/{model}" if model else self.model_name,
            "messages": messages,
            "stream": self.stream if stream is None else stream,
            "temperature": effective_temperature,
            "max_tokens": effective_max_tokens,
            "timeout": effective_timeout,
            "num_retries": int(self.ai_config.get("threat_generation", {}).get("num_retries", 3)),
            "api_base": self.api_base,
        }
        completion_params.update(thinking_params(
            self.model_name.split('/')[0], self.provider_config, resolve_profile(self.ai_config),
        ))
        if "top_p" in self.provider_config:
            completion_params["top_p"] = self.provider_config["top_p"]

        if self.ssl_verify is not True:
            self._litellm_module.ssl_verify = self.ssl_verify

        if output_format == "json":
            messages[0]["content"] += "\n\nYour output MUST be valid JSON (object or array — no markdown, no preamble)."

            provider_name = self.model_name.split('/')[0]
            if provider_name in ["openai", "azure", "groq"]:
                completion_params["response_format"] = {"type": "json_object"}

        use_stream = self.stream if stream is None else stream
        completion_params["stream"] = use_stream

        logging.debug("LLM request — model=%s  url=%s  ssl_verify=%s  stream=%s  max_tokens=%s",
                      self.model_name,
                      completion_params.get("api_base") or "(provider default)",
                      self.ssl_verify,
                      completion_params.get("stream"),
                      completion_params.get("max_tokens"))
        run_stats.add("calls")
        model_used = completion_params.get("model") or self.model_name

        def _failed(message: str) -> str:
            # Every failed call says why in the log: the "AI run:" line only counts them.
            run_stats.add("failed_calls")
            logging.warning("LLM call failed — model=%s: %s", model_used, message[:500])
            return f"Error: {message}"

        try:
            llm_call_start_time = time.time()
            response = await self._acompletion(completion_params)
            llm_call_end_time = time.time()
            logging.debug(f"[LLM Response Time: {llm_call_end_time - llm_call_start_time:.4f}s] Model: {self.model_name}")
            
            full_response_content = ""
            finish_reason = None
            if use_stream:
                async for chunk in response:
                    if chunk.choices and chunk.choices[0].delta.content:
                        content_chunk = chunk.choices[0].delta.content
                        full_response_content += content_chunk
                        yield content_chunk
                    if chunk.choices and getattr(chunk.choices[0], "finish_reason", None):
                        finish_reason = chunk.choices[0].finish_reason
            else:
                full_response_content = response.choices[0].message.content
                finish_reason = getattr(response.choices[0], "finish_reason", None)

            if finish_reason in ("length", "max_tokens"):
                run_stats.add("truncated_calls")
                logging.warning(
                    "LLM response truncated by max_tokens (finish_reason=%s) — model=%s max_tokens=%s. "
                    "Raise max_tokens or batch_tokens_per_component in config.",
                    finish_reason, self.model_name, completion_params.get("max_tokens"),
                )

            if not full_response_content:
                hint = (
                    "the token budget was consumed by reasoning: raise max_tokens or turn "
                    "reasoning off (enable_thinking: false, or the perf profile)"
                    if finish_reason in ("length", "max_tokens")
                    else "the provider returned nothing"
                )
                yield _failed(
                    f"LLM returned no content (finish_reason={finish_reason}, "
                    f"max_tokens={completion_params.get('max_tokens')}): {hint}."
                )
                return

            if output_format == "json":
                cleaned_content = extract_json_from_llm_response(full_response_content)
                if cleaned_content:
                    try:
                        yield json.loads(cleaned_content)
                    except json.JSONDecodeError as e:
                        yield _failed(f"Failed to decode JSON from AI response ({e}). "
                                      f"Raw output: {full_response_content}")
                else:
                    yield _failed(
                        f"No valid JSON found in AI response "
                        f"(finish_reason={finish_reason}). Raw output: {full_response_content}"
                    )
            else:
                yield full_response_content




        except Exception as e:
            run_stats.add("failed_calls")
            logging.error("LLM generation failed — model=%s url=%s: %s: %s",
                          model_used,
                          completion_params.get("api_base") or "(provider default)",
                          type(e).__name__, str(e)[:500])
            self._log_ssl_error(e, f"generate_content({model_used})")
            yield f"Error: An error occurred during generation: {type(e).__name__}: {e}"
