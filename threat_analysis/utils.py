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
import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Repo root. utils.py lives at threat_analysis/utils.py, so parents[1] is the
# repo root (parents[2] — the old value — overshot one level above it).
PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Env vars a native subprocess like Graphviz's `dot` can legitimately need
# (PATH/font lookup/locale) — everything else, notably the LLM API keys
# LiteLLMClient writes into os.environ, is deliberately NOT inherited.
_SUBPROCESS_ENV_ALLOWLIST = (
    "PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT",
    "GDFONTPATH", "DOTFONTPATH",
)


def minimal_subprocess_env() -> Dict[str, str]:
    """Minimal environment for spawning trusted native binaries (e.g. `dot`) —
    see _SUBPROCESS_ENV_ALLOWLIST. Use as the `env=` argument to subprocess.run()
    so secrets held in this process's os.environ (LLM API keys, etc.) are not
    inherited by the child process."""
    return {k: v for k, v in os.environ.items() if k in _SUBPROCESS_ENV_ALLOWLIST}


def extract_json_from_llm_response(text: str) -> Optional[str]:
    """Extracts a JSON object or array from an LLM response that may be wrapped
    in markdown code fences or contain surrounding prose.

    Handles both ``{...}`` objects and ``[...]`` arrays.
    Returns the extracted JSON string, or None if no valid JSON is found.
    """
    # 1. Prefer JSON inside markdown code fences (```json ... ``` or ``` ... ```)
    match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.DOTALL)
    if match:
        candidate = match.group(1).strip()
        try:
            json.loads(candidate)
            return candidate
        except json.JSONDecodeError:
            pass  # fence content wasn't valid JSON, fall through

    # 2. Fallback: find the outermost [...] or {...} in the raw text.
    # Arrays take priority because most AI threat outputs are lists.
    start_bracket = text.find("[")
    start_brace = text.find("{")

    if start_bracket == -1 and start_brace == -1:
        return None

    if start_bracket != -1 and (start_brace == -1 or start_bracket < start_brace):
        start_index, end_char = start_bracket, "]"
    else:
        start_index, end_char = start_brace, "}"

    end_index = text.rfind(end_char)
    if end_index <= start_index:
        return None

    candidate = text[start_index: end_index + 1]
    try:
        json.loads(candidate)
        return candidate
    except (json.JSONDecodeError, TypeError):
        return None


def resolve_path(
    path: str,
    base_dir: Path,
    default_filename: str
) -> Tuple[Path, bool]:
    """
    Resolves a file path.
    If the path is explicitly provided, it resolves it.
    Otherwise, it returns the default path.
    Returns the resolved path and a boolean indicating if the path was explicit.
    """
    is_explicit = path is not None
    if is_explicit:
        return Path(path), True
    return base_dir / default_filename, False

def compare_threat_reports(old: dict, new: dict) -> dict:
    """Compare two versioned JSON threat reports.

    Threats are keyed by ``(target, stride_category, name)``.

    Returns a dict with keys:
    - ``added``:   list of threat dicts present in *new* but not in *old*
    - ``resolved``: list of threat dicts present in *old* but not in *new*
    - ``changed``: list of dicts ``{"old": ..., "new": ...}`` where severity changed
    - ``summary``: ``{"added": N, "resolved": N, "changed": N}``
    """

    def _key(t: dict) -> tuple:
        # "name" is a legacy field the current ReportSerializer/v1 schema never
        # populates (only "description" is) — keying on it alone collapsed every
        # threat sharing the same (target, stride_category) onto a single entry,
        # silently dropping real threats from the diff. Prefer "description".
        return (
            t.get("target", ""),
            t.get("stride_category", ""),
            t.get("name") or t.get("description", ""),
        )

    old_threats: Dict[tuple, dict] = {_key(t): t for t in old.get("threats", [])}
    new_threats: Dict[tuple, dict] = {_key(t): t for t in new.get("threats", [])}

    added: List[dict] = [t for k, t in new_threats.items() if k not in old_threats]
    resolved: List[dict] = [t for k, t in old_threats.items() if k not in new_threats]
    changed: List[dict] = [
        {"old": old_threats[k], "new": new_threats[k]}
        for k in old_threats
        if k in new_threats and old_threats[k].get("severity") != new_threats[k].get("severity")
    ]

    return {
        "added": added,
        "resolved": resolved,
        "changed": changed,
        "summary": {
            "added": len(added),
            "resolved": len(resolved),
            "changed": len(changed),
        },
    }


_MAX_PATH_SUGGESTIONS = 5


def _missing_path_message(input_path: str, path_obj: Path, base_dir: Path) -> str:
    """Short "does not exist" message with a few nearby candidates.

    It used to embed an ``os.walk`` listing of the whole base directory: thousands
    of lines on a repository checkout, which buried the error and printed the
    server's directory layout.
    """
    resolved = path_obj if path_obj.is_absolute() else (base_dir / path_obj)
    message = f"Path does not exist: {input_path} (resolved to {resolved})"
    parent = resolved.parent
    if not parent.is_dir():
        return f"{message}. Directory {parent} does not exist either."
    suffix = path_obj.suffix
    try:
        candidates = sorted(
            entry.name for entry in parent.iterdir()
            if not entry.name.startswith(".")
            and (entry.is_dir() or not suffix or entry.suffix == suffix)
        )
    except OSError:
        return message
    if not candidates:
        return message
    shown = ", ".join(candidates[:_MAX_PATH_SUGGESTIONS])
    more = len(candidates) - _MAX_PATH_SUGGESTIONS
    if more > 0:
        shown += f" (+{more} more)"
    return f"{message}. In {parent}: {shown}"


def _validate_path_within_project(input_path: str, base_dir: Optional[Path] = None) -> Path:
    """
    Validates an input path and, for relative paths, ensures it stays within base_dir.

    Absolute paths that exist are returned as-is — they represent explicit, trusted
    inputs (CLI flags, Docker volume mounts) and must not be restricted to base_dir.
    The base_dir guard applies only to relative paths (sub-model references, etc.)
    to prevent directory traversal from dynamically constructed paths.

    Raises ValueError if the path does not exist or if a relative path escapes base_dir.
    """
    if base_dir is None:
        base_dir = Path.cwd()
    path_obj = Path(input_path)
    if not path_obj.exists():
        raise ValueError(_missing_path_message(input_path, path_obj, base_dir))

    # Absolute paths are explicit user inputs — no base_dir restriction applied.
    if path_obj.is_absolute():
        return path_obj

    resolved_path = path_obj.resolve()
    base_dir_resolved = base_dir.resolve()
    if not resolved_path.is_relative_to(base_dir_resolved):
        raise ValueError(f"Path is outside the allowed project directory: {input_path} (Base: {base_dir_resolved})")

    return path_obj


_XML_DECLARATION_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


def safe_xml_fromstring(text: str):
    """``ElementTree.fromstring`` that refuses documents declaring a DOCTYPE or ENTITY.

    The stdlib parser does not fetch external entities, but it still expands internal
    ones (entity-expansion bombs). Every SVG this project parses is plain Graphviz
    output with neither declaration, so rejecting them outright costs nothing and needs
    no extra dependency (offline-first). Raises ValueError on a rejected document.
    """
    import xml.etree.ElementTree as ET

    if _XML_DECLARATION_RE.search(text):
        raise ValueError("XML DOCTYPE/ENTITY declarations are not allowed")
    return ET.fromstring(text)


class UnsafePathError(ValueError):
    """An untrusted path resolved outside the directory it must stay inside."""


def safe_join(base_dir, untrusted_path: str, root=None) -> Path:
    """Join an untrusted relative path under ``base_dir`` and return the resolved result.

    ``root`` (default ``base_dir``) is the directory the result must stay inside; pass
    a wider one when ``..`` is legitimate up to some ancestor (e.g. a project root).

    Raises UnsafePathError (a ValueError) when the result escapes ``base_dir`` (``..`` segments, absolute
    paths, symlinks pointing outside, NUL bytes). A leading ``/`` or ``\\`` is treated
    as relative, so ``/etc/passwd`` becomes ``<base_dir>/etc/passwd`` rather than an
    escape. Use for every path that comes from a request body or a model file.
    """
    base = Path(base_dir).resolve()
    root_resolved = Path(root).resolve() if root is not None else base
    rel = str(untrusted_path).replace("\\", "/").lstrip("/")
    target = (base / rel).resolve()
    if target != root_resolved and not target.is_relative_to(root_resolved):
        raise UnsafePathError(f"Path escapes base directory: {untrusted_path!r}")
    return target


def safe_extract_tar(tf, dest) -> None:
    """Extract an open ``tarfile.TarFile`` into ``dest`` after vetting every member.

    Rejects members that would land outside ``dest`` (``..`` segments), absolute or
    escaping symlink/hardlink targets, and device/FIFO entries. On Python versions that
    ship tarfile's ``data`` extraction filter it is applied as a second layer.
    Raises UnsafePathError on the first offending member, before anything is written.
    """
    import tarfile

    dest_resolved = Path(dest).resolve()
    for m in tf.getmembers():
        safe_join(dest_resolved, m.name)
        if m.isdev():
            raise UnsafePathError(f"Device/FIFO entry in archive: {m.name!r}")
        if m.issym() or m.islnk():
            if os.path.isabs(m.linkname):
                raise UnsafePathError(f"Absolute link target in archive: {m.name!r} -> {m.linkname!r}")
            link_base = dest_resolved / Path(m.name).parent if m.issym() else dest_resolved
            safe_join(link_base, m.linkname, root=dest_resolved)
    if hasattr(tarfile, "data_filter"):
        tf.extractall(dest_resolved, filter="data")
    else:
        tf.extractall(dest_resolved)


def api_key_from_env(env_name: Optional[str]) -> Optional[str]:
    """Value of the API key variable an AI config names in ``api_key_env``.

    The config file can come from a pull request (GitHub Action ``ai-config-file``),
    and its ``api_base`` can point anywhere: the name must look like an API key
    variable (``*_API_KEY``) so a config cannot send e.g. GITHUB_TOKEN or a cloud
    secret to its endpoint. Returns None (after a warning) for any other name.
    """
    import logging

    if not env_name:
        return None
    if not re.fullmatch(r"[A-Z0-9_]*_API_KEY", str(env_name)):
        logging.warning(
            "Ignoring api_key_env %r: only variables named *_API_KEY can hold the AI provider key.",
            env_name,
        )
        return None
    return os.getenv(env_name)


def resolve_model_relative_path(dsl_path: str, model_path: Optional[str]) -> Optional[Path]:
    """Resolve a path declared in a model's ``## Context`` section (gdaf_context,
    bom_directory, vex_file, vex_directory).

    The model file is untrusted input (PR contributor, AI-generated, uploaded), so the
    declared path may only point inside the model's own directory (the working
    directory when the model has no file). Returns None — after logging a warning —
    when it tries to escape; callers then behave as if nothing was declared.
    """
    import logging

    base = Path(model_path).parent if model_path else Path.cwd()
    try:
        return safe_join(base, dsl_path)
    except ValueError:  # UnsafePathError, or a NUL byte in the path
        logging.warning(
            "Ignoring ## Context path %r: it resolves outside the model directory %s",
            dsl_path, base,
        )
        return None


def resolve_gdaf_context(threat_model) -> Optional[str]:
    """Resolve the GDAF context file path for a given threat model.
    
    Priority order:
    1. `gdaf_context` key in the model's ## Context DSL section
    2. `{model_parent}/context/` directory (first .yaml/.yml found)
    
    Returns the resolved path as a string, or None if no context file is found.
    """
    import logging
    
    ctx_cfg = getattr(threat_model, "context_config", {})
    dsl_path = ctx_cfg.get("gdaf_context")
    model_path = getattr(threat_model, "_model_file_path", None)
    
    if dsl_path:
        p = resolve_model_relative_path(dsl_path, model_path)
        if p is not None and p.is_file():
            logging.info("GDAF: using context from DSL ## Context: %s", p)
            return str(p)
        logging.warning("GDAF: gdaf_context '%s' declared in ## Context but file not found", dsl_path)
    
    # Check model parent context/ subdirectory
    if model_path:
        context_dir = Path(model_path).parent / "context"
        if context_dir.exists():
            yaml_files = list(context_dir.glob("*.yaml")) + list(context_dir.glob("*.yml"))
            if yaml_files:
                logging.info("GDAF: using context from model context/ dir: %s", yaml_files[0])
                return str(yaml_files[0])
    
    return None


def resolve_bom_directory(threat_model) -> Optional[str]:
    """Resolve BOM directory: DSL ## Context bom_directory → {model_parent}/BOM/ → None."""
    import logging
    
    ctx_cfg = getattr(threat_model, "context_config", {})
    dsl_path = ctx_cfg.get("bom_directory")
    model_path = getattr(threat_model, "_model_file_path", None)
    
    if dsl_path:
        p = resolve_model_relative_path(dsl_path, model_path)
        if p is not None and p.is_dir():
            logging.info("BOM: using context from DSL ## Context: %s", p)
            return str(p)
        logging.warning("BOM: bom_directory '%s' declared in ## Context but not found", dsl_path)
    
    # Auto-discover from model file parent
    if model_path:
        bom_dir = Path(model_path).parent / "BOM"
        if bom_dir.exists() and bom_dir.is_dir():
            n_files = len(list(bom_dir.glob("*.json")) + list(bom_dir.glob("*.yaml")) + list(bom_dir.glob("*.yml")))
            logging.info("BOM: auto-discovered %s (%d asset file(s))", bom_dir, n_files)
            return str(bom_dir)
    return None


def run_gdaf_engine(threat_model, export_path=None, progress_callback=None):
    """Run GDAF engine on a threat model and attach scenarios.
    
    This is a common function used by:
    - SecOpsTMFramework.generate_reports() (CLI --model-file mode)
    - ExportService.export_single_file_logic() (Server mode)
    - ReportGenerator.generate_project_reports() (Project mode)
    
    Args:
        threat_model: ThreatModel instance
        export_path: Optional path to save Attack Flow files (Path or str)
        progress_callback: Optional callback function(progress_percent, message) 
                          called after confirming context file exists
    
    Returns:
        List of AttackScenario objects, or empty list if none generated
    """
    import logging
    try:
        from threat_analysis.core.gdaf_engine import GDAFEngine
        from threat_analysis.generation.attack_flow_builder import AttackFlowBuilder
        
        _context_path = resolve_gdaf_context(threat_model)
        if not _context_path:
            # Project mode: a sub-model may hold the only context file.
            for _sub in getattr(threat_model, "sub_models", []) or []:
                _context_path = resolve_gdaf_context(_sub)
                if _context_path:
                    break
        if not _context_path:
            logging.debug("GDAF: no context file found, skipping.")
            return []
        
        if progress_callback:
            progress_callback(94, "Running GDAF cross-model analysis...")
        
        _bom_dir = resolve_bom_directory(threat_model)
        _extra = getattr(threat_model, "sub_models", [])
        
        _gdaf = GDAFEngine(threat_model, _context_path, extra_models=_extra, bom_directory=_bom_dir)
        _scenarios = _gdaf.run()
        # Kept for the compliance deliverables (EBIOS RM feared events, risk origins).
        threat_model.gdaf_context = _gdaf.context
        
        if _scenarios:
            threat_model.gdaf_scenarios = _scenarios
            # The 3 corrections that cut the most paths, verified by a second
            # search with them applied (core/remediation.py).
            try:
                from threat_analysis.core.remediation import plan as _remediation_plan
                threat_model.gdaf_remediation = _remediation_plan(_gdaf, _scenarios)
            except Exception as exc:  # the plan must never break the run
                logging.warning("GDAF: remediation plan failed: %s", exc)
                threat_model.gdaf_remediation = None

            # Generate Attack Flow files if export_path provided
            if export_path:
                _builder = AttackFlowBuilder(_scenarios, model_name=str(threat_model.tm.name))
                _builder.generate_and_save(str(export_path))
                # BloodHound CE OpenGraph export of the same graph and paths
                try:
                    from threat_analysis.core.choke_points import analyze as _choke
                    from threat_analysis.generation.opengraph_export import build_opengraph, write_opengraph
                    write_opengraph(
                        Path(export_path) / "gdaf" / "opengraph.json",
                        build_opengraph(_gdaf._build_graph(), _scenarios, _choke(_scenarios),
                                        model_name=str(threat_model.tm.name)),
                    )
                except Exception as exc:  # an export must never break the run
                    logging.warning("GDAF: OpenGraph export failed: %s", exc)
            
            logging.info("GDAF: generated %d attack scenarios", len(_scenarios))
        else:
            logging.info("GDAF: no scenarios produced (check context attack_objectives/threat_actors)")
        
        return _scenarios
    
    except Exception as e:
        logging.warning("GDAF generation skipped (non-fatal): %s", e)
        return []
