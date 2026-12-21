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


"""``secopstm mcp``: SecOpsTM as a local MCP server for AI coding agents.

Claude Code, Cursor, Copilot and any other MCP client start it as a stdio child
process; nothing is hosted. The agent can then validate a model.md it wrote,
analyse it, diff it against another git revision and look up ATT&CK / SPARTA /
CAPEC entries without leaving the editor.

Client configuration (``claude mcp add secopstm -- secopstm mcp``, or JSON)::

    {"mcpServers": {"secopstm": {"command": "secopstm", "args": ["mcp"]}}}

The tools themselves live in ``mcp_tools.py``; this module only wires them to
the official MCP Python SDK, which negotiates the protocol version with the
client (handshake-era versions and the stateless 2026-07-28 revision).
"""

from __future__ import annotations

import argparse
import functools
import logging
import sys
from typing import Annotated, Any, Callable, Dict, List, Literal, Optional

from pydantic import Field

from threat_analysis import mcp_tools

INSTRUCTIONS = """\
SecOpsTM threat-models a system described in a Markdown DSL file (model.md): STRIDE
threats mapped to MITRE ATT&CK, CAPEC, D3FEND and SPARTA, plus attacker paths (GDAF)
toward the objectives of the model's context YAML.
To create a model: call get_dsl_reference, write model.md, call validate_model and fix
every failure, then analyze_model. After editing an existing model, call diff_models
with base_ref (e.g. "main" or "HEAD") to see the threats and attack paths the change
adds or removes. explain_technique details an ATT&CK/ICS/SPARTA/CAPEC id from a result.
Analyses run the rule engine only (offline, no API key) unless use_ai is true."""

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
ModelPath = Annotated[
    Optional[str],
    Field(description="Path to model.md, or to its directory. Relative BOM/context files are resolved from it."),
]
ModelMarkdown = Annotated[
    Optional[str],
    Field(description="Inline model.md content, instead of model_path (no BOM/context files then)."),
]
UseAi = Annotated[bool, Field(description="Also run LLM threat generation with the user's config/ai_config.yaml (slower, needs an API key).")]


def _wrap(fn: Callable[..., Dict[str, Any]]) -> Callable[..., Dict[str, Any]]:
    """Turn mcp_tools.ToolError into the SDK's ToolError (an is_error result)."""
    from mcp.server.mcpserver.exceptions import ToolError

    @functools.wraps(fn)
    def tool(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        try:
            return fn(*args, **kwargs)
        except mcp_tools.ToolError as exc:
            raise ToolError(str(exc)) from exc

    return tool


def build_server():
    """Create the MCP server with every SecOpsTM tool registered."""
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    try:
        from importlib.metadata import version
        server_version = version("SecOpsTM")
    except Exception:  # pragma: no cover - source checkout without metadata
        server_version = ""

    server = MCPServer(
        name="secopstm",
        title="SecOpsTM threat modeling",
        instructions=INSTRUCTIONS,
        website_url="https://github.com/ellipse2v/SecOpsTM",
        version=server_version,
        log_level="WARNING",
    )
    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=False)

    @server.tool(title="Analyse a threat model", annotations=read_only)
    @_wrap
    def analyze_model(
        model_path: ModelPath = None,
        model_markdown: ModelMarkdown = None,
        min_severity: Annotated[Severity, Field(description="Only list threats at or above this level.")] = "LOW",
        max_threats: Annotated[int, Field(description="Maximum number of threats listed, most severe first.")] = 25,
        use_ai: UseAi = False,
    ) -> Dict[str, Any]:
        """Run the SecOpsTM analysis on a model.md: severity counts, the most severe STRIDE
        threats with their ATT&CK/CAPEC ids, GDAF attack paths and the fixes that cut most paths."""
        return mcp_tools.analyze_model(model_path, model_markdown, min_severity, max_threats, use_ai)

    @server.tool(title="Validate a threat model", annotations=read_only)
    @_wrap
    def validate_model(model_path: ModelPath = None, model_markdown: ModelMarkdown = None) -> Dict[str, Any]:
        """Check a model.md for DSL errors: unknown enum values, broken references, duplicate
        names, unused boundaries, BOM and YAML problems. Fast, no analysis."""
        return mcp_tools.validate_model(model_path, model_markdown)

    @server.tool(title="Diff two versions of a threat model", annotations=read_only)
    @_wrap
    def diff_models(
        model_path: ModelPath = None,
        base_ref: Annotated[Optional[str], Field(description="Git ref of the base version of model_path, e.g. main, HEAD~1.")] = None,
        base_model_path: Annotated[Optional[str], Field(description="Base version as another model file.")] = None,
        base_markdown: Annotated[Optional[str], Field(description="Base version as inline Markdown.")] = None,
        head_markdown: Annotated[Optional[str], Field(description="Current version as inline Markdown, instead of model_path.")] = None,
        use_ai: UseAi = False,
    ) -> Dict[str, Any]:
        """Compare the threat model before and after a change: new and resolved threats,
        attack paths opened or closed, newly reachable objectives, added or removed components.
        Returns a one-line headline and a Markdown report ready for a pull request."""
        return mcp_tools.diff_models(model_path, base_ref, base_model_path, base_markdown, head_markdown, use_ai)

    @server.tool(title="Explain an attack technique", annotations=read_only)
    @_wrap
    def explain_technique(
        technique: Annotated[str, Field(description="ATT&CK (T1190, T1059.001), ICS (T0855), SPARTA (EX-0012.03) or CAPEC (CAPEC-115) id, or a name to search.")],
    ) -> Dict[str, Any]:
        """Describe a technique from a SecOpsTM result: name, tactics, description, link,
        D3FEND countermeasures and related CAPEC patterns for ATT&CK."""
        return mcp_tools.explain_technique(technique)

    @server.tool(title="DSL reference for writing model.md", annotations=read_only)
    @_wrap
    def get_dsl_reference() -> Dict[str, Any]:
        """The SecOpsTM Markdown DSL: sections, attributes, every accepted value and a
        complete example model. Read it before writing or editing a model.md."""
        return mcp_tools.get_dsl_reference()

    return server


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secopstm mcp",
        description="Run SecOpsTM as a Model Context Protocol server over stdio, for AI coding agents.",
        epilog='Client config: {"mcpServers": {"secopstm": {"command": "secopstm", "args": ["mcp"]}}}',
    )
    parser.parse_args(argv)
    # stdout carries the protocol: every log line goes to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
    try:
        server = build_server()
    except ImportError as exc:
        print(f"secopstm mcp needs the MCP SDK: pip install 'mcp>=2.3' ({exc})", file=sys.stderr)
        return 1
    server.run("stdio")
    return 0
