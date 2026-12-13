# MCP server: SecOpsTM inside your AI coding agent

`secopstm mcp` runs SecOpsTM as a local [Model Context Protocol](https://modelcontextprotocol.io/) server. Claude Code, Cursor, GitHub Copilot, Windsurf, Zed and any other MCP client start it as a child process and talk to it over stdio. Nothing is hosted and, by default, nothing leaves your machine: the analyses run the rule engine only, with no API key.

With it, your coding agent can write a `model.md`, validate it, analyse it, tell you which threats and attack paths a change adds, and explain any ATT&CK, SPARTA or CAPEC technique in a result, without leaving the editor.

## Install

The server ships with the package (the official `mcp` SDK is one of its dependencies):

```bash
pip install SecOpsTM
secopstm mcp --help
```

### Claude Code

```bash
claude mcp add secopstm -- secopstm mcp
```

### Cursor, VS Code, Windsurf, Claude Desktop (JSON config)

```json
{
  "mcpServers": {
    "secopstm": { "command": "secopstm", "args": ["mcp"] }
  }
}
```

### Docker (no Python setup)

Mount the repository that holds your models and keep stdin open (`-i`):

```json
{
  "mcpServers": {
    "secopstm": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-v", "${workspaceFolder}:/work", "-w", "/work",
               "ellipse2v/secopstm:latest", "mcp"]
    }
  }
}
```

Paths given to the tools are then paths inside the container (`/work/...`).

## Tools

| Tool | What it does |
|---|---|
| `get_dsl_reference` | The Markdown DSL: sections, attributes, every accepted value and a complete example model. The agent reads it before writing a model. |
| `validate_model` | Checks a `model.md` (path or inline Markdown): enum values, references, duplicate names, unused boundaries, YAML. Missing BOM files are warnings. Fast, no analysis. |
| `analyze_model` | Runs the analysis: severity counts, the most severe STRIDE threats with their ATT&CK and CAPEC ids, GDAF attack paths and the fixes that cut the most paths. `min_severity` and `max_threats` keep the answer short. |
| `diff_models` | Compares two versions of a model: new and resolved threats, severity changes, attack paths opened or closed, newly reachable objectives, added or removed components. The base is a git ref (`base_ref: "main"`), another file or inline Markdown. Returns a one-line headline and a Markdown report ready to paste in a pull request. |
| `explain_technique` | Details an ATT&CK (`T1190`), ATT&CK for ICS (`T0855`), SPARTA (`EX-0012.03`) or CAPEC (`CAPEC-66`) id: tactics, description, link, D3FEND countermeasures and related CAPEC patterns. Any other text searches technique names. |

Every tool is read-only. `analyze_model` and `diff_models` take `use_ai: true` to add the LLM pass of your `config/ai_config.yaml` (slower, needs a provider key); by default they use the rule engine only.

Each analysis runs in a child process with its reports in a temporary directory, so nothing is written next to your model. `SECOPSTM_MCP_TIMEOUT` (seconds, default 900) bounds one analysis.

## Example prompts

- "Write a SecOpsTM model of this repository's architecture in `threat_model/model.md`, validate it and fix the errors."
- "I added a public admin endpoint in `model.md`. Diff the threat model against `main` and tell me what it opens."
- "Which of the CRITICAL threats of `threat_model/model.md` are on the payment service? Explain their techniques."

## Same diff on every pull request

The [GitHub Action](../action.yml) posts the same diff as a pull request comment: with `pr-diff: 'true'` (the default) it also analyses the model on the PR's base commit and puts "what this PR changes" at the top of the comment, updated on each push. See the [README](../README.md#in-ci-the-github-action).
