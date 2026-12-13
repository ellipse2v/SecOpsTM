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


"""Threat model diff between two JSON reports (``secopstm --diff``).

Goes beyond the threat list compared by ``utils.compare_threat_reports``: it also
reports the components a change adds or removes, the GDAF attack paths it opens or
closes, and the attacker objectives that become reachable or unreachable. The
GitHub Action posts :func:`render_markdown` as the pull request comment, so a
reviewer reads "this PR adds 3 threats and opens a new path to the customer
database" next to the code change.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Tuple

from threat_analysis.utils import compare_threat_reports

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_COMPONENT_KINDS = ("actors", "servers", "dataflows", "boundaries")


def _level(threat: Dict[str, Any]) -> str:
    sev = threat.get("severity")
    if isinstance(sev, dict):
        return str(sev.get("level") or "?").upper()
    return str(sev or "?").upper()


def _label(threat: Dict[str, Any]) -> str:
    return threat.get("name") or (threat.get("description") or "")


def _by_severity(threats: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(threats, key=lambda t: (-SEVERITY_ORDER.get(_level(t), 0), _label(t)))


def _component_names(report: Dict[str, Any], kind: str) -> List[str]:
    components = ((report.get("model") or {}).get("components") or {}).get(kind) or []
    return [str(c.get("name", "")) for c in components if isinstance(c, dict) and c.get("name")]


def _path_key(entry: Dict[str, Any]) -> Tuple[str, str, Tuple[str, ...]]:
    return (
        str(entry.get("objective", "")),
        str(entry.get("actor", "")),
        tuple(str(n) for n in entry.get("path") or []),
    )


def _paths(report: Dict[str, Any]) -> Dict[Tuple[str, str, Tuple[str, ...]], Dict[str, Any]]:
    return {
        _path_key(p): p
        for p in report.get("gdaf_attack_paths") or []
        if isinstance(p, dict) and p.get("path")
    }


def diff_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two v1 JSON reports: threats, components, attack paths, objectives."""
    threats = compare_threat_reports(old, new)

    components: Dict[str, Dict[str, List[str]]] = {}
    for kind in _COMPONENT_KINDS:
        before, after = _component_names(old, kind), _component_names(new, kind)
        added = [n for n in after if n not in set(before)]
        removed = [n for n in before if n not in set(after)]
        if added or removed:
            components[kind] = {"added": added, "removed": removed}

    old_paths, new_paths = _paths(old), _paths(new)
    opened = [p for k, p in new_paths.items() if k not in old_paths]
    closed = [p for k, p in old_paths.items() if k not in new_paths]
    old_objectives = {k[0] for k in old_paths}
    new_objectives = {k[0] for k in new_paths}

    added_threats = _by_severity(threats["added"])
    added_by_level: Dict[str, int] = {}
    for t in added_threats:
        added_by_level[_level(t)] = added_by_level.get(_level(t), 0) + 1

    result = {
        "threats": {
            "added": added_threats,
            "resolved": _by_severity(threats["resolved"]),
            "changed": threats["changed"],
            "added_by_level": added_by_level,
        },
        "components": components,
        "attack_paths": {
            "opened": sorted(opened, key=lambda p: -(p.get("score") or 0)),
            "closed": sorted(closed, key=lambda p: -(p.get("score") or 0)),
        },
        "objectives": {
            "newly_reachable": sorted(new_objectives - old_objectives),
            "no_longer_reachable": sorted(old_objectives - new_objectives),
        },
    }
    result["summary"] = {
        "threats_added": len(added_threats),
        "threats_resolved": len(threats["resolved"]),
        "severity_changes": len(threats["changed"]),
        "components_changed": sum(len(v["added"]) + len(v["removed"]) for v in components.values()),
        "paths_opened": len(opened),
        "paths_closed": len(closed),
        "objectives_newly_reachable": len(result["objectives"]["newly_reachable"]),
    }
    result["has_changes"] = any(
        result["summary"][k] for k in result["summary"] if k != "objectives_newly_reachable"
    )
    return result


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def headline(diff: Dict[str, Any]) -> str:
    """One sentence summing up the change, for the top of the PR comment."""
    if not diff.get("has_changes"):
        return "No change to the threat model: same threats, components and attack paths."
    s = diff["summary"]
    parts: List[str] = []
    if s["threats_added"]:
        levels = diff["threats"]["added_by_level"]
        serious = [f"{levels[lv]} {lv}" for lv in ("CRITICAL", "HIGH") if levels.get(lv)]
        parts.append(_plural(s["threats_added"], "new threat") + (f" ({', '.join(serious)})" if serious else ""))
    if s["threats_resolved"]:
        parts.append(_plural(s["threats_resolved"], "resolved threat"))
    if s["severity_changes"]:
        parts.append(_plural(s["severity_changes"], "severity change"))
    if s["paths_opened"]:
        objectives = sorted({p.get("objective", "") for p in diff["attack_paths"]["opened"] if p.get("objective")})
        target = f" toward {', '.join(repr(o) for o in objectives[:3])}" if objectives else ""
        parts.append(_plural(s["paths_opened"], "new attack path") + target)
    if s["paths_closed"]:
        parts.append(_plural(s["paths_closed"], "closed attack path"))
    if not parts and s["components_changed"]:
        parts.append(_plural(s["components_changed"], "component change") + " with no threat impact")
    sentence = "This change brings " + ", ".join(parts[:-1]) + (" and " if len(parts) > 1 else "") + parts[-1] + "."
    if diff["objectives"]["newly_reachable"]:
        sentence += " Newly reachable objective(s): " + ", ".join(diff["objectives"]["newly_reachable"]) + "."
    return sentence


def _short(text: str, limit: int = 120) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip()


def _path_text(p: Dict[str, Any]) -> str:
    return " → ".join(str(n) for n in p.get("path") or [])


def render_markdown(diff: Dict[str, Any], max_items: int = 15) -> str:
    """Markdown body for a pull request comment or a job summary."""
    lines = [f"**{headline(diff)}**", ""]
    if not diff.get("has_changes"):
        return "\n".join(lines).rstrip() + "\n"

    paths = diff["attack_paths"]
    if paths["opened"] or paths["closed"]:
        lines += ["#### Attack paths", "", "Change | Objective | Actor | Path | Risk", "---|---|---|---|---"]
        for tag, group in (("🆕 opened", paths["opened"]), ("✅ closed", paths["closed"])):
            for p in group[:max_items]:
                lines.append(
                    f"{tag} | {_cell(p.get('objective', ''))} | {_cell(p.get('actor', ''))} | "
                    f"{_cell(_path_text(p))} | {_cell(p.get('risk_level', ''))}"
                )
        lines.append("")

    t = diff["threats"]
    if t["added"] or t["resolved"] or t["changed"]:
        lines += ["#### Threats", "", "Change | Severity | Threat | Target", "---|---|---|---"]
        for tag, group in (("🆕 new", t["added"]), ("✅ resolved", t["resolved"])):
            for threat in group[:max_items]:
                lines.append(
                    f"{tag} | {_level(threat)} | {_cell(_short(_label(threat)))} | `{_cell(threat.get('target', ''))}`"
                )
            if len(group) > max_items:
                lines.append(f"{tag} | | … and {len(group) - max_items} more | ")
        for entry in t["changed"][:max_items]:
            old_t, new_t = entry["old"], entry["new"]
            lines.append(
                f"↕ severity | {_level(old_t)} → {_level(new_t)} | {_cell(_short(_label(new_t)))} | "
                f"`{_cell(new_t.get('target', ''))}`"
            )
        lines.append("")

    if diff["components"]:
        lines += ["#### Model components", ""]
        for kind, change in diff["components"].items():
            if change["added"]:
                lines.append(f"- {kind} added: " + ", ".join(f"`{_cell(n)}`" for n in change["added"]))
            if change["removed"]:
                lines.append(f"- {kind} removed: " + ", ".join(f"`{_cell(n)}`" for n in change["removed"]))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_text(diff: Dict[str, Any]) -> str:
    """Plain-text diff for the terminal (``secopstm --diff``)."""
    t = diff["threats"]
    if not diff.get("has_changes"):
        return "No threat differences between the two reports."
    out: List[str] = [headline(diff)]

    def _line(threat: Dict[str, Any]) -> str:
        return (
            f"    [{_level(threat)}] {_label(threat)[:80]} → {threat.get('target', '')}"
            f" ({threat.get('stride_category', '')})"
        )

    if t["added"]:
        out += ["", f"[+] {len(t['added'])} NEW threat(s):"] + [_line(x) for x in t["added"]]
    if t["resolved"]:
        out += ["", f"[-] {len(t['resolved'])} RESOLVED threat(s):"] + [_line(x) for x in t["resolved"]]
    if t["changed"]:
        out += ["", f"[~] {len(t['changed'])} SEVERITY CHANGE(s):"]
        for entry in t["changed"]:
            old_t, new_t = entry["old"], entry["new"]
            out.append(f"    {_label(old_t)[:80]} → {old_t.get('target', '')}: {_level(old_t)} → {_level(new_t)}")
    paths = diff["attack_paths"]
    if paths["opened"]:
        out += ["", f"[+] {len(paths['opened'])} NEW attack path(s):"]
        out += [f"    [{p.get('risk_level', '?')}] {p.get('objective', '')}: {_path_text(p)}" for p in paths["opened"]]
    if paths["closed"]:
        out += ["", f"[-] {len(paths['closed'])} CLOSED attack path(s):"]
        out += [f"    [{p.get('risk_level', '?')}] {p.get('objective', '')}: {_path_text(p)}" for p in paths["closed"]]
    if diff["components"]:
        out += ["", "[~] Model components:"]
        for kind, change in diff["components"].items():
            if change["added"]:
                out.append(f"    + {kind}: {', '.join(change['added'])}")
            if change["removed"]:
                out.append(f"    - {kind}: {', '.join(change['removed'])}")
    return "\n".join(out)
