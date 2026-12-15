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


"""Documents for the RAG vector store, with the benchmark incidents held out.

Sources, all redistributable or fetched at build time under their own terms:

- ``attack``: MITRE ATT&CK Enterprise and ICS (Apache 2.0 terms of use): techniques,
  campaigns and, above all, *procedure examples* ("APT29 used X to do Y"), the
  ``uses`` relationships, each a short summary of a public incident report.
- ``capec``: MITRE CAPEC attack patterns (CAPEC terms of use).
- ``attack_flow``: the Attack Flow corpus of the MITRE Center for Threat-Informed
  Defense (Apache 2.0), real incidents written as ordered ATT&CK actions.
- ``cisa``: CISA Cybersecurity Advisories (US government work, TLP:CLEAR).
- ``certfr``: CERT-FR threat reports (Licence Ouverte / Etalab 2.0, attribution).
- ``local``: reports the user drops in a folder (their own responsibility).

Hold-out: the incidents SecOpsTM is benchmarked on (tooling/eval/fixtures) must never
reach the store, or the benchmarks would read their own answers. ``is_holdout`` drops
every document that names one of them, and ``attack_documents`` also drops every
procedure of the campaigns, group and malware behind them.
"""

from __future__ import annotations

import hashlib
import html
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set

logger = logging.getLogger(__name__)

# Incidents used as ground truth in tooling/eval (Ukraine 2015/2016/2022, Viasat KA-SAT,
# OPS-SAT CYSAT 2023, ROSAT 1998, DEF CON 30 spacecraft memory, web app benchmarks).
# Sandworm, its malware and its other Ukrainian operations are held out as a whole: a
# NotPetya or Olympic Destroyer procedure describes the same actor's tradecraft.
HOLDOUT_TERMS = (
    r"ukrain", r"sandworm", r"blackenergy", r"black energy", r"killdisk", r"industroyer",
    r"crash ?override", r"caddywiper", r"acidrain", r"viasat", r"ka-sat", r"surfbeam",
    r"ops-?sat", r"cysat", r"\brosat\b", r"def ?con ?30", r"juice ?shop", r"vulnbank",
    r"azuregoat", r"prykarpattya", r"kyivoblenergo", r"chernivtsioblenergo", r"ukrenergo",
    r"pivnichna", r"notpetya", r"whispergate", r"olympic destroyer", r"greyenergy",
    r"exaramel", r"cyclops blink", r"vpnfilter", r"bad rabbit", r"prestige ransomware",
)
HOLDOUT_RE = re.compile("|".join(HOLDOUT_TERMS), re.IGNORECASE)

# ATT&CK objects behind the ground truths: the three Ukraine campaigns and Sandworm.
HOLDOUT_ATTACK_IDS = frozenset({"C0025", "C0028", "C0034", "G0034"})

_CITATION_RE = re.compile(r"\(Citation:[^)]*\)")
_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"[ \t\r\f\v]+")
_LINKREF_RE = re.compile(r"\[([^\]]+)\]\(https?://[^)]*\)")

CHUNK_CHARS = 900
CHUNK_OVERLAP = 150

TACTIC_ORDER = [
    "TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006",
    "TA0007", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040",
]


@dataclass
class RagDoc:
    """One retrievable passage of the vector store."""

    id: str
    text: str
    source: str
    title: str = ""
    url: str = ""
    extra: Dict[str, str] = field(default_factory=dict)

    def metadata(self) -> Dict[str, str]:
        meta = {"source": self.source, "title": self.title[:200], "url": self.url}
        meta.update({k: str(v) for k, v in self.extra.items()})
        return meta


def is_holdout(text: str) -> bool:
    """True when the text names an incident that SecOpsTM is benchmarked on."""
    return bool(text) and bool(HOLDOUT_RE.search(text))


def scrub_holdout(text: str) -> str:
    """Remove the sentences that name a held-out incident, keep the rest.

    For reference passages (a technique, a campaign) that cite Ukraine as one example
    among others: the passage stays, the example goes.
    """
    sentences = re.split(r"(?<=[.!?])\s+", text)
    return " ".join(s for s in sentences if not is_holdout(s)).strip()


def clean_text(text: str) -> str:
    """Strip ATT&CK citations, markdown links, HTML tags and extra spaces."""
    text = _CITATION_RE.sub("", text or "")
    text = _LINKREF_RE.sub(r"\1", text)
    text = html.unescape(_TAG_RE.sub(" ", text))
    text = _SPACE_RE.sub(" ", text)
    return re.sub(r"\n\s*\n+", "\n", text).strip()


def chunk_text(text: str, size: int = CHUNK_CHARS, overlap: int = CHUNK_OVERLAP) -> List[str]:
    """Split on paragraph or sentence ends, about ``size`` characters per chunk."""
    text = text.strip()
    if len(text) <= size:
        return [text] if text else []
    chunks, start = [], 0
    while start < len(text):
        end = min(len(text), start + size)
        if end < len(text):
            cut = max(text.rfind("\n", start + size // 2, end), text.rfind(". ", start + size // 2, end))
            if cut > start:
                end = cut + 1
        chunks.append(text[start:end].strip())
        if end >= len(text):
            break
        start = max(end - overlap, start + 1)
    return [c for c in chunks if c]


def _doc_id(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:16]


def _external_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return ""


def _url(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url", "")
    return ""


def _active(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def holdout_stix_ids(objects: List[dict]) -> Set[str]:
    """STIX ids of the held-out campaigns and group, and of the software they use."""
    held = {
        o["id"] for o in objects
        if o.get("type") in ("campaign", "intrusion-set", "malware", "tool")
        and (_external_id(o) in HOLDOUT_ATTACK_IDS or is_holdout(o.get("name", "")))
    }
    for o in objects:
        if o.get("type") != "relationship":
            continue
        if o.get("relationship_type") == "uses" and o.get("source_ref") in held \
                and o.get("target_ref", "").split("--")[0] in ("malware", "tool"):
            held.add(o["target_ref"])
        elif o.get("relationship_type") == "attributed-to" and o.get("target_ref") in held:
            held.add(o["source_ref"])
    return held


def attack_documents(bundle_path: Path, domain: str = "enterprise") -> Iterator[RagDoc]:
    """Techniques, campaigns and procedure examples of an ATT&CK STIX bundle."""
    objects = json.loads(Path(bundle_path).read_text(encoding="utf-8"))["objects"]
    by_id = {o["id"]: o for o in objects if "id" in o}
    held = holdout_stix_ids(objects)
    source = "attack" if domain == "enterprise" else f"attack-{domain}"

    for o in objects:
        if not _active(o) or o["id"] in held:
            continue
        kind = o.get("type")
        if kind == "attack-pattern" and _external_id(o):
            tid = _external_id(o)
            body = scrub_holdout(clean_text(o.get("description", "")))[:700]
            yield RagDoc(_doc_id(source, tid), f"ATT&CK {tid} {o['name']}: {body}",
                         source, f"{tid} {o['name']}", _url(o), {"kind": "technique", "technique": tid})
        elif kind == "campaign":
            cid = _external_id(o)
            body = scrub_holdout(clean_text(o.get("description", "")))
            for i, part in enumerate(chunk_text(body)):
                yield RagDoc(_doc_id(source, cid, str(i)), f"Campaign {cid} {o['name']}: {part}",
                             source, f"{cid} {o['name']}", _url(o), {"kind": "campaign"})

    for o in objects:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses" or not _active(o):
            continue
        src, tgt = by_id.get(o.get("source_ref")), by_id.get(o.get("target_ref"))
        if not src or not tgt or tgt.get("type") != "attack-pattern" or not o.get("description"):
            continue
        if src["id"] in held or not _active(tgt):
            continue
        tid = _external_id(tgt)
        body = clean_text(o["description"])
        text = f"Procedure: {src.get('name', '')} ({_external_id(src)}) used {tid} {tgt.get('name', '')}. {body}"
        yield RagDoc(_doc_id(source, o["id"]), text, source,
                     f"{src.get('name', '')} / {tid}", _url(src),
                     {"kind": "procedure", "technique": tid})


def capec_documents(csv_path: Path) -> Iterator[RagDoc]:
    """One document per CAPEC pattern: name, description, prerequisites, mitigations."""
    import csv

    with open(csv_path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            cid = (row.get("'ID") or row.get("ID") or "").strip()
            if not cid or row.get("Status", "").lower() == "deprecated":
                continue
            parts = [f"CAPEC-{cid} {row.get('Name', '')}: {row.get('Description', '')}"]
            if row.get("Prerequisites"):
                parts.append("Prerequisites: " + row["Prerequisites"].replace("::", " "))
            if row.get("Mitigations"):
                parts.append("Mitigations: " + row["Mitigations"].replace("::", " "))
            text = clean_text(" ".join(parts))[:1500]
            for i, part in enumerate(chunk_text(text)):
                if i:
                    part = f"CAPEC-{cid} {row.get('Name', '')} (continued): {part}"
                yield RagDoc(_doc_id("capec", cid, str(i)), part, "capec", f"CAPEC-{cid} {row.get('Name', '')}",
                             f"https://capec.mitre.org/data/definitions/{cid}.html", {"kind": "pattern"})


def _props(obj: dict) -> Dict[str, object]:
    return {k: v for k, v in obj.get("properties", []) if isinstance(k, str)}


def attack_flow_documents(corpus_dir: Path) -> Iterator[RagDoc]:
    """Each .afb flow of the Attack Flow corpus as an ordered list of attacker actions."""
    for path in sorted(Path(corpus_dir).glob("*.afb")):
        try:
            objects = json.loads(path.read_text(encoding="utf-8")).get("objects", [])
        except (OSError, ValueError) as exc:
            logger.warning("Attack Flow %s unreadable: %s", path.name, exc)
            continue
        flow = next((_props(o) for o in objects if o.get("id") == "flow"), {})
        name = str(flow.get("name") or path.stem)
        if name.lower().startswith("example"):
            continue
        actions = []
        for pos, o in enumerate(objects):
            if o.get("id") != "action":
                continue
            p = _props(o)
            tactic = str(p.get("tactic_id") or "")
            order = TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else len(TACTIC_ORDER)
            line = f"{p.get('technique_id') or ''} {p.get('name') or ''}: {clean_text(str(p.get('description') or ''))}"
            actions.append((order, pos, line.strip()))
        if not actions:
            continue
        actions.sort()
        header = f"Incident {name}: {clean_text(str(flow.get('description') or ''))[:400]}"
        steps = "\n".join(f"{i}. {line}" for i, (_, _, line) in enumerate(actions, 1))
        for i, part in enumerate(chunk_text(steps, size=CHUNK_CHARS - min(len(header), 400))):
            yield RagDoc(_doc_id("attack_flow", name, str(i)), f"{header}\nAttacker steps:\n{part}",
                         "attack_flow", name,
                         "https://github.com/center-for-threat-informed-defense/attack-flow/tree/main/corpus",
                         {"kind": "incident"})


_ITEM_RE = re.compile(r"<item>(.*?)</item>", re.DOTALL | re.IGNORECASE)


def _rss_field(item: str, tag: str) -> str:
    m = re.search(rf"<{tag}[^>]*>(.*?)</{tag}>", item, re.DOTALL | re.IGNORECASE)
    if not m:
        return ""
    value = m.group(1).strip()
    if value.startswith("<![CDATA["):
        value = value[9:].rsplit("]]>", 1)[0]
    return html.unescape(value)


def page_text(raw_html: str) -> str:
    """Main text of an HTML page: <article>/<main> when present, without scripts."""
    raw_html = re.sub(r"<(script|style|nav|header|footer)[^>]*>.*?</\1>", " ", raw_html,
                      flags=re.DOTALL | re.IGNORECASE)
    for tag in ("article", "main"):
        m = re.search(rf"<{tag}[^>]*>(.*)</{tag}>", raw_html, re.DOTALL | re.IGNORECASE)
        if m:
            raw_html = m.group(1)
            break
    raw_html = re.sub(r"</(p|li|h[1-6]|tr|div)>", "\n", raw_html, flags=re.IGNORECASE)
    return clean_text(raw_html)


def rss_report_documents(feed_url: str, source: str, fetch: Callable[[str], str],
                         title_filter: Optional[str] = None, limit: int = 150,
                         max_chars: int = 12000) -> Iterator[RagDoc]:
    """Reports listed in an RSS feed, each page fetched and cut into chunks."""
    try:
        feed = fetch(feed_url)
    except Exception as exc:  # network or HTTP error: the source is optional
        logger.warning("%s feed unavailable (%s): %s", source, feed_url, exc)
        return
    for item in _ITEM_RE.findall(feed)[:limit]:
        title, link = _rss_field(item, "title"), _rss_field(item, "link")
        if not link or (title_filter and not re.search(title_filter, title, re.IGNORECASE)):
            continue
        body = page_text(_rss_field(item, "description"))
        if len(body) < 1500:
            try:
                body = page_text(fetch(link))
            except Exception as exc:
                logger.warning("%s report %s unavailable: %s", source, link, exc)
                continue
        for i, part in enumerate(chunk_text(body[:max_chars])):
            yield RagDoc(_doc_id(source, link, str(i)), f"Report: {title}\n{part}", source, title, link,
                         {"kind": "report"})


def local_report_documents(folder: Path) -> Iterator[RagDoc]:
    """.md and .txt reports from a user folder (licensing is the user's call)."""
    for path in sorted(Path(folder).glob("**/*")):
        if path.suffix.lower() not in (".md", ".txt") or not path.is_file():
            continue
        body = clean_text(path.read_text(encoding="utf-8", errors="replace"))
        for i, part in enumerate(chunk_text(body)):
            yield RagDoc(_doc_id("local", str(path), str(i)), f"Report: {path.stem}\n{part}", "local",
                         path.stem, "", {"kind": "report"})


def filter_holdout(docs: Iterable[RagDoc], stats: Optional[Dict[str, int]] = None) -> Iterator[RagDoc]:
    """Drop documents that name a held-out incident; count them per source in ``stats``."""
    seen: Set[str] = set()
    for doc in docs:
        if doc.id in seen:
            continue
        seen.add(doc.id)
        if is_holdout(doc.text) or is_holdout(doc.title):
            if stats is not None:
                stats[doc.source] = stats.get(doc.source, 0) + 1
            continue
        yield doc
