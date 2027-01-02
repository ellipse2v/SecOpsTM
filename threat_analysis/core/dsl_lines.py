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


"""Line-level reading of the Markdown DSL, shared by the analysis parser
(core.model_parser) and `secopstm validate`.

Both used to read sections with their own rules, so a model could validate
while the analysis silently lost a whole section (or the reverse). Keeping the
section walk, the element line syntax and the comment rule here means the two
see the same elements, and report the same lines they had to skip.

No import from the rest of the package: models_module and the severity
calculator import this module.
"""

import difflib
import re
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

# "- **Name**: params". Also accepted: a "*" bullet, and the colon written
# inside the bold ("- **Name:** params"), which Markdown renders the same way
# and which the parser used to skip without a word.
ELEMENT_LINE_RE = re.compile(
    r'^\s*[-*] \*\*(?P<name>[^\*:]+?)\s*(?::\*\*|\*\*\s*:)\s*(?P<params>.*)'
)

# Section titles of the DSL, as written in a model.
DSL_SECTION_TITLES: Tuple[str, ...] = (
    "## Context",
    "## Boundaries",
    "## Actors",
    "## Servers",
    "## Data",
    "## Dataflows",
    "## Conduits",
    "## Protocol Styles",
    "## Severity Multipliers",
    "## Custom Mitre Mapping",
)

# Keys that place an element or wire a flow. A near miss of one of them
# ("bondary", "protcol") is kept as an unknown attribute, so the element
# quietly lands outside its boundary or the flow loses its protocol.
STRUCTURAL_KEYS: Tuple[str, ...] = (
    "boundary", "from", "to", "protocol", "type", "data", "submodel",
    "classification", "isTrusted", "description", "authentication",
    "is_encrypted", "is_authenticated",
)
_STRUCTURAL_LOWER = {k.lower() for k in STRUCTURAL_KEYS}


def strip_line_comment(text: str) -> str:
    """Remove `// comment` tails, line by line.

    A `//` opens a comment only outside double quotes and at the start of a
    line or after a space, tab or comma. The previous rule cut at the first
    `//` anywhere, so `url="https://x", boundary=DMZ` lost its boundary.
    """
    out = []
    for line in text.split('\n'):
        in_quotes = False
        cut = len(line)
        for i, ch in enumerate(line):
            if ch == '"':
                in_quotes = not in_quotes
            elif (ch == '/' and not in_quotes and line.startswith('//', i)
                  and (i == 0 or line[i - 1] in ' \t,')):
                cut = i
                break
        out.append(line[:cut])
    return '\n'.join(out)


def canonical_section(title: str) -> Optional[str]:
    """Return the DSL title a header line names, ignoring case and spacing."""
    norm = ' '.join(title.split()).lower()
    for known in DSL_SECTION_TITLES:
        if norm == known.lower():
            return known
    return None


def near_miss_section(title: str) -> Optional[str]:
    """Return the DSL title an unknown `## ...` header most likely meant.

    `## Dataflow`, `## Servers (DMZ)` or `## Data flows` used to be skipped
    with all their content and no message.
    """
    if canonical_section(title):
        return None
    norm = ' '.join(title.split()).lower()
    lowered = [k.lower() for k in DSL_SECTION_TITLES]
    squeezed = norm.replace(' ', '')
    for i, k in enumerate(lowered):
        if k.replace(' ', '') == squeezed:          # "## Data flows"
            return DSL_SECTION_TITLES[i]
    close = difflib.get_close_matches(norm, lowered, n=1, cutoff=0.85)
    if close:                                       # "## Dataflow"
        return DSL_SECTION_TITLES[lowered.index(close[0])]
    for i, k in enumerate(lowered):
        if norm.startswith(k + ' ') or norm.startswith(k + '('):
            return DSL_SECTION_TITLES[i]            # "## Servers (DMZ)"
    return None


def suspicious_keys(keys: Iterable[str]) -> List[Tuple[str, str]]:
    """(key, suggestion) for each key that looks like a misspelt structural key."""
    found = []
    for key in keys:
        low = key.lower()
        if low in _STRUCTURAL_LOWER or len(low) < 4:
            continue
        close = difflib.get_close_matches(low, sorted(_STRUCTURAL_LOWER), n=1, cutoff=0.8)
        if close:
            suggestion = next(k for k in STRUCTURAL_KEYS if k.lower() == close[0])
            found.append((key, suggestion))
    return found


@dataclass
class SectionItem:
    section: str          # canonical title, e.g. "## Servers"
    name: str
    params: str           # the item's text, continuation lines joined by \n
    indentation: int
    line_no: int          # 1-based


@dataclass
class SectionDiagnostics:
    # (line_no, header, suggested title)
    unknown_headers: List[Tuple[int, str, str]] = field(default_factory=list)
    # (line_no, section, line) list items in a DSL section that are not elements
    skipped_items: List[Tuple[int, str, str]] = field(default_factory=list)

    def messages(self) -> List[str]:
        msgs = [
            f"line {n}: section '{h}' is not a DSL section and is ignored; did you mean '{s}'?"
            for n, h, s in self.unknown_headers
        ]
        msgs += [
            f"line {n}: list item under '{sec}' is not an element ('- **Name**: key=value') and is ignored: {text!r}"
            for n, sec, text in self.skipped_items
        ]
        return msgs


def iter_section_items(
    lines: Sequence[str],
    sections: Iterable[str],
    diagnostics: Optional[SectionDiagnostics] = None,
) -> Iterator[SectionItem]:
    """Yield the elements of the given DSL sections, in file order.

    A section runs until the next `## ` header. Text that is not an element
    (prose, `//` or `<!-- -->` comments, quotes, `###` sub-headings, tables)
    is skipped without ending the section: it used to end it, so a sentence
    or a comment under `## Dataflows` dropped every flow below it.
    """
    wanted = set(sections)
    current: Optional[str] = None
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue

        if stripped.startswith('## '):
            title = canonical_section(stripped)
            if title is None and diagnostics is not None:
                guess = near_miss_section(stripped)
                if guess:
                    diagnostics.unknown_headers.append((i + 1, stripped, guess))
            current = title if title in wanted else None
            i += 1
            continue

        if current and ELEMENT_LINE_RE.match(line):
            match = ELEMENT_LINE_RE.match(line)
            params = match.group('params').strip()
            indentation = len(line) - len(line.lstrip())
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                nxt_stripped = nxt.strip()
                if ELEMENT_LINE_RE.match(nxt):
                    break  # a nested element starts its own item
                if not nxt_stripped or nxt_stripped.startswith('#'):
                    break
                nxt_indent = len(nxt) - len(nxt.lstrip())
                if nxt_indent > indentation or not nxt_stripped.startswith(('- ', '* ')):
                    params += '\n' + nxt_stripped
                    j += 1
                else:
                    break
            yield SectionItem(current, match.group('name').strip(), params, indentation, i + 1)
            i = j
            continue

        if (current and diagnostics is not None and stripped.startswith(('- ', '* '))
                and not stripped.startswith('* * *')):
            diagnostics.skipped_items.append((i + 1, current, stripped))
        i += 1
