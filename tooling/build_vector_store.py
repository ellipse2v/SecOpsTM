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


"""Build the RAG vector store: ATT&CK procedures, CAPEC and real incident reports.

    python tooling/build_vector_store.py                  # every source
    python tooling/build_vector_store.py --offline        # bundled data only
    python tooling/build_vector_store.py --reports-dir ~/my-dfir-reports

Sources and their licences: threat_analysis/ai_engine/rag_corpus.py. The incidents
SecOpsTM is benchmarked on are held out (rag_corpus.HOLDOUT_TERMS). The store goes to
~/.secopstm/vector_store (or --out), the place RAGThreatGenerator reads first, with a
manifest.json that counts the documents per source and the held-out ones.
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from threat_analysis.ai_engine import rag_corpus  # noqa: E402

os.environ["ANONYMIZED_TELEMETRY"] = "False"
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("build_vector_store")

DATA_DIR = REPO_ROOT / "threat_analysis" / "external_data"
CACHE_DIR = Path(os.environ.get("SECOPSTM_RAG_CACHE", Path.home() / ".secopstm" / "rag_sources"))
DEFAULT_OUT = Path.home() / ".secopstm" / "vector_store"
COLLECTION = "langchain"  # the name RAGThreatGenerator opens

ATTACK_FLOW_REPO = "https://github.com/center-for-threat-informed-defense/attack-flow.git"
CISA_FEED = "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"
CERTFR_FEED = "https://www.cert.ssi.gouv.fr/cti/feed/"
SOURCES = ("attack", "capec", "attack_flow", "cisa", "certfr")

NOTICE = """# SecOpsTM RAG vector store: sources

- MITRE ATT&CK (Enterprise, ICS): (c) The MITRE Corporation, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
- MITRE CAPEC: (c) The MITRE Corporation, https://capec.mitre.org/about/termsofuse.html
- Attack Flow corpus: (c) MITRE Engenuity Center for Threat-Informed Defense, Apache License 2.0,
  https://github.com/center-for-threat-informed-defense/attack-flow
- CISA Cybersecurity Advisories: US government work, https://www.cisa.gov/cybersecurity-advisories
- CERT-FR threat reports: (c) ANSSI / CERT-FR, Licence Ouverte 2.0 (Etalab), https://www.cert.ssi.gouv.fr/cti/
- Passages are shortened and cleaned; each one keeps the URL of its source in its metadata.
- Incidents used as SecOpsTM benchmarks are held out (manifest.json, holdout_terms).
"""


def fetch(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "secopstm-rag-builder"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URLs)
        return resp.read().decode("utf-8", errors="replace")


def attack_flow_corpus(offline: bool, cache_dir: Path = CACHE_DIR) -> Path:
    """Shallow clone (or update) of the Attack Flow repository, for its corpus/ folder."""
    repo = Path(cache_dir) / "attack-flow"
    if not offline:
        if (repo / ".git").exists():
            subprocess.run(["git", "-C", str(repo), "pull", "-q", "--ff-only"], check=False)
        else:
            repo.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "clone", "-q", "--depth", "1", ATTACK_FLOW_REPO, str(repo)], check=False)
    return repo / "corpus"


def collect(sources, offline: bool, reports_dir, cache_dir: Path = CACHE_DIR):
    gens = []
    if "attack" in sources:
        gens.append(rag_corpus.attack_documents(DATA_DIR / "enterprise-attack.json", "enterprise"))
        gens.append(rag_corpus.attack_documents(DATA_DIR / "ics-attack.json", "ics"))
    if "capec" in sources:
        gens.append(rag_corpus.capec_documents(DATA_DIR / "CAPEC_VIEW_ATT&CK_Related_Patterns.csv"))
    if "attack_flow" in sources:
        corpus = attack_flow_corpus(offline, cache_dir)
        if corpus.is_dir():
            gens.append(rag_corpus.attack_flow_documents(corpus))
        else:
            logger.warning("Attack Flow corpus unavailable at %s: skipped.", corpus)
    if not offline and "cisa" in sources:
        # Cybersecurity Advisories (AAxx-xxx) describe adversary TTPs; ICS advisories
        # are vulnerability notices and add nothing a CVE feed does not.
        gens.append(rag_corpus.rss_report_documents(CISA_FEED, "cisa", fetch))
    if not offline and "certfr" in sources:
        gens.append(rag_corpus.rss_report_documents(CERTFR_FEED, "certfr", fetch))
    if reports_dir:
        gens.append(rag_corpus.local_report_documents(Path(reports_dir).expanduser()))
    held: dict = {}
    docs = []
    for gen in gens:
        docs.extend(rag_corpus.filter_holdout(gen, held))
    return docs, held


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="vector store folder (default %(default)s)")
    ap.add_argument("--sources", default=",".join(SOURCES), help="comma-separated subset of " + ",".join(SOURCES))
    ap.add_argument("--offline", action="store_true", help="no network: bundled ATT&CK/CAPEC and cached flows only")
    ap.add_argument("--cache-dir", default=str(CACHE_DIR),
                    help="where downloaded sources are kept (default %(default)s, or $SECOPSTM_RAG_CACHE)")
    ap.add_argument("--reports-dir", help="folder of your own .md/.txt incident reports to add")
    ap.add_argument("--ai-config", default=str(REPO_ROOT / "config" / "ai_config.yaml"))
    ap.add_argument("--batch", type=int, default=256)
    args = ap.parse_args(argv)

    import chromadb
    import yaml
    from chromadb.config import Settings
    from threat_analysis.ai_engine.embedding_factory import get_embeddings

    sources = {s.strip() for s in args.sources.split(",") if s.strip()}
    docs, held = collect(sources, args.offline, args.reports_dir, Path(args.cache_dir).expanduser())
    if not docs:
        logger.error("No documents collected.")
        return 1
    per_source = Counter(d.source for d in docs)
    logger.info("%d documents: %s; held out: %s", len(docs), dict(per_source), held)

    ai_config = yaml.safe_load(Path(args.ai_config).read_text(encoding="utf-8")) or {}
    embeddings = get_embeddings(ai_config)

    out = Path(args.out).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(out), settings=Settings(anonymized_telemetry=False))
    try:
        client.delete_collection(COLLECTION)
    except Exception:
        pass
    coll = client.create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})
    t0 = time.monotonic()
    for i in range(0, len(docs), args.batch):
        batch = docs[i:i + args.batch]
        coll.add(
            ids=[d.id for d in batch],
            documents=[d.text for d in batch],
            metadatas=[d.metadata() for d in batch],
            embeddings=embeddings.embed_documents([d.text for d in batch]),
        )
        if (i // args.batch) % 10 == 0:
            logger.info("  %d/%d embedded (%.0fs)", i + len(batch), len(docs), time.monotonic() - t0)

    manifest = {
        "built": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "embedding": ai_config.get("embedding", {}),
        "documents": len(docs),
        "per_source": dict(per_source),
        "held_out_dropped": held,
        "holdout_terms": list(rag_corpus.HOLDOUT_TERMS),
        "holdout_attack_ids": sorted(rag_corpus.HOLDOUT_ATTACK_IDS),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (out / "NOTICE.md").write_text(NOTICE, encoding="utf-8")
    logger.info("Vector store at %s: %d documents (%.0fs).", out, coll.count(), time.monotonic() - t0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
