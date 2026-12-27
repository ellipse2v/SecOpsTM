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


"""RAG corpus: sources, chunking, hold-out of the benchmark incidents, per-element retrieval."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from threat_analysis.ai_engine import rag_corpus
from threat_analysis.ai_engine.rag_service import RAGThreatGenerator
from threat_analysis.server.ai_service import AIService

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "threat_analysis" / "external_data"
FIXTURES = ROOT / "tooling" / "eval" / "fixtures"


@pytest.fixture(scope="module")
def ics_docs():
    return list(rag_corpus.filter_holdout(rag_corpus.attack_documents(DATA / "ics-attack.json", "ics")))


def _ground_truth_titles():
    for family in ("ukraine", "spacesec26", "web_apps"):
        for gt in sorted((FIXTURES / family).glob("*/ground_truth.yaml")):
            yield gt.parent.name, yaml.safe_load(gt.read_text(encoding="utf-8"))["title"]


@pytest.mark.parametrize("case,title", list(_ground_truth_titles()))
def test_every_benchmark_incident_is_held_out(case, title):
    """A new incident benchmark must add its names to rag_corpus.HOLDOUT_TERMS."""
    assert rag_corpus.is_holdout(title), f"{case}: {title!r} is not held out of the RAG"


def test_holdout_matches_names_not_common_words():
    assert rag_corpus.is_holdout("Sandworm Team used BlackEnergy against Ukrainian utilities")
    assert rag_corpus.is_holdout("AcidRain wiped Viasat KA-SAT modems")
    assert not rag_corpus.is_holdout("APT29 used valid accounts on the VPN")
    assert not rag_corpus.is_holdout("A rosette of storage arrays")


def test_attack_documents_drop_the_ukraine_campaigns_and_sandworm(ics_docs):
    objects = json.loads((DATA / "ics-attack.json").read_text(encoding="utf-8"))["objects"]
    held = rag_corpus.holdout_stix_ids(objects)
    names = {o.get("name") for o in objects if o.get("id") in held}
    assert {"Sandworm Team", "2015 Ukraine Electric Power Attack", "Industroyer", "KillDisk"} <= names
    assert ics_docs, "ICS bundle produced no documents"
    assert not [d for d in ics_docs if rag_corpus.is_holdout(d.text)]
    kinds = {d.extra["kind"] for d in ics_docs}
    assert {"technique", "procedure"} <= kinds


def test_scrub_holdout_keeps_the_other_sentences():
    text = "Adversaries may exploit remote services. In Ukraine, Sandworm did so. It needs a flaw."
    assert rag_corpus.scrub_holdout(text) == "Adversaries may exploit remote services. It needs a flaw."


def test_procedures_are_cleaned_and_cite_actor_and_technique():
    docs = rag_corpus.attack_documents(DATA / "enterprise-attack.json", "enterprise")
    proc = next(d for d in docs if d.extra.get("kind") == "procedure")
    assert proc.text.startswith("Procedure: ") and " used T" in proc.text
    assert "(Citation:" not in proc.text
    assert proc.extra["technique"].startswith("T")


def test_capec_documents():
    docs = list(rag_corpus.capec_documents(DATA / "CAPEC_VIEW_ATT&CK_Related_Patterns.csv"))
    assert len(docs) > 100
    assert all(d.text.startswith("CAPEC-") for d in docs)


def _afb(name, actions):
    objects = [{"id": "flow", "properties": [["name", name], ["description", "An intrusion."]]}]
    for tactic, tech, label, desc in actions:
        objects.append({"id": "action", "properties": [
            ["name", label], ["tactic_id", tactic], ["technique_id", tech], ["description", desc]]})
    return {"schema": {}, "objects": objects}


def test_attack_flow_documents_order_steps_by_tactic_and_hold_out(tmp_path):
    (tmp_path / "Bank Heist.afb").write_text(json.dumps(_afb("Bank Heist", [
        ("TA0040", "T1486", "Data Encrypted for Impact", "Files are encrypted."),
        ("TA0001", "T1566.001", "Spearphishing Attachment", "A macro document is mailed."),
    ])), encoding="utf-8")
    (tmp_path / "NotPetya.afb").write_text(json.dumps(_afb("NotPetya", [
        ("TA0001", "T1195.002", "Supply chain", "M.E.Doc update."),
    ])), encoding="utf-8")
    (tmp_path / "Example Attack Tree.afb").write_text(json.dumps(_afb("Example", [
        ("TA0001", "T1190", "Exploit", "x"),
    ])), encoding="utf-8")
    docs = list(rag_corpus.filter_holdout(rag_corpus.attack_flow_documents(tmp_path), held := {}))
    assert [d.title for d in docs] == ["Bank Heist"]
    assert docs[0].text.index("T1566.001") < docs[0].text.index("T1486")
    assert held == {"attack_flow": 1}


def test_rss_reports_fetch_pages_and_skip_unreachable_feeds():
    feed = ("<rss><channel>"
            "<item><title>AA24-001A Actor exploits VPN</title><link>https://example.org/aa</link>"
            "<description>short</description></item>"
            "<item><title>Sandworm targets Ukraine</title><link>https://example.org/sw</link>"
            "<description>short</description></item></channel></rss>")
    pages = {"https://feed": feed,
             "https://example.org/aa": "<html><nav>menu</nav><article><p>The actor used stolen VPN "
                                       "credentials.</p><script>x()</script></article></html>",
             "https://example.org/sw": "<article>Sandworm used Industroyer.</article>"}
    docs = list(rag_corpus.filter_holdout(rag_corpus.rss_report_documents("https://feed", "cisa", pages.__getitem__)))
    assert len(docs) == 1
    assert "stolen VPN credentials" in docs[0].text and "menu" not in docs[0].text and "x()" not in docs[0].text
    assert docs[0].url == "https://example.org/aa"

    def boom(url):
        raise OSError("blocked")
    assert list(rag_corpus.rss_report_documents("https://feed", "cisa", boom)) == []


def test_chunk_text_splits_long_text_with_overlap():
    text = ". ".join(f"Sentence number {i} about lateral movement" for i in range(80))
    chunks = rag_corpus.chunk_text(text, size=300, overlap=50)
    assert len(chunks) > 5
    assert all(len(c) <= 300 for c in chunks)
    assert rag_corpus.chunk_text("short") == ["short"]


def test_retrieve_merges_queries_keeps_best_and_drops_holdout():
    gen = RAGThreatGenerator.__new__(RAGThreatGenerator)
    gen.embeddings = MagicMock()
    gen.embeddings.embed_query.side_effect = lambda q: [float(len(q))]
    answers = {
        1: {"documents": [["vpn doc", "shared doc"]], "metadatas": [[{"source": "attack"}, {"source": "capec"}]],
            "distances": [[0.1, 0.5]]},
        2: {"documents": [["shared doc", "Sandworm used Industroyer"]],
            "metadatas": [[{"source": "capec"}, {"source": "attack"}]], "distances": [[0.2, 0.0]]},
    }
    gen.collection = MagicMock()
    gen.collection.query.side_effect = lambda query_embeddings, **kw: answers[int(query_embeddings[0][0])]
    out = gen.retrieve(["a", "bb"], k=2, max_documents=5)
    assert out == ["[attack] vpn doc", "[capec] shared doc"]
    assert gen.collection.query.call_count == 2


def test_rag_queries_describe_elements_and_flows():
    vpn = MagicMock(description="")
    boundary = MagicMock()
    boundary.name = "Corporate"
    flow = MagicMock(protocol="IEC-104", is_encrypted=False)
    flow.name = "DMS-to-RTU"
    flow.source.name, flow.sink.name = "DMS", "RTU"
    tm = MagicMock()
    tm.servers = [{"name": "VPN", "object": vpn, "boundary": boundary, "type": "vpn-gateway",
                   "internet_facing": True, "business_value": None}]
    tm.actors = []
    tm.dataflows = [flow]
    tm.sub_models = []
    queries = AIService.rag_queries(tm)
    assert queries[0] == "vpn-gateway VPN in Corporate: internet_facing"
    assert queries[1] == "IEC-104 traffic from DMS to RTU (DMS-to-RTU, unencrypted)"


def test_build_vector_store_end_to_end(tmp_path, monkeypatch):
    """Builds a real chromadb store from the bundled data with a toy embedding."""
    chromadb = pytest.importorskip("chromadb")
    if isinstance(chromadb, MagicMock):  # test_rag_functionality.py mocks it module-wide
        pytest.skip("chromadb is mocked by another test module in this run")
    import tooling.build_vector_store as bvs

    class ToyEmbeddings:
        def _vec(self, text):
            return [float(text.lower().count(w)) + 0.01 for w in ("vpn", "phish", "plc", "ransom")]

        def embed_documents(self, texts):
            return [self._vec(t) for t in texts]

        def embed_query(self, text):
            return self._vec(text)

    import importlib
    factory = importlib.import_module("threat_analysis.ai_engine.embedding_factory")
    monkeypatch.setattr(factory, "get_embeddings", lambda cfg: ToyEmbeddings())
    out = tmp_path / "store"
    assert bvs.main(["--out", str(out), "--offline", "--sources", "attack,capec", "--batch", "4000"]) == 0
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["per_source"]["attack"] > 10000
    assert manifest["per_source"]["capec"] > 100
    coll = chromadb.PersistentClient(path=str(out)).get_collection(bvs.COLLECTION)
    assert coll.count() == manifest["documents"]
