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

import time
_start_time_main = time.time()

"""
Main STRIDE threat analysis module with MITRE ATT&CK integration
Complete orchestration of security analysis - Modified version
"""
import os
import sys
import argparse
import asyncio
import logging
from typing import Dict, List, Any, Optional, Tuple
from pathlib import Path
import importlib.util
import inspect
import traceback

import yaml

from threat_analysis import config # Re-add config import
from threat_analysis.utils import (
    resolve_path, _validate_path_within_project, compare_threat_reports,
    safe_extract_tar, UnsafePathError,
)
from threat_analysis.generation.utils import get_enriched_threats

# Import library modules
# Lazy imports will be handled within methods

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


_DEFAULT_AI_CONFIG = "config/ai_config.yaml"
# 1 is a failed analysis or a failed gate: a CI job must be able to tell them apart.
EXIT_AI_FAILED = 3

_VECTOR_STORE_RELEASE_URL = (
    "https://github.com/ellipse2v/SecOpsTM/releases/download/"
    "vector-store-latest/vector_store.tar.gz"
)
_VECTOR_STORE_DEFAULT_DIR = Path.home() / ".secopstm" / "vector_store"


def _vector_store_dir() -> Path:
    """Return the effective vector store directory (env override or default)."""
    env = os.environ.get("SECOPSTM_VECTOR_STORE_DIR")
    return Path(env) if env else _VECTOR_STORE_DEFAULT_DIR


def init_rag(force: bool = False) -> int:
    """Download the pre-built RAG vector store from GitHub Releases.

    Called when sys.argv[1] == 'init-rag' (early-exit before heavy imports).
    """
    import urllib.request
    import tarfile

    dest = _vector_store_dir()

    if dest.exists() and not force:
        print(f"Vector store already present at {dest}.")
        print("Use --force to re-download.")
        return 0

    dest.parent.mkdir(parents=True, exist_ok=True)
    archive = dest.parent / "vector_store.tar.gz"

    print(f"Downloading vector store from GitHub Releases…")
    print(f"  {_VECTOR_STORE_RELEASE_URL}")

    def _progress(count, block_size, total):
        if total > 0:
            pct = min(100, count * block_size * 100 // total)
            mb_done = count * block_size / 1_048_576
            mb_total = total / 1_048_576
            print(f"\r  {pct:3d}%  {mb_done:.0f} / {mb_total:.0f} MB", end="", flush=True)

    try:
        urllib.request.urlretrieve(_VECTOR_STORE_RELEASE_URL, archive, _progress)
    except Exception as exc:
        print(f"\nDownload failed: {exc}")
        return 1

    print(f"\nExtracting to {dest.parent} …")
    try:
        with tarfile.open(archive, "r:gz") as tf:
            safe_extract_tar(tf, dest.parent)
    except Exception as exc:
        print(f"Extraction failed: {exc}")
        return 1
    finally:
        archive.unlink(missing_ok=True)

    # Normalise extraction: handle tarballs with a leading threat_analysis/ prefix
    # (old format: threat_analysis/vector_store/ — new format: vector_store/ directly).
    if not dest.exists():
        legacy = dest.parent / "threat_analysis" / "vector_store"
        if legacy.exists():
            import shutil
            shutil.move(str(legacy), str(dest))
            legacy.parent.rmdir()  # remove now-empty threat_analysis/

    if not dest.exists():
        print(f"Extraction error: expected directory not found at {dest}")
        return 1

    print(f"✅ RAG vector store ready at {dest}")
    print("You can now use AI-powered RAG threat generation.")
    return 0


def download_data(args=None, package_dir=None):
    """Download external_data.tar.gz from GitHub Releases, verify SHA-256, and extract.

    Called when sys.argv[1] == 'download-data' (early-exit before heavy imports).
    Also callable directly for testing (pass args list and package_dir).
    """
    import argparse as _ap
    import hashlib
    import tarfile as _tarfile
    import urllib.request
    import io as _io

    _p = _ap.ArgumentParser(prog="secopstm download-data")
    _p.add_argument("--force", action="store_true", help="Overwrite existing external_data/")
    _parsed = _p.parse_args(args if args is not None else sys.argv[2:])

    if package_dir is None:
        import threat_analysis as _ta
        package_dir = Path(_ta.__file__).resolve().parent

    ext_dir = Path(package_dir) / "external_data"
    if ext_dir.exists() and any(ext_dir.iterdir()) and not _parsed.force:
        print(f"external_data/ already present at {ext_dir}. Use --force to overwrite.")
        sys.exit(0)

    base_url = (
        "https://github.com/ellipse2v/SecOpsTM/releases/download"
        "/external-data-latest/external_data.tar.gz"
    )
    sha256_url = base_url + ".sha256"

    print(f"Downloading SHA-256 checksum from {sha256_url} ...")
    with urllib.request.urlopen(sha256_url) as resp:
        sha256_line = resp.read().decode().strip()
    expected_sha256 = sha256_line.split()[0]

    print(f"Downloading {base_url} ...")
    with urllib.request.urlopen(base_url) as resp:
        tarball_bytes = resp.read()

    actual_sha256 = hashlib.sha256(tarball_bytes).hexdigest()
    if actual_sha256 != expected_sha256:
        print(
            f"SHA-256 mismatch!\n  expected: {expected_sha256}\n  got:      {actual_sha256}"
        )
        sys.exit(1)

    print("Checksum OK. Extracting ...")
    import shutil
    import tempfile

    tmp_dir = Path(tempfile.mkdtemp(dir=str(package_dir), prefix=".download_tmp_"))
    try:
        with _tarfile.open(fileobj=_io.BytesIO(tarball_bytes), mode="r:gz") as tf:
            try:
                safe_extract_tar(tf, tmp_dir)
            except UnsafePathError as exc:
                print(f"Aborting: unsafe entry in tarball: {exc}")
                sys.exit(1)

        # The release archive holds external_data/ at its root. Archives built
        # before the workflow used `tar -C threat_analysis` nest it one level
        # deeper, under threat_analysis/external_data/: accept both.
        extracted_dir = next(
            (d for d in (tmp_dir / "external_data",
                         tmp_dir / "threat_analysis" / "external_data")
             if d.is_dir()),
            None,
        )
        if extracted_dir is None:
            print("Error: tarball did not contain an external_data/ directory.")
            sys.exit(1)

        if ext_dir.exists():
            shutil.rmtree(ext_dir)
        extracted_dir.rename(ext_dir)
    finally:
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)

    print(f"external_data/ extracted to {ext_dir}")
    print("Run `secopstm --server` to start.")
    sys.exit(0)


class SecOpsTMFramework:
    """Main framework for threat analysis"""

    def __init__(
        self, markdown_content: str, model_name: str, model_description: str, model_file_path: str,
        original_model_path: Optional[str] = None,
        implemented_mitigations_path: Optional[str] = None,
        cve_service: 'CVEService' = None, # Use forward reference for lazy loading
        ai_config_path: Optional[Path] = None,
        context_path: Optional[Path] = None,
        cve_definitions_path: Optional[Path] = None, # New parameter
        disable_rag: bool = False,
    ):
        """Initializes the analysis framework"""
        self.markdown_content = markdown_content
        self.model_name = model_name
        self.model_description = model_description
        self.model_file_path = model_file_path
        self.original_model_path = original_model_path or model_file_path
        self.cve_service = cve_service

        # --- Output path management ---
        self.output_base_dir = config.OUTPUT_BASE_DIR
        os.makedirs(self.output_base_dir, exist_ok=True)
        logging.info(
            f"📁 Output files will be generated in: "
            f"{os.path.abspath(self.output_base_dir)}"
        )

        self.html_report_filename = config.HTML_REPORT_FILENAME_TPL.format(
            timestamp=config.TIMESTAMP
        )
        self.json_report_filename = config.JSON_REPORT_FILENAME_TPL.format(
            timestamp=config.TIMESTAMP
        )
        self.dot_diagram_filename = config.DOT_DIAGRAM_FILENAME_TPL.format(
            timestamp=config.TIMESTAMP
        )
        self.svg_diagram_filename = config.SVG_DIAGRAM_FILENAME_TPL.format(
            timestamp=config.TIMESTAMP
        )
        self.html_diagram_filename = config.HTML_DIAGRAM_FILENAME_TPL.format(
            timestamp=config.TIMESTAMP
        )
        # --- End of output path management ---

        self._implemented_mitigations_path = implemented_mitigations_path
        self._ai_config_path = ai_config_path
        self._context_path = context_path
        self._cve_definitions_path = cve_definitions_path
        self._disable_rag = disable_rag
        self._initialize_components()

        logging.info(f"🚀 Analysis framework initialized: {self.model_name}")

        # NEW: Diagnostic to check if the model has been populated
        model_stats = self.threat_model.get_statistics()

        if (
            model_stats["actors"] == 0
            and model_stats["servers"] == 0
            and model_stats["dataflows"] == 0
        ):
            logging.warning(
                "⚠️ WARNING: The model appears to be empty or was not parsed "
                "correctly. Check your \'threat_model.md\'."
            )

        # Analysis state (after model loading)
        self.analysis_completed = False
        self.grouped_threats = {}
        self.custom_threats_list = []
        self.elements_with_custom_threats = set()

    def _initialize_components(self) -> None:
        """Instantiate all heavy components (CVEService, MitreMapping, ReportGenerator, etc.).

        Extracted from ``__init__`` to allow unit-testing of individual components without
        constructing the entire framework object.
        """
        cve_service_module = importlib.import_module("threat_analysis.core.cve_service")
        CVEService = cve_service_module.CVEService

        mitre_mapping_module = importlib.import_module("threat_analysis.core.mitre_mapping_module")
        MitreMapping = mitre_mapping_module.MitreMapping

        severity_calculator_module = importlib.import_module("threat_analysis.severity_calculator_module")
        SeverityCalculator = severity_calculator_module.SeverityCalculator

        report_generator_module = importlib.import_module("threat_analysis.generation.report_generator")
        ReportGenerator = report_generator_module.ReportGenerator

        diagram_generator_module = importlib.import_module("threat_analysis.generation.diagram_generator")
        DiagramGenerator = diagram_generator_module.DiagramGenerator

        self.cve_service = self.cve_service if self.cve_service else CVEService(
            PROJECT_ROOT,
            self._cve_definitions_path,
            is_path_explicit=bool(self._cve_definitions_path),
        )

        self.mitre_mapper = MitreMapping(threat_model_path=self.model_file_path)
        self.threat_model = self._load_and_validate_model(self.markdown_content)

        self.severity_calculator = SeverityCalculator(markdown_content=self.markdown_content)
        self.report_generator = ReportGenerator(
            self.severity_calculator, self.mitre_mapper,
            implemented_mitigations_path=Path(self._implemented_mitigations_path) if self._implemented_mitigations_path else None,
            cve_service=self.cve_service,
            ai_config_path=self._ai_config_path,
            context_path=self._context_path,
            threat_model_ref=self.threat_model,
            disable_rag=self._disable_rag,
        )
        self.diagram_generator = DiagramGenerator()

    def _load_and_validate_model(self, markdown_content: str) -> 'ThreatModel': # Use forward reference for type hint
        """Loads and validates the threat model from the Markdown DSL content."""
        logging.info(f"⏳ Loading model from provided Markdown content...")
        try:
            # Lazy import ThreatModel and create_threat_model
            models_module = importlib.import_module("threat_analysis.core.models_module")
            ThreatModel = models_module.ThreatModel
            model_factory_module = importlib.import_module("threat_analysis.core.model_factory")
            create_threat_model = model_factory_module.create_threat_model

            threat_model = create_threat_model(
                markdown_content=markdown_content,
                model_name=self.model_name,
                model_description=self.model_description,
                cve_service=self.cve_service, # type: ignore
                validate=True,
                model_file_path=self.original_model_path,
            )
            if not threat_model:
                raise RuntimeError("create_threat_model returned None")
            return threat_model
        except Exception as e:
            logging.error(f"❌ Error parsing or validating model: {e}")
            raise RuntimeError(f"Failed to load or validate threat model: {e}")

    def run_analysis(self) -> Dict[str, List[Tuple[Any, Any]]]:
        """Executes the threat analysis."""
        logging.info("🔬 Starting STRIDE threat analysis...")

        if self.threat_model:
            self.grouped_threats = self.threat_model.process_threats()
        self.analysis_completed = True
        logging.info("✅ Threat analysis completed.")
        return self.grouped_threats

    def generate_reports(self) -> Dict[str, str]:
        """Generates HTML and JSON reports in the timestamped directory."""
        if not self.analysis_completed:
            logging.warning(
                "⚠️ Analysis has not been run. Execute run_analysis() first."
            )
            return {}

        logging.info("📊 Generating reports...")

        # Run GDAF engine before HTML report generation
        from threat_analysis.utils import run_gdaf_engine
        run_gdaf_engine(self.threat_model, export_path=Path(self.output_base_dir))

        html_output_full_path = os.path.join(
            self.output_base_dir, self.html_report_filename
        )
        json_output_full_path = os.path.join(
            self.output_base_dir, self.json_report_filename
        )

        html_report_path = self.report_generator.generate_html_report(
            self.threat_model, self.grouped_threats, Path(html_output_full_path)
        )
        json_report_path = self.report_generator.generate_json_export(
            self.threat_model, self.grouped_threats, Path(json_output_full_path)
        )
        logging.info("✅ Reports generated.")
        return {"html": str(html_report_path), "json": str(json_report_path)}

    def generate_stix_report(self) -> Optional[str]:
        """Generates STIX report in the timestamped directory."""
        if not self.analysis_completed:
            logging.warning(
                "⚠️ Analysis has not been run. Execute run_analysis() first."
            )
            return None

        logging.info("📊 Generating STIX report...")

        stix_output_dir = Path(self.output_base_dir)

        stix_report_path = self.report_generator.generate_stix_export(
            self.threat_model, self.grouped_threats, stix_output_dir
        )

        logging.info("✅ STIX report generated.")
        return str(stix_report_path)
        return str(stix_report_path)

    def generate_diagrams(self) -> Dict[str, Optional[str]]:
        """Generates DOT, SVG and HTML diagrams in the timestamped directory."""
        logging.info("🖼️ Generating diagrams...")
        if not self.diagram_generator.check_graphviz_installation():
            logging.warning(
                self.diagram_generator.get_installation_instructions()
            )
            return {"dot": None, "svg": None, "html": None}

        dot_output_full_path = os.path.join(
            self.output_base_dir, self.dot_diagram_filename
        )
        svg_output_full_path = os.path.join(
            self.output_base_dir, self.svg_diagram_filename
        )
        html_output_full_path = os.path.join(
            self.output_base_dir, self.html_diagram_filename
        )

        # Generate DOT file
        dot_code = self.diagram_generator.generate_dot_file_from_model(
            self.threat_model, dot_output_full_path
        )

        svg_path = None
        html_path = None

        if dot_code:
            try:
                # Generate SVG
                svg_path = self.diagram_generator.generate_diagram_from_dot(
                    dot_code, svg_output_full_path, "svg"
                )

                # Generate HTML with embedded SVG and positioned legend
                if svg_path:
                    html_path = (
                        self.diagram_generator._generate_html_with_legend(
                            Path(svg_path), Path(html_output_full_path), self.threat_model,
                            graph_metadata=self.report_generator._extract_graph_metadata_for_frontend(self.threat_model),
                            severity_map=self.report_generator._compute_severity_map(self.threat_model),
                            report_url=os.path.relpath(
                                os.path.join(self.output_base_dir, self.html_report_filename),
                                os.path.dirname(html_output_full_path),
                            ).replace(os.sep, '/'),
                        )
                    )
            except Exception as e:
                logging.error(
                    f"❌ Error generating diagram from DOT code: {e}"
                )

        return {"dot": dot_output_full_path, "svg": svg_path, "html": str(html_path) if html_path else None}

    def generate_navigator_layer(self) -> Optional[str]:
        """Generates and saves the ATT&CK Navigator layer."""
        if not self.analysis_completed:
            logging.warning("⚠️ Analysis not run, cannot generate Navigator layer.")
            return None

        logging.info("🗺️ Generating ATT&CK Navigator layer...")
        try:
            # Lazy import AttackNavigatorGenerator
            attack_navigator_module = importlib.import_module("threat_analysis.generation.attack_navigator_generator")
            AttackNavigatorGenerator = attack_navigator_module.AttackNavigatorGenerator

            # We need all detailed threats, not just grouped ones.
            all_threats = get_enriched_threats(self.threat_model) if self.threat_model else []
            
            navigator_generator = AttackNavigatorGenerator(
                threat_model_name=self.model_name,
                all_detailed_threats=all_threats
            )
            
            output_filename = f"attack_navigator_layer_{config.TIMESTAMP}.json"
            output_path = os.path.join(self.output_base_dir, output_filename)
            
            navigator_generator.save_layer_to_file(output_path)
            logging.info(f"✅ ATT&CK Navigator layer saved to: {output_path}")
            return output_path
        except Exception as e:
            logging.error(f"❌ Failed to generate ATT&CK Navigator layer: {e}")
            return None

    def generate_sarif_report(self) -> Optional[str]:
        """Generates and saves a SARIF 2.1.0 file for GitHub Security > Code scanning."""
        if not self.analysis_completed:
            logging.warning("⚠️ Analysis not run, cannot generate SARIF report.")
            return None

        logging.info("🔎 Generating SARIF report...")
        try:
            sarif_module = importlib.import_module("threat_analysis.generation.sarif_generator")
            SarifGenerator = sarif_module.SarifGenerator

            all_threats = get_enriched_threats(self.threat_model) if self.threat_model else []

            sarif_generator = SarifGenerator(
                threat_model_name=self.model_name,
                all_detailed_threats=all_threats,
                # original_model_path is the actual source file relative to the
                # repo root; model_file_path is a copy under output/ that would
                # not resolve on GitHub's Security tab. Falls back to
                # model_file_path only for IaC-plugin-generated models, which
                # have no single source file.
                model_file_path=self.original_model_path or self.model_file_path,
            )

            output_filename = f"secopstm_{config.TIMESTAMP}.sarif.json"
            output_path = os.path.join(self.output_base_dir, output_filename)

            sarif_generator.save_sarif_to_file(output_path)
            logging.info(f"✅ SARIF report saved to: {output_path}")
            return output_path
        except Exception as e:
            logging.error(f"❌ Failed to generate SARIF report: {e}")
            return None

    def open_report_in_browser(self, report_path: str):
        """Opens the HTML report in the default browser."""
        try:
            if os.path.exists(report_path):
                import webbrowser

                webbrowser.open(os.path.abspath(report_path))

            else:
                logging.warning(
                    f"⚠️ HTML report not found at: "
                    f"{os.path.abspath(report_path)}"
                )
        except Exception:
            pass

def generate_and_save_attack_flow(threat_model: 'ThreatModel', output_dir: Path, model_name: str):
    """Generates and saves Attack Flow files based on STRIDE categories."""
    logging.info(f"🌊 Generating Attack Flow files for {model_name}...")
    try:
        # Lazy import AttackFlowGenerator
        attack_flow_module = importlib.import_module("threat_analysis.generation.attack_flow_generator")
        AttackFlowGenerator = attack_flow_module.AttackFlowGenerator

        # Prefers the AI-enriched list cached by generate_html_report() (already run by
        # this point via framework.generate_reports()) — falls back to the raw pytm-only
        # list otherwise, so this still works if HTML generation was skipped.
        raw_threats = get_enriched_threats(threat_model)
        if not raw_threats:
            logging.warning("No raw threats found, skipping Attack Flow generation.")
            return

        flow_generator = AttackFlowGenerator(
            threats=raw_threats,
            model_name=model_name,
            dataflows=threat_model.dataflows,
        )
        flow_generator.generate_and_save_flows(output_dir)
        logging.info(f"✅ Attack Flow generation process completed for {model_name}.")

    except Exception as e:
        logging.error(f"❌ Failed to generate Attack Flow files for {model_name}: {e}")
        traceback.print_exc()


def _build_project_ai_service(ai_config_path: Path, force_disable_rag: bool = False):
    """Builds and initializes an AIService for `secopstm --project` mode.

    Needed for cross-model RAG threat generation (Decision A2) — see the call site in
    main(). Returns None (never raises) if AI init fails, matching every other AI
    degrade-silently path in this codebase — cross-model RAG is additive, not required.
    """
    try:
        ai_service_module = importlib.import_module("threat_analysis.server.ai_service")
        AIService = ai_service_module.AIService
        ai_service = AIService(config_path=str(ai_config_path), force_disable_rag=force_disable_rag)
        asyncio.run(ai_service.init_ai())
        return ai_service
    except Exception as e:
        logging.warning(f"AIService init failed for project mode (cross-model RAG skipped, non-fatal): {e}")
        return None


def load_iac_plugins() -> Dict[str, 'IaCPlugin']:
    """Dynamically loads IaC plugins from the iac_plugins directory.

    Returns:
        A dictionary mapping plugin names to their instantiated objects.
    """
    # Lazy import IaCPlugin
    iac_plugins_module = importlib.import_module("threat_analysis.iac_plugins")
    IaCPlugin = iac_plugins_module.IaCPlugin # Import the base class here

    plugins = {}
    plugins_dir = Path(__file__).parent / "iac_plugins"

    for plugin_file in plugins_dir.glob("*_plugin.py"):
        module_name = plugin_file.stem
        spec = importlib.util.spec_from_file_location(module_name, plugin_file)
        if spec and spec.loader:
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)

            for name, obj in inspect.getmembers(module, inspect.isclass):
                if issubclass(obj, IaCPlugin) and obj is not IaCPlugin:
                    try:
                        plugin_instance = obj()
                        plugins[plugin_instance.name] = plugin_instance
                        logging.info(f"Loaded IaC plugin: {plugin_instance.name}")
                    except TypeError as e:
                        logging.error(f"Failed to instantiate plugin {name}: {e}")
    return plugins


class CustomArgumentParser:
    def __init__(self, loaded_plugins: Dict[str, 'IaCPlugin']):
        self.parser = argparse.ArgumentParser(
            description=(
                "SecOpsTM — STRIDE threat modeling with MITRE ATT&CK mapping and AI-enhanced threat generation.\n"
                "\nQuick start:\n"
                "  secopstm demo                            # analyse a bundled example, open its diagram\n"
                "  secopstm --model-file model.md           # full analysis\n"
                "  secopstm --model-file model.md --stdout  # JSON to stdout (CI/SIEM)\n"
                "  secopstm --server                        # launch web editor\n"
                "  secopstm --diff old.json new.json        # compare two reports\n"
                "  secopstm validate --model-dir .          # validate DSL syntax and references\n"
                "  secopstm import terraform plan.json -o model.md  # model from Terraform\n"
                "  secopstm drift --model model.md --terraform plan.json  # model vs Terraform\n"
                "  secopstm mcp                             # MCP server (stdio) for AI coding agents\n"
            ),
            formatter_class=argparse.RawTextHelpFormatter,
        )

        # ── Common options (shown prominently) ────────────────────────────────
        common = self.parser.add_argument_group("Common options")
        common.add_argument(
            "--model-file",
            type=str,
            default="threatModel_Template/threat_model.md",
            help="Path to the threat model Markdown file.",
        )
        common.add_argument(
            "--init-rag",
            action="store_true",
            dest="init_rag",
            help="Download the pre-built RAG vector store from GitHub Releases.",
        )
        common.add_argument(
            "--force",
            action="store_true",
            help="Force re-download even if the vector store already exists (use with --init-rag).",
        )
        common.add_argument(
            "--no-rag",
            action="store_true",
            dest="no_rag",
            help="Disable RAG (skip vector store load / chromadb+embeddings pre-warm) for this run, "
                 "even if rag.enabled: true in ai_config.yaml. Useful to test with/without RAG, or to "
                 "speed up iteration (RAG cold-start can take minutes).",
        )
        common.add_argument(
            "--no-ai",
            action="store_true",
            dest="no_ai",
            help="Rule engine only: skip every LLM and RAG call for this run, even if\n"
                 "ai_config.yaml enables a provider (implies --no-rag).",
        )
        common.add_argument(
            "--ai-profile",
            choices=["quality", "perf"],
            default=None,
            dest="ai_profile",
            help="AI trade-off for this run, overriding threat_generation.profile.\n"
                 "quality: strict filter, reasoning as configured.\n"
                 "perf: reasoning off, looser filter: faster, but weaker threats get through.",
        )
        common.add_argument(
            "--fail-on-ai-error",
            action="store_true",
            dest="fail_on_ai_error",
            help=f"Exit with code {EXIT_AI_FAILED} when the AI step failed: provider unreachable,\n"
                 "failed calls or components without AI threats. Without it AI failures\n"
                 "are only reported, because the rule engine result stays valid.",
        )
        common.add_argument(
            "--server",
            action="store_true",
            help="Launch the web editor (Monaco editor, Simple Mode).",
        )
        common.add_argument(
            "--graphical-editor",
            action="store_true",
            dest="graphical_editor",
            help="Enable the experimental drag-and-drop Graphical Editor mode (disabled by default; use with --server).",
        )
        common.add_argument(
            "--port",
            type=int,
            default=None,
            help="Port for the web server (default: 5000). Sets FLASK_PORT.",
        )
        common.add_argument(
            "--project",
            type=str,
            help="Path to a project directory containing main.md (multi-model analysis).",
        )
        common.add_argument(
            "--attack-flow",
            action="store_true",
            help="Generate GDAF Attack Flow files (.afb) for adversary simulation.",
        )
        common.add_argument(
            "--stdout",
            action="store_true",
            help="Print JSON report to stdout (implies --output-format json). For CI/SIEM.",
        )
        common.add_argument(
            "--output-format",
            type=str,
            default="all",
            choices=["all", "html", "json", "stix"],
            help="Output format(s). Default: all. Use 'json' for CI pipelines.",
        )
        common.add_argument(
            "--output-file",
            type=str,
            default=None,
            help="Also copy a report to this path (default: timestamped output/ directory only).\n"
                 ".json takes the JSON report (STIX bundle with --output-format stix), .html the HTML one.",
        )
        common.add_argument(
            "--diff",
            nargs=2,
            metavar=("OLD_REPORT", "NEW_REPORT"),
            help="Compare two JSON reports: threats added/resolved/changed, components,\n"
                 "attack paths opened/closed and newly reachable objectives.",
        )
        common.add_argument(
            "--diff-format",
            choices=["text", "markdown", "json"],
            default="text",
            help="Output of --diff: text (default), markdown (PR comment) or json.",
        )

        # ── CI/CD gate ────────────────────────────────────────────────────────
        gate_group = self.parser.add_argument_group("CI/CD gate")
        gate_group.add_argument(
            "--gate",
            type=str,
            metavar="REPORT_JSON",
            help="Check a JSON report for unaccepted threats. Exits 1 if any at or above\n"
                 "--fail-on severity. Example: --gate report.json --fail-on HIGH",
        )
        gate_group.add_argument(
            "--fail-on",
            type=str,
            default="CRITICAL",
            choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            dest="fail_on",
            help="Minimum severity that triggers gate failure (default: CRITICAL).",
        )
        gate_group.add_argument(
            "--baseline",
            type=str,
            metavar="BASELINE_JSON",
            help="Baseline report for --gate: only NEW threats (absent from baseline) fail.",
        )
        gate_group.add_argument(
            "--accepted-risks",
            type=str,
            metavar="ACCEPTED_RISKS_YAML",
            dest="accepted_risks",
            help="YAML file of accepted/false-positive threats excluded from --gate.",
        )

        # ── Advanced options ──────────────────────────────────────────────────
        adv = self.parser.add_argument_group("Advanced options")
        adv.add_argument(
            "--navigator",
            action="store_true",
            help="Also generate a MITRE ATT&CK Navigator layer JSON.",
        )
        adv.add_argument(
            "--sarif",
            action="store_true",
            help="Also generate a SARIF 2.1.0 file for GitHub Security > Code scanning.",
        )
        adv.add_argument(
            "--ebios-rm",
            action="store_true",
            dest="ebios_rm",
            help="Also write the EBIOS RM deliverable (five workshops, HTML + XLSX + JSON)\n"
                 "to <output>/compliance/. Needs a GDAF context YAML.",
        )
        adv.add_argument(
            "--sparta",
            action="store_true",
            help="Also write the SPARTA deliverable of a space system (matrix, per-element\n"
                 "techniques, path chains, countermeasures) to <output>/compliance/.",
        )
        adv.add_argument(
            "--compliance-lang",
            choices=["fr", "en"],
            default="en",
            dest="compliance_lang",
            help="Language of the EBIOS RM deliverable (default: en; fr for the French ANSSI vocabulary).",
        )
        adv.add_argument(
            "--log-level",
            type=str,
            default=None,
            choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
            help="Logging verbosity (default: WARNING; INFO shows every step).",
        )
        adv.add_argument(
            "--ai-config-file",
            type=str,
            default=_DEFAULT_AI_CONFIG,
            help=f"Path to AI configuration file (default: {_DEFAULT_AI_CONFIG}, else the copy in the package).",
        )
        adv.add_argument(
            "--implemented-mitigations-file",
            type=str,
            help="Path to implemented_mitigations.txt (auto-discovered next to model if omitted).",
        )
        adv.add_argument(
            "--cve-definitions-file",
            type=str,
            help="Path to cve_definitions.yml (auto-discovered next to model if omitted).",
        )

        # Dynamically add arguments for IaC plugins
        if loaded_plugins:
            iac = self.parser.add_argument_group("IaC plugins")
            for name, plugin in loaded_plugins.items():
                iac.add_argument(
                    f"--{name}-path",
                    type=str,
                    help=f"Path to the {plugin.name} configuration.",
                )

    def _add_version_argument(self):
        try:
            from importlib.metadata import version as _v
            _ver = _v("SecOpsTM")
        except Exception:
            _ver = "unknown"
        self.parser.add_argument(
            "--version", "-V",
            action="version",
            version=f"%(prog)s {_ver}",
        )

    def parse_args(self):
        self._add_version_argument()
        return self.parser.parse_known_args()

def diff_threat_reports(old_path: str, new_path: str, output_format: str = "text") -> int:
    """Compare two versioned JSON threat reports and print the diff.

    Delegates to ``threat_analysis.core.model_diff``: threats (via
    ``utils.compare_threat_reports``), components, GDAF attack paths and objectives.
    ``output_format`` is ``text``, ``markdown`` (pull request comment) or ``json``.
    Returns exit code: 0 if no differences, 1 if differences were found, 2 on I/O error.
    """
    import json as _json
    from threat_analysis.core import model_diff

    try:
        with open(old_path, "r", encoding="utf-8") as f:
            old_report = _json.load(f)
        with open(new_path, "r", encoding="utf-8") as f:
            new_report = _json.load(f)
    except (OSError, ValueError) as exc:
        logging.error("--diff: failed to load reports: %s", exc)
        return 2
    for path, report in ((old_path, old_report), (new_path, new_report)):
        problem = _report_shape_error(report)
        if problem:
            logging.error("--diff: %s is not a SecOpsTM JSON report: %s", path, problem)
            return 2

    diff = model_diff.diff_reports(old_report, new_report)
    if output_format == "json":
        print(_json.dumps(diff, indent=2, ensure_ascii=False))
    elif output_format == "markdown":
        print(model_diff.render_markdown(diff), end="")
    else:
        print(model_diff.render_text(diff))
    return 1 if diff["has_changes"] else 0


# Severity order for threshold comparisons
_SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _report_shape_error(report: Any) -> Optional[str]:
    """Why ``report`` cannot be read as a JSON threat report, or None if it can.

    --gate and --diff return 2 on such a file: a traceback would exit 1, which a CI
    job reads as "threats found" or "the reports differ", not as a broken input.
    """
    if not isinstance(report, dict):
        return f"the top level is a {type(report).__name__}, not an object"
    threats = report.get("threats", [])
    if not isinstance(threats, list):
        return "'threats' is not a list"
    for i, threat in enumerate(threats):
        if not isinstance(threat, dict):
            return f"threats[{i}] is a {type(threat).__name__}, not an object"
    return None


def _severity_level(threat: Dict) -> str:
    """Upper-case severity level of a report threat.

    The v1 schema nests it as {"score", "level", "formatted_score"}; a plain string
    is read too, as model_diff does.
    """
    sev = threat.get("severity")
    if isinstance(sev, dict):
        sev = sev.get("level")
    return str(sev or "").upper()


def run_gate_check(
    gate_path: str,
    fail_on: str = "CRITICAL",
    baseline_path: Optional[str] = None,
    accepted_risks_path: Optional[str] = None,
) -> int:
    """Check a JSON threat report against a severity gate.

    Returns exit code:
        0 — no unaccepted threats at or above ``fail_on`` severity (or all are new
            only relative to baseline when ``baseline_path`` is provided).
        1 — at least one qualifying new/unaccepted threat found.
        2 — I/O or parse error.
    """
    import json as _json
    from threat_analysis.core.accepted_risks import AcceptedRiskLoader, compute_threat_key

    def _gate_threat_key(t: Dict) -> Optional[str]:
        """threat_key of a report threat, computed from its content when absent."""
        if not isinstance(t, dict):
            return None
        if t.get("threat_key"):
            return t["threat_key"]
        if any(t.get(f) for f in ("stride_category", "target", "description")):
            return compute_threat_key(t)
        return None

    # --- load report ----------------------------------------------------------
    try:
        with open(gate_path, "r", encoding="utf-8") as f:
            report = _json.load(f)
    except (OSError, ValueError) as exc:
        logging.error("--gate: failed to load report %s: %s", gate_path, exc)
        return 2

    problem = _report_shape_error(report)
    if problem:
        logging.error("--gate: %s is not a SecOpsTM JSON report: %s", gate_path, problem)
        return 2
    threats = report.get("threats", [])

    # --- load baseline (optional) --------------------------------------------
    baseline_keys: Optional[set] = None
    if baseline_path:
        try:
            with open(baseline_path, "r", encoding="utf-8") as f:
                baseline_report = _json.load(f)
            problem = _report_shape_error(baseline_report)
            if problem:
                logging.error(
                    "--gate: baseline %s is not a SecOpsTM JSON report: %s", baseline_path, problem
                )
                return 2
            baseline_threats = baseline_report.get("threats", [])
            # Index by content key. The id (T-0001, T-0002 …) is positional and is
            # reused by every report, so it cannot say whether a threat is new;
            # reports written before threat_key was serialized get it computed here.
            baseline_keys = {k for k in (_gate_threat_key(bt) for bt in baseline_threats) if k}
        except (OSError, ValueError) as exc:
            logging.error("--gate: failed to load baseline %s: %s", baseline_path, exc)
            return 2

    # --- load accepted risks --------------------------------------------------
    ar_path = accepted_risks_path
    if not ar_path:
        # auto-discover: look next to the report JSON
        candidate = Path(gate_path).parent / "accepted_risks.yaml"
        if candidate.exists():
            ar_path = str(candidate)
    loader = AcceptedRiskLoader.from_file(ar_path) if ar_path else AcceptedRiskLoader.empty()

    # --- filter threats -------------------------------------------------------
    min_rank = _SEVERITY_ORDER.get(fail_on.upper(), 4)
    failing: List[Dict] = []

    for threat in threats:
        if _SEVERITY_ORDER.get(_severity_level(threat), 0) < min_rank:
            continue

        # Skip threats already marked as accepted in the report JSON
        ar_in_report = threat.get("accepted_risk")
        if isinstance(ar_in_report, dict) and ar_in_report.get("decision") in {"accepted", "false_positive", "mitigated"}:
            continue

        # Skip threats matched by the accepted_risks.yaml (live check)
        if loader and loader.get_decision(threat):
            continue

        # Baseline filter: only care about threats NEW since baseline
        if baseline_keys is not None:
            tk = _gate_threat_key(threat)
            if tk and tk in baseline_keys:
                continue  # already in baseline, not a new failure

        failing.append(threat)

    # --- output ---------------------------------------------------------------
    if not failing:
        print(f"[GATE] OK — no unaccepted threats at or above {fail_on}.")
        if baseline_path:
            print(f"[GATE] Baseline: {baseline_path}")
        return 0

    print(f"[GATE] FAIL — {len(failing)} unaccepted threat(s) at or above {fail_on}:")
    for t in failing:
        tk = t.get("threat_key", "")
        tid = t.get("id", "?")
        sev_level = _severity_level(t) or "?"
        print(
            f"  [{sev_level}] {t.get('name', t.get('description', '?'))}"
            f" → {t.get('target', '?')} ({t.get('stride_category', '?')})"
            + (f"  {tk}" if tk else f"  {tid}")
        )
    return 1


def run_single_analysis(args: argparse.Namespace, loaded_iac_plugins: Dict[str, 'IaCPlugin']):
    """Runs the analysis for a single threat model file or an IaC input."""
    markdown_content_for_analysis = ""
    iac_plugin_used = False
    base_model_filepath: Optional[Path] = None
    implemented_mitigations_path: Optional[Path] = None
    cve_definitions_path: Optional[Path] = None
    cve_service: Optional[CVEService] = None

    # Check for IaC plugin arguments
    for plugin_name, plugin_instance in loaded_iac_plugins.items():
        # argparse always converts '-' to '_' in a flag's dest (the CLI flag
        # itself, built the same way below in CustomArgumentParser, stays
        # hyphenated) — a hyphenated plugin name (e.g. "docker-compose") would
        # otherwise silently never match, since args.docker_compose_path is the
        # real attribute, not args.__getattr__("docker-compose_path").
        arg_name = f"{plugin_name.replace('-', '_')}_path"
        if hasattr(args, arg_name) and getattr(args, arg_name):
            logging.info(f"Processing IaC configuration with {plugin_name} plugin...")
            # IaC paths are user-supplied external directories — only existence check required.
            config_path = Path(getattr(args, arg_name)).resolve()
            if not config_path.exists():
                logging.error(f"❌ IaC path does not exist: {config_path}")
                sys.exit(1)
            iac_input_filename = config_path.stem if config_path.is_file() else config_path.name
            try:
                parsed_data = plugin_instance.parse_iac_config(str(config_path)) # Pass as string
                iac_generated_content = plugin_instance.generate_threat_model_components(parsed_data)
                logging.info(f"Successfully generated threat model components from {plugin_name}.")
                iac_plugin_used = True

                # Load base protocol styles
                base_protocol_styles_path = config.BASE_PROTOCOL_STYLES_FILEPATH
                if base_protocol_styles_path.exists():
                    with open(base_protocol_styles_path, "r", encoding="utf-8") as f:
                        base_styles_content = f.read()
                    markdown_content_for_analysis = base_styles_content + "\n" + iac_generated_content
                else:
                    logging.warning(f"⚠️ Warning: Base protocol styles file not found: {base_protocol_styles_path}. Proceeding without it.")
                    markdown_content_for_analysis = iac_generated_content

                # Save generated content to a temporary .md file for further processing
                temp_model_name = f"{iac_input_filename}_{config.TIMESTAMP}.md"
                base_model_filepath = config.OUTPUT_BASE_DIR / temp_model_name
                os.makedirs(config.OUTPUT_BASE_DIR, exist_ok=True)
                with open(base_model_filepath, "w", encoding="utf-8") as f:
                    f.write(markdown_content_for_analysis)
                logging.info(f"Generated IaC threat model saved to: {base_model_filepath}")

                # Generate BOM files alongside the model
                bom_paths = plugin_instance.generate_bom_files(
                    parsed_data, str(config.OUTPUT_BASE_DIR)
                )
                if bom_paths:
                    logging.info(
                        f"Generated {len(bom_paths)} BOM file(s) in "
                        f"{config.OUTPUT_BASE_DIR}/BOM/"
                    )

                break # Process only one IaC plugin at a time
            except Exception as e:
                logging.error(f"❌ Error processing {plugin_name} config: {e}")
                sys.exit(1)

    if not iac_plugin_used:
        # If no IaC plugin was used, read from the specified model file
        try:
            original_model_path = _validate_path_within_project(args.model_file)
        except ValueError as exc:
            logging.error(f"❌ --model-file: {exc}")
            sys.exit(1)
        with open(original_model_path, "r", encoding="utf-8") as f:
            markdown_content_for_analysis = f.read()
        
        # Ensure the output directory exists
        os.makedirs(config.OUTPUT_BASE_DIR, exist_ok=True)
        # Copy/Save the model file to the output directory
        base_model_filepath = config.OUTPUT_BASE_DIR / original_model_path.name
        with open(base_model_filepath, "w", encoding="utf-8") as f:
            f.write(markdown_content_for_analysis)
        logging.info(f"Model file saved to output directory: {base_model_filepath}")

    # Resolve paths for implemented mitigations and CVE definitions. They sit next
    # to the model the user wrote, not next to its copy in the output directory,
    # which never holds them. A model generated from IaC has only that copy.
    if not iac_plugin_used:
        base_dir = original_model_path.resolve().parent
    else:
        base_dir = base_model_filepath.parent if base_model_filepath else Path.cwd()

    implemented_mitigations_path, is_mitigations_explicit = resolve_path(
        args.implemented_mitigations_file, base_dir, "implemented_mitigations.txt"
    )
    if is_mitigations_explicit and not implemented_mitigations_path.is_file():
        logging.warning(
            f"⚠️ --implemented-mitigations-file: file not found: {implemented_mitigations_path}. "
            "No mitigation lowers the scores."
        )
    cve_definitions_path, is_cve_path_explicit = resolve_path(
        args.cve_definitions_file, base_dir, "cve_definitions.yml"
    )

    # Lazy import CVEService
    cve_service_module = importlib.import_module("threat_analysis.core.cve_service")
    CVEService = cve_service_module.CVEService
    cve_service = CVEService(
        PROJECT_ROOT, cve_definitions_path, is_cve_path_explicit
    )

    ai_config_path = _resolve_ai_config_path(args)
    _no_ai = getattr(args, "no_ai", False)
    if _no_ai:
        ai_config_path = None  # ReportGenerator then builds no AI provider and no AIService

    from threat_analysis.server.server import get_model_name  # noqa: PLC0415

    try:
        framework = SecOpsTMFramework(
            markdown_content=markdown_content_for_analysis,
            model_name=get_model_name(markdown_content_for_analysis), # Derive from content
            model_description="Threat model generated from markdown file", # Derive or default
            model_file_path=str(base_model_filepath),
            original_model_path=str(original_model_path) if not iac_plugin_used else None,
            implemented_mitigations_path=str(implemented_mitigations_path) if implemented_mitigations_path else None,
            cve_service=cve_service,
            ai_config_path=ai_config_path,
            cve_definitions_path=cve_definitions_path,
            disable_rag=getattr(args, "no_rag", False) or _no_ai,
        )
    except RuntimeError:
        # The validation errors were already logged one per line by
        # create_threat_model; a traceback would only bury them.
        logging.error(
            "❌ The threat model is invalid: fix the errors listed above, "
            "then run the analysis again."
        )
        sys.exit(1)

    threats = framework.run_analysis()

    if not threats:
        logging.error("Threat analysis failed. Please check the logs for validation errors.")
        from threat_analysis.core.model_validator import ModelValidator  # noqa: PLC0415
        validator = ModelValidator(framework.threat_model)
        errors = validator.validate()
        for error in errors:
            logging.error(f"- {error}")
        sys.exit(1)

    output_format = getattr(args, "output_format", "all")
    to_stdout = getattr(args, "stdout", False)
    explicit_output_file = getattr(args, "output_file", None)

    if to_stdout:
        output_format = "json"

    reports = {}
    diagrams = {}
    if output_format in ("all", "html", "json"):
        reports = framework.generate_reports()

    stix_path = None
    if output_format in ("all", "stix"):
        stix_path = framework.generate_stix_report()

    if output_format == "all":
        diagrams = framework.generate_diagrams()
        framework.diagram_generator.generate_metadata(
            threat_model=framework.threat_model,
            markdown_content=framework.markdown_content,
            output_path=str(base_model_filepath)
        )

    if args.navigator:
        framework.generate_navigator_layer()

    if args.sarif:
        framework.generate_sarif_report()

    _frameworks = [name for name, wanted in (("ebios-rm", getattr(args, "ebios_rm", False)),
                                             ("sparta", getattr(args, "sparta", False))) if wanted]
    if _frameworks:
        from threat_analysis.generation.compliance_report import write_compliance  # noqa: PLC0415
        write_compliance(framework.threat_model, Path(framework.output_base_dir), _frameworks,
                         lang=getattr(args, "compliance_lang", "en"))

    if args.attack_flow:
        generate_and_save_attack_flow(
            threat_model=framework.threat_model,
            output_dir=framework.output_base_dir,
            model_name=framework.model_name
        )

    # --output-file: copy the output its extension names to the requested path
    if explicit_output_file:
        _copy_output_file(Path(explicit_output_file).expanduser(), output_format,
                          reports, stix_path)

    # --stdout: print the JSON report to stdout for CI consumption
    if to_stdout:
        json_path = reports.get("json")
        if json_path and os.path.exists(json_path):
            with open(json_path, "r", encoding="utf-8") as _f:
                _out = _JSON_STDOUT or sys.stdout
                _out.write(_f.read())
                _out.flush()
        else:
            logging.error("--stdout requested but JSON report was not generated.")
    elif _PRINT_SUMMARY:
        _print_run_summary(framework, reports, diagrams, args)


def _copy_output_file(dest: Path, output_format: str, reports: Dict[str, Any],
                      stix_path: Optional[str]) -> None:
    """Copy the report that ``dest`` names to ``dest``.

    The extension decides, as with --project: .json takes the JSON report (the STIX
    bundle with --output-format stix), .html the HTML report. Any other extension
    takes the primary output of --output-format. Copying the HTML report into a
    .json file, or nothing at all with --output-format stix, broke the tools that
    read the file.
    """
    import shutil  # noqa: PLC0415

    available = {"html": reports.get("html"), "json": reports.get("json"), "stix": stix_path}
    suffix = dest.suffix.lower()
    if suffix in (".html", ".htm"):
        key = "html"
    elif suffix == ".json":
        key = "stix" if output_format == "stix" else "json"
    else:
        key = output_format if output_format in ("json", "stix") else "html"
    source = available.get(key)
    if not source or not os.path.exists(source):
        logging.error(
            f"❌ --output-file: no {key.upper()} output with --output-format {output_format}, "
            f"nothing copied to {dest}"
        )
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, dest)
    logging.info(f"Output copied to {dest}")


# `secopstm demo` prints its own summary after the run and turns this one off.
_PRINT_SUMMARY = True


def _print_run_summary(framework, reports: Dict[str, Any], diagrams: Dict[str, Any],
                       args: argparse.Namespace) -> None:
    """A few lines on what the run produced: the console is quiet by default."""
    from threat_analysis.demo import _summary  # noqa: PLC0415

    found = _summary(Path(reports["json"])) if reports.get("json") else None
    print()
    print(f"✅ Analysis done: {framework.model_name}" + (f", {found}" if found else ""))
    if reports.get("html"):
        print(f"   Report:  {reports['html']}")
    if diagrams.get("html"):
        print(f"   Diagram: {diagrams['html']}")
    elif diagrams:
        print("   Diagram: not generated (Graphviz is missing, see above)")
    print(f"   Output:  {framework.output_base_dir}")
    if not getattr(args, "no_ai", False):
        from threat_analysis.ai_engine.ai_runtime import select_provider  # noqa: PLC0415
        path = _resolve_ai_config_path(args)
        provider = None
        if path.is_file():
            with open(path, "r", encoding="utf-8") as f:
                provider = select_provider(yaml.safe_load(f) or {})[0]
        if provider is None:
            print("   AI:      off, rule engine only. To add AI threats, export a provider key,")
            print("            e.g. NVIDIA_NIM_API_KEY (free at https://build.nvidia.com/models).")
        else:
            print(f"   AI:      {provider}")


class ColoredFormatter(logging.Formatter):
    """Custom formatter to add color to log messages."""

    # ANSI escape codes for colors
    COLOR_CODES = {
        'WARNING': '\033[93m',  # Yellow
        'ERROR': '\033[91m',    # Red
        'CRITICAL': '\033[95m', # Magenta
        'INFO': '\033[0m',      # Reset (Default)
        'DEBUG': '\033[0m',     # Reset
    }
    GREEN_CODE = '\033[92m'
    RESET_CODE = '\033[0m'

    # Keywords that trigger green color for INFO logs
    AI_INIT_KEYWORDS = [
        "Initializing RAGThreatGenerator",
        "Initializing embedding provider",
        "Load pretrained SentenceTransformer",
        "Using mistral LLM",
        "LLM initialized with model",
        "RAGThreatGenerator components initialized",
        "RAG service initialized",
        "AI services initialized",
        "Background AI initialization complete",
        "Starting AI initialization"
    ]

    def format(self, record):
        color = self.COLOR_CODES.get(record.levelname, self.RESET_CODE)
        
        # Selectively apply green to specific AI initialization INFO logs
        if record.levelname == 'INFO':
            msg = record.getMessage()
            if any(keyword in msg for keyword in self.AI_INIT_KEYWORDS):
                color = self.GREEN_CODE
                
        log_message = super().format(record)
        return f"{color}{log_message}{self.RESET_CODE}"

# --- Main entry point ---
# Real stdout handle reserved for the JSON report when --stdout is used.
# Everything else printed during the run is redirected to stderr so that
# `secopstm ... --stdout | jq` / json.load() receive pure JSON.
_JSON_STDOUT = None


def _resolve_ai_config_path(args: argparse.Namespace) -> Path:
    """Return the ai_config.yaml of this run.

    The default falls back to the copy shipped in the package, so that AI works after
    a pip install outside the repository. An explicit path never falls back: the user
    chose that file, and another one could send prompts and keys somewhere else.
    """
    relative = getattr(args, "ai_config_file", _DEFAULT_AI_CONFIG)
    path = Path(relative) if Path(relative).is_absolute() else Path.cwd() / relative
    if relative == _DEFAULT_AI_CONFIG and not path.exists():
        return Path(__file__).resolve().parent / "config" / "ai_config.yaml"
    return path


def _finish_ai_run(args: argparse.Namespace, mark: Dict[str, Any]) -> None:
    """Report what the AI step did, and fail the run if the user asked for that."""
    if getattr(args, "no_ai", False):
        return
    from threat_analysis.ai_engine.ai_runtime import run_stats, select_provider  # noqa: PLC0415

    strict = getattr(args, "fail_on_ai_error", False)
    path = _resolve_ai_config_path(args)
    expected = False
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            expected = select_provider(yaml.safe_load(f) or {})[0] is not None
    if not expected and not strict:
        return  # no AI configured: the offline, rule-engine-only path is a normal run

    if expected:
        problems = run_stats.problems(since=mark)
        print(f"AI run: {run_stats.summary(since=mark)}", file=sys.stderr)
    else:
        problems = ["--fail-on-ai-error is set but no AI provider is configured."]
    for problem in problems:
        print(f"AI problem: {problem}", file=sys.stderr)
    if strict and problems:
        sys.exit(EXIT_AI_FAILED)


def main():
    """Entry point for the `secopstm` CLI command."""
    global _JSON_STDOUT
    # A redirected stream on Windows is cp1252, which cannot encode the emojis we print.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if "--stdout" in sys.argv[1:]:
        import contextlib
        _JSON_STDOUT = sys.stdout
        try:
            with contextlib.redirect_stdout(sys.stderr):
                return _main()
        finally:
            _JSON_STDOUT = None
    return _main()


def _main():
    """CLI implementation (see main())."""
    # Early-exits: lightweight subcommands (no heavy imports needed)
    if len(sys.argv) > 1 and sys.argv[1] == "validate":
        from threat_analysis.validate import main as _validate_main
        sys.exit(_validate_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "import":
        from threat_analysis.iac_import import main as _import_main
        sys.exit(_import_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "drift":
        from threat_analysis.iac_drift import main as _drift_main
        sys.exit(_drift_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "mcp":
        from threat_analysis.mcp_server import main as _mcp_main
        sys.exit(_mcp_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "demo":
        from threat_analysis.demo import main as _demo_main
        sys.exit(_demo_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == "download-data":
        download_data()
    if len(sys.argv) > 1 and sys.argv[1] == "--init-rag":
        force = "--force" in sys.argv
        sys.exit(init_rag(force=force))

    if not {"--diff", "--gate"} & set(sys.argv[1:]):
        # --diff writes a PR comment / --gate a verdict on stdout: keep them clean.
        print("\n🚀 SecOpsTM Framework is starting...")
    # --- Argument Parsing ---
    loaded_iac_plugins = load_iac_plugins()
    custom_parser = CustomArgumentParser(loaded_iac_plugins)
    args, remaining_argv = custom_parser.parse_args()
    if args.ai_profile:
        os.environ["SECOPSTM_AI_PROFILE"] = args.ai_profile
    if (
        getattr(args, "ai_config_file", _DEFAULT_AI_CONFIG) != _DEFAULT_AI_CONFIG
        and not getattr(args, "no_ai", False)
        and not _resolve_ai_config_path(args).is_file()
    ):
        # An explicit path never falls back to another config: a typo would
        # otherwise run the whole analysis without AI and exit 0.
        print(f"Error: --ai-config-file: file not found: {args.ai_config_file}", file=sys.stderr)
        sys.exit(1)
    from threat_analysis.ai_engine.ai_runtime import run_stats  # noqa: PLC0415
    ai_run_mark = run_stats.mark()

    # --- Logger Configuration ---
    logging.info(f"[{time.time() - _start_time_main:.4f}s] Configuring logger...")
    logger = logging.getLogger()
    
    # Determine log level
    log_level_str = args.log_level if args.log_level else config.LOG_LEVEL
    numeric_level = getattr(logging, log_level_str.upper(), None)
    if not isinstance(numeric_level, int):
        logging.warning(f"[{time.time() - _start_time_main:.4f}s] Invalid log level: {log_level_str}. Defaulting to INFO.")
        numeric_level = logging.INFO
        
    logger.setLevel(numeric_level)

    # Remove all existing handlers
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)

    # Create and configure console handler
    console_handler = logging.StreamHandler()
    formatter = ColoredFormatter("%(asctime)s - %(levelname)s - %(message)s")
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)
    logger.propagate = False
    logging.info(f"[{time.time() - _start_time_main:.4f}s] Logger configured.")

    # Reconstruct sys.argv for PyTM
    sys.argv = [sys.argv[0]] + remaining_argv

    logging.info(f"[{time.time() - _start_time_main:.4f}s] Starting main execution path.")
    if getattr(args, "init_rag", False):
        sys.exit(init_rag(force=getattr(args, "force", False)))

    if getattr(args, "diff", None):
        old_path, new_path = args.diff
        sys.exit(diff_threat_reports(old_path, new_path, getattr(args, "diff_format", "text")))

    if getattr(args, "gate", None):
        sys.exit(run_gate_check(
            gate_path=args.gate,
            fail_on=args.fail_on,
            baseline_path=getattr(args, "baseline", None),
            accepted_risks_path=getattr(args, "accepted_risks", None),
        ))

    # Imported only now: importing the server module regenerates config.js and
    # prints to stdout, which --diff (a PR comment) and --gate must not carry.
    from threat_analysis.server.server import run_server  # noqa: PLC0415

    if args.server:
        if getattr(args, "port", None):
            os.environ["FLASK_PORT"] = str(args.port)
        try:
            run_server(
                model_filepath=args.model_file,
                project_path=args.project,
                enable_graphical_editor=args.graphical_editor,
            )
        except ImportError:
            logging.error(
                f"[{time.time() - _start_time_main:.4f}s] ❌ Flask is not installed. Please install it to use the web server: "
                "pip install Flask"
            )
            sys.exit(1)
    elif args.project:

        try:
            project_path = _validate_path_within_project(args.project)
        except ValueError as exc:
            logging.error(f"❌ --project: {exc}")
            sys.exit(1)
        # Resolve root model file: main.md (multi-model project) or model.md (single-model directory)
        _root_model_file = project_path / "main.md"
        if not _root_model_file.exists() and (project_path / "model.md").exists():
            _root_model_file = project_path / "model.md"
            logging.info("Project mode: using model.md (single-model directory with data)")
        if not _root_model_file.exists():
            # Checked before creating the output directory: generate_project_reports()
            # would log "Aborting" after copying static/ into output/, and exit 0.
            logging.error(f"❌ --project: no main.md or model.md in {project_path}")
            sys.exit(1)

        output_dir = Path(config.OUTPUT_BASE_DIR) / project_path.name
        output_dir.mkdir(parents=True, exist_ok=True)

        # Project mode writes its fixed set of reports; say so instead of
        # silently ignoring the single-model output options.
        _ignored = [
            flag for flag, on in (
                ("--sarif", getattr(args, "sarif", False)),
                ("--stdout", getattr(args, "stdout", False)),
                ("--output-format", getattr(args, "output_format", "all") != "all"),
            ) if on
        ]
        if _ignored:
            logging.warning(
                f"⚠️ {', '.join(_ignored)} not supported with --project: "
                "ignored, the project reports are written to the output directory."
            )

        implemented_mitigations_path, _ = resolve_path(
            args.implemented_mitigations_file, project_path, "implemented_mitigations.txt"
        )
        # Also check project cve/ subdir
        _cve_subdir = project_path / "cve"
        _cve_arg = args.cve_definitions_file
        if not _cve_arg and _cve_subdir.exists():
            _cve_candidates = list(_cve_subdir.glob("*.yml")) + list(_cve_subdir.glob("*.yaml"))
            if _cve_candidates:
                _cve_arg = str(_cve_candidates[0])
        cve_definitions_path, is_cve_path_explicit = resolve_path(
            _cve_arg, project_path, "cve_definitions.yml"
        )

        # Lazy import CVEService
        cve_service_module = importlib.import_module("threat_analysis.core.cve_service")
        CVEService = cve_service_module.CVEService
        cve_service = CVEService(
            PROJECT_ROOT, cve_definitions_path, is_cve_path_explicit
        )

        # Lazy import SeverityCalculator
        severity_calculator_module = importlib.import_module("threat_analysis.severity_calculator_module")
        SeverityCalculator = severity_calculator_module.SeverityCalculator
        severity_calculator = SeverityCalculator(markdown_file_path=str(_root_model_file))
        
        # Lazy import MitreMapping
        mitre_mapping_module = importlib.import_module("threat_analysis.core.mitre_mapping_module")
        MitreMapping = mitre_mapping_module.MitreMapping
        mitre_mapping = MitreMapping(threat_model_path=str(_root_model_file))

        ai_config_path = _resolve_ai_config_path(args)
        _no_ai = getattr(args, "no_ai", False)
        if _no_ai:
            ai_config_path = None

        # Lazy import ReportGenerator
        report_generator_module = importlib.import_module("threat_analysis.generation.report_generator")
        ReportGenerator = report_generator_module.ReportGenerator
        _disable_rag = getattr(args, "no_rag", False) or _no_ai
        report_generator = ReportGenerator(
            severity_calculator,
            mitre_mapping,
            implemented_mitigations_path=Path(implemented_mitigations_path),
            cve_service=cve_service,
            ai_config_path=ai_config_path,
            threat_model_ref=None,  # Project reports are generated per model, ref is set internally
            disable_rag=_disable_rag,
        )

        # AIService (distinct from ReportGenerator's own per-submodel ai_provider) is needed
        # for cross-model RAG threat generation (Decision A2) — generate_project_reports()
        # only runs it when given one. Without this, `secopstm --project` silently skips
        # cross-boundary RAG threats even with RAG enabled and AI online; only the web UI
        # (export_service.py) passed ai_service until now.
        ai_service = None if _no_ai else _build_project_ai_service(ai_config_path, force_disable_rag=_disable_rag)

        project_threat_model = report_generator.generate_project_reports(project_path, output_dir, ai_service=ai_service)
        if project_threat_model is None:
            # generate_project_reports() returns None when the main model cannot be
            # built; the run produced no report, so it must not exit 0.
            logging.error("❌ Project analysis failed: no report was generated (see the errors above).")
            sys.exit(1)

        _explicit_output = getattr(args, "output_file", None)
        import shutil  # noqa: PLC0415
        if _explicit_output:
            _dest = Path(_explicit_output).expanduser()
            _root_stem = _root_model_file.stem
            _source = (
                output_dir / f"{_root_stem}.json" if _dest.suffix.lower() == ".json"
                else output_dir / "global_threat_report.html"
            )
            if _source.exists():
                _dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(_source, _dest)
                logging.info(f"Output copied to {_dest}")
            else:
                logging.error(f"❌ --output-file: {_source.name} was not generated, nothing copied to {_dest}")

        if args.navigator and project_threat_model:
            logging.info("🗺️ Generating ATT&CK Navigator layer for project...")
            try:
                # Lazy import AttackNavigatorGenerator
                attack_navigator_module = importlib.import_module("threat_analysis.generation.attack_navigator_generator")
                AttackNavigatorGenerator = attack_navigator_module.AttackNavigatorGenerator
                
                all_threats = get_enriched_threats(project_threat_model)
                navigator_generator = AttackNavigatorGenerator(
                    threat_model_name=str(project_threat_model.tm.name),
                    all_detailed_threats=all_threats
                )
                output_filename = f"attack_navigator_all_layer_{project_path.name.replace('example_', '')}_{config.TIMESTAMP}.json"
                output_path = output_dir / output_filename
                navigator_generator.save_layer_to_file(str(output_path))
                logging.info(f"✅ Project ATT&CK Navigator layer saved to: {output_path}")
            except Exception as e:
                logging.error(f"❌ Failed to generate project ATT&CK Navigator layer: {e}")

        if args.attack_flow and project_threat_model:
            generate_and_save_attack_flow(
                threat_model=project_threat_model,
                output_dir=output_dir,
                model_name=project_threat_model.tm.name
            )

    else:
        run_single_analysis(args, loaded_iac_plugins)

    if not args.server:
        _finish_ai_run(args, ai_run_mark)

        # if "html" in reports and reports["html"]:
        #     framework.open_report_in_browser(reports["html"])


if __name__ == "__main__":
    main()
