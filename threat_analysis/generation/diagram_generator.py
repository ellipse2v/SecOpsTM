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

"""
Enhanced Diagram generation module with protocol styles and boundary attributes support
"""
import html # Added line
import os
import subprocess
import re
import logging
import json
import datetime
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import urlparse # Added line
from typing import Callable, Dict, List, Optional
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape

from threat_analysis.core.models_module import ThreatModel
from threat_analysis.config_generator import CONFIG_DATA
from threat_analysis.utils import minimal_subprocess_env, safe_xml_fromstring
from threat_analysis.generation.utils import svg_pan_zoom_js
from threat_analysis.generation.threat_layer import STRIDE_ORDER, build_threat_layer

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# A URL scheme prefix ("javascript:", "data:", "http:" ...) — never valid in a submodel path.
_URL_SCHEME_RE = re.compile(r"^\s*[a-zA-Z][a-zA-Z0-9+.\-]*:")

class DiagramGenerator:
    """Enhanced class for threat model diagram generation with protocol styles and boundary attributes"""

    # Default (label, fill-color) per node type used in the legend.
    # Override individual entries by setting a `color` attribute on the model element.
    _LEGEND_NODE_COLORS: Dict[str, tuple] = {
        "Actor":      ("👤 Actor",      "#FFFF99"),
        "Server":     ("🖥️ Server",     "#90EE90"),
        "Database":   ("🗄️ Database",   "#ADD8D6"),
        "Firewall":   ("🔥 Firewall",   "#FF6B6B"),
        "Router":     ("🌐 Router",     "#FFD700"),
        "Switch":     ("🔀 Switch",     "orange"),
        "Web Server": ("🌐 Web Server", "lightgreen"),
        "API Gateway":("🔌 API Gateway","lightyellow"),
    }

    def __init__(self):
        self.dot_executable = "dot"
        self.supported_formats = ["svg", "png", "pdf", "ps"]
        # Escape HTML templates only: threat_model.dot.j2 emits Graphviz DOT, where
        # autoescaping would turn every quote into &#34; and break the graph.
        self.template_env = Environment(
            loader=FileSystemLoader(Path(__file__).parent.parent / "templates"),
            autoescape=select_autoescape(["html", "xml"]),
        )


    def generate_dot_file_from_model(self, threat_model, output_file: str, project_protocol_styles: Optional[Dict] = None, external_connections: Optional[List[Dict]] = None) -> Optional[str]:
        """
        Generates DOT code from the threat model, saves it to a file,
        and returns the DOT code as a string.
        """
        try:
            dot_code = self._generate_manual_dot(threat_model, project_protocol_styles, external_connections=external_connections)
            
            if not dot_code or not dot_code.strip():
                logging.error("❌ Unable to generate DOT code from model. DOT code is empty.")
                return None

            cleaned_dot = self._clean_dot_code(dot_code)
            output_path_obj = Path(output_file)
            output_path_obj.parent.mkdir(parents=True, exist_ok=True)

            with open(output_path_obj, "w", encoding="utf-8", newline='\n') as f:
                f.write(cleaned_dot)
            logging.info(f"✅ DOT file generated: {output_file}")
            return cleaned_dot  # Return the content
        except Exception as e:
            logging.error(f"❌ Error during DOT file generation: {e}")
            return None

    def generate_diagram_from_dot(self, dot_code: str, output_file: str, format: str = "svg") -> Optional[str]:
        """Generates a diagram from a DOT string."""
        if format not in self.supported_formats:
            logging.error(f"❌ Unsupported format: {format}. Supported formats: {self.supported_formats}")
            return None

        if not self.check_graphviz_installation():
            logging.error("❌ Graphviz not found!")
            logging.warning(self.get_installation_instructions())
            return None

        # Use the custom SVG generator for SVG format
        if format == "svg":
            from threat_analysis.generation.svg_generator import CustomSVGGenerator
            try:
                logging.info("🎨 Using custom SVG generator for export")
                generator = CustomSVGGenerator()
                return generator.generate_svg_from_dot(dot_code, output_file)
            except Exception as e:
                logging.error(f"❌ Error in custom SVG export generation: {e}")
                logging.info("🔄 Falling back to Graphviz for SVG export")
                # Fallback to standard dot command below

        # Standard dot command for other formats or as a fallback for SVG
        try:
            output_path_obj = Path(output_file)
            output_path_obj.parent.mkdir(parents=True, exist_ok=True)
            output_path = str(output_path_obj.with_suffix(f'.{format}'))
            cleaned_dot = self._clean_dot_code(dot_code)
            
            subprocess.run(
                [self.dot_executable, f"-T{format}", "-o", output_path],
                input=cleaned_dot,
                text=True,
                encoding='utf-8',
                capture_output=True,
                check=True,
                env=minimal_subprocess_env(),
            )
            
            if Path(output_path).exists():
                return output_path
            else:
                logging.error(f"❌ Output file was not created: {output_path}")
                return None
                
        except subprocess.CalledProcessError as e:
            # tempfile.mkstemp() (not a fixed /tmp path): concurrent requests would
            # otherwise overwrite each other's error dump, and a fixed world-writable
            # path is vulnerable to a symlink attack on a shared host.
            try:
                fd, error_log_path = tempfile.mkstemp(prefix="graphviz_error_", suffix=".log")
                with os.fdopen(fd, "w") as f:
                    f.write(e.stderr)
                logging.error(f"❌ Graphviz error (details in {error_log_path}): {e.stderr}")
            except OSError as log_exc:
                logging.error(f"❌ Graphviz error (could not write error log: {log_exc}): {e.stderr}")
            print(f"Graphviz error: {e.stderr}")
            logging.error(f"DOT code preview: {cleaned_dot[:200]}...")
            print(f"DOT code preview: {cleaned_dot[:200]}...")
            return None
        except Exception as e:
            logging.error(f"❌ Unexpected error: {e}")
            return None


    def _get_edge_attributes_for_protocol(self, threat_model, protocol: Optional[str], project_protocol_styles: Optional[Dict] = None) -> str:
        """
        Returns DOT edge attributes based on protocol styling.
        It uses project_protocol_styles if provided, otherwise falls back to the threat_model.
        """
        if not protocol:
            return ""

        protocol_style = None
        if project_protocol_styles is not None:
            protocol_style = project_protocol_styles.get(protocol)
        elif hasattr(threat_model, 'get_protocol_style'):
            protocol_style = threat_model.get_protocol_style(protocol)

        if not protocol_style:
            return ""
        
        attributes = []
        
        # Color attribute
        if 'color' in protocol_style:
            attributes.append(f"color=\"{protocol_style['color']}\"")
        
        # Line style attribute
        if 'line_style' in protocol_style:
            style = protocol_style['line_style']
            if style in ['solid', 'dashed', 'dotted', 'bold']:
                attributes.append(f"style=\"{style}\"")
        
        # Line width attribute
        if 'width' in protocol_style:
            try:
                width = float(protocol_style['width'])
                attributes.append(f"penwidth={width}")
            except (ValueError, TypeError):
                pass
        
        # Arrow style attribute
        if 'arrow_style' in protocol_style:
            arrow_style = protocol_style['arrow_style']
            if arrow_style in ['normal', 'box', 'diamond', 'dot', 'none']:
                attributes.append(f"arrowhead=\"{arrow_style}\"")
        
        # Arrow size
        if 'arrow_size' in protocol_style:
            try:
                arrow_size = float(protocol_style['arrow_size'])
                attributes.append(f"arrowsize={arrow_size}")
            except (ValueError, TypeError):
                pass
        
        # Font size for edge labels
        if 'font_size' in protocol_style:
            try:
                font_size = int(protocol_style['font_size'])
                attributes.append(f"fontsize={font_size}")
            except (ValueError, TypeError):
                pass
        
        # Font color for edge labels
        if 'font_color' in protocol_style:
            attributes.append(f"fontcolor=\"{protocol_style['font_color']}\"")
        
        # Additional custom attributes
        for key, value in protocol_style.items():
            if key not in ['color', 'line_style', 'width', 'arrow_style', 'arrow_size', 'font_size', 'font_color']:
                if isinstance(value, (str, int, float)):
                    # Sanitize attribute name for DOT
                    sanitized_key = re.sub(r'[^a-zA-Z0-9_]', '_', str(key))
                    attributes.append(f"{sanitized_key}=\"{value}\"")
        
        if attributes:
            return ", " + ", ".join(attributes)
        return ""
    
    def _get_node_attributes(self, element, node_type: str) -> str:
        """
        Returns DOT node attributes based on element properties and type.
        Takes into account custom attributes like color and is_filled.
        Handles both dict format and object format.
        """
        # Start with base attributes
        attributes = []
        
        # Get element name and custom attributes
        if isinstance(element, dict):
            if 'object' in element:
                pytm_object = element['object']
                node_name = getattr(pytm_object, 'name', element.get('name', 'Unnamed'))
                color = element.get('color')
                is_filled = element.get('is_filled')
                fillcolor = element.get('fillcolor')
            else:
                node_name = element.get('name', 'Unnamed')
                color = element.get('color')
                is_filled = element.get('is_filled')
                fillcolor = element.get('fillcolor')
        elif isinstance(element, str):
            node_name = element
            color = None
            is_filled = None
            fillcolor = None
        else:
            node_name = getattr(element, 'name', str(element))
            color = getattr(element, 'color', None)
            is_filled = getattr(element, 'is_filled', None)
            fillcolor = getattr(element, 'fillcolor', None)
        
        escaped_name = self._escape_label(node_name)
        
        element_type = None
        if isinstance(element, dict):
            element_type = element.get('type')

        # 1. Determine shape, icon, layout, and sizing attributes
        shape = 'box'
        icon = ''
        
        # This set defines which types get the side-by-side "server" layout
        server_layout_types = {'server', 'web_server', 'api_gateway', 'app_server', 'central_server', 'authentication_server'}
        
        # Determine if the side-by-side layout should be used
        use_server_layout = (element_type in server_layout_types) or \
                            (node_type == 'server' and not element_type)

        if element_type == 'router':
            shape = 'box'
            icon = '🌐 '
        elif element_type == 'switch':
            shape = 'box'
            icon = '🔀 '
        elif element_type == 'firewall':
            shape = 'hexagon'
            icon = '🔥 '
        elif element_type == 'database':
            shape = 'cylinder'
            icon = '🗄️ '
        elif element_type == 'load_balancer':
            shape = 'cylinder'
            # The icon is handled by the SVG mapping, no emoji fallback needed here
        elif node_type == 'actor':
            # An ellipse sized by Graphviz around the icon and the name. A circle with
            # fixedsize=shape is drawn icon-sized by Graphviz 2.x (the name spills out of
            # it) but name-wide by recent Graphviz (14 tested: a circle that overlaps its neighbours).
            shape = 'ellipse'
            icon = '👤 '
            attributes.append('margin=0')  # the ellipse already leaves room around its label
        elif use_server_layout:
            shape = 'box'
            icon = '🖥️ '
            attributes.append("width=1.5")
            attributes.append("height=0.75")

        attributes.append(f'shape={shape}')

        # 2. Set style and color
        if is_filled is not None:
            if is_filled:
                attributes.append('style=filled')
            else:
                attributes.append('style=""')
        else:
            attributes.append('style=filled')
        
        final_fillcolor = fillcolor or color or 'lightblue'
        if final_fillcolor:
            attributes.append(f'fillcolor="{self._safe_css_value(final_fillcolor, "lightblue")}"')

        if color:
            if not fillcolor or color != fillcolor:
                attributes.append(f'color="{self._safe_css_value(color, "#000000")}"')
        
        # 3. Handle icon and label generation
        ICON_MAPPING = CONFIG_DATA["ICON_MAPPING"]
        lookup_key = element_type if element_type else node_type
        # Try key variants: raw → hyphen-to-underscore → fully stripped (matches config_generator.py output)
        icon_relative_path = None
        if lookup_key:
            icon_relative_path = (
                ICON_MAPPING.get(lookup_key)
                or ICON_MAPPING.get(lookup_key.replace('-', '_'))
                or ICON_MAPPING.get(lookup_key.replace('-', '').replace('_', ''))
            )
        filesystem_icon_path = None
        if icon_relative_path:
            filesystem_icon_path = PROJECT_ROOT / 'threat_analysis' / 'server' / icon_relative_path.lstrip('/')


        if filesystem_icon_path and filesystem_icon_path.exists():
            if use_server_layout:
                # Side-by-side layout with left-aligned text
                html_label = f'<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0"><TR>' \
                             f'<TD WIDTH="30" HEIGHT="30" FIXEDSIZE="TRUE"><IMG SRC="{filesystem_icon_path}" SCALE="TRUE"/></TD>' \
                             f'<TD ALIGN="LEFT">{escaped_name}</TD>' \
                             f'</TR></TABLE>>'
            else:
                # Top-and-bottom layout for all other elements
                html_label = f'<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0">' \
                             f'<TR><TD WIDTH="30" HEIGHT="30" FIXEDSIZE="TRUE"><IMG SRC="{filesystem_icon_path}" SCALE="TRUE"/></TD></TR>' \
                             f'<TR><TD>{escaped_name}</TD></TR>' \
                             f'</TABLE>>'
            attributes.append(f'label={html_label}')
        else:
            # Fallback to emoji if no SVG icon is found, using HTML-like label for proper rendering
            if not icon_relative_path:
                logging.debug(f"ℹ️ No icon mapping for '{lookup_key}', using emoji '{icon}'")
            else:
                logging.warning(f"⚠️ Icon file not found: {filesystem_icon_path}, using emoji '{icon}'")
    
            if icon:
                # Use HTML-like label for better rendering of icons and text in web GUI
                attributes.append(f'label=<{icon}<br/>{escaped_name}>')
            else:
                attributes.append(f'label="{escaped_name}"')

        # 4. Add common attributes
        attributes.append(f'id="{self._sanitize_name(node_name)}"')
        
        return f'[{", ".join(attributes)}]'

    def generate_metadata(self, threat_model, markdown_content: str, output_path: str) -> Optional[str]:
        """
        Generates a metadata file for the graphical editor.
        """
        from threat_analysis.generation.graphviz_to_json_metadata import GraphvizToJsonMetadataConverter
        
        logging.info(f"📍 Generating metadata for graphical editor: {output_path}")
        
        try:
            dot_code = self._generate_manual_dot(threat_model)
            if not dot_code:
                logging.error("❌ Failed to generate DOT code for metadata.")
                return None

            result = subprocess.run(
                [self.dot_executable, "-Tjson"],
                input=dot_code,
                text=True,
                encoding="utf-8",
                capture_output=True,
                check=True,
                env=minimal_subprocess_env(),
            )
            graphviz_json = json.loads(result.stdout)

            converter = GraphvizToJsonMetadataConverter()
            element_positions = converter.convert(graphviz_json, threat_model)
            
            version = "1.0"
            last_updated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            version_id = f"{version}-{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
            
            metadata = {
                "version": version,
                "version_id": version_id,
                "last_updated": last_updated,
                "model_file": os.path.basename(output_path),
                "positions": element_positions
            }
            
            metadata_path = str(output_path).replace('.md', '_metadata.json')
            if metadata_path == str(output_path): # safety check if it's not .md
                 metadata_path = str(output_path) + "_metadata.json"

            with open(metadata_path, 'w', encoding="utf-8") as f:
                json.dump(metadata, f, indent=2)
                
            logging.info(f"✅ Metadata generated: {metadata_path}")
            return metadata_path

        except FileNotFoundError:
            # Graphviz is missing: generate_diagrams() already said how to install it.
            logging.info("Graphical editor metadata skipped: Graphviz 'dot' not found.")
            return None
        except Exception as e:
            logging.error(f"❌ Error generating metadata: {e}")
            return None

    def add_links_to_svg(self, svg_content: str, threat_model: ThreatModel,
                         href_builder: Optional[Callable[[Path], str]] = None) -> str:
        """
        Adds hyperlinks to the SVG content for nodes with submodels.

        Args:
            svg_content: Raw SVG string to annotate.
            threat_model: Parsed threat model (used to find servers with submodel=).
            href_builder: Optional callable ``(submodel_path: Path) -> str`` that
                returns the href value for each link.  When *None* (default, export
                mode), the href points to the sibling ``<stem>_diagram.html`` file.
                Pass a custom builder for interactive/server mode (e.g.
                ``lambda p: f"#submodel:{p}"``).
        """
        ET.register_namespace("", "http://www.w3.org/2000/svg")
        ET.register_namespace("xlink", "http://www.w3.org/1999/xlink")

        root = safe_xml_fromstring(svg_content)

        for server in threat_model.servers:
            if isinstance(server, dict) and 'submodel' in server:
                server_name = server['name']
                sanitized_name = self._sanitize_name(server_name)

                if _URL_SCHEME_RE.match(str(server['submodel'])):
                    # `submodel=javascript:...` would otherwise become a clickable
                    # script URL in the exported SVG/HTML.
                    logging.warning(
                        "Ignoring submodel link on '%s': %r is not a relative file path",
                        server_name, server['submodel'],
                    )
                    continue

                submodel_path = Path(server['submodel'])
                if href_builder is not None:
                    link_href = href_builder(submodel_path)
                else:
                    # Export mode: link to the sibling diagram HTML file
                    link_href = str(submodel_path.with_name(f"{submodel_path.stem}_diagram.html"))

                # Find the node group for the server
                node_found = False
                for g in root.findall(f".//{{http://www.w3.org/2000/svg}}g[@id='{sanitized_name}']"):
                    node_found = True
                    link = ET.Element('a')
                    link.set('{http://www.w3.org/1999/xlink}href', link_href)
                    link.set('href', link_href)  # plain href for JS interception in server mode
                    # Tooltip visible on hover
                    title_el = ET.SubElement(link, '{http://www.w3.org/2000/svg}title')
                    title_el.text = f"Open sub-model: {server['submodel']}"

                    # Move all children of g to the new link element
                    for child in list(g):
                        link.append(child)
                        g.remove(child)

                    g.append(link)
                if not node_found:
                    logging.warning(f"    -> WARNING: No SVG group found for server '{sanitized_name}'. Link not added.")

        return ET.tostring(root, encoding='unicode', method='xml')

    def _get_element_name(self, element) -> Optional[str]:
        """Safely extracts the name from a model element."""
        if element is None:
            return None
        
        # Handle new actor format (dict)
        if isinstance(element, dict) and 'name' in element:
            return str(element['name'])
        
        if hasattr(element, 'name'):
            # Some objects might have name as a property or a string
            val = getattr(element, 'name')
            return str(val) if val is not None else None
        
        # If it's a string, return it directly
        if isinstance(element, str):
            return element
        
        # Try to convert to string as last resort
        try:
            return str(element)
        except Exception as exc:
            logging.warning("Could not convert element to string for name extraction: %s", exc)
            return None

    def _extract_data_info(self, dataflow) -> Optional[str]:
        """Extracts data information from a dataflow."""
        if not hasattr(dataflow, 'data') or not dataflow.data:
            return None
        
        try:
            data = dataflow.data
            
            # If data has a 'value' attribute (varData wrapper)
            if hasattr(data, 'value'):
                data = data.value
            
            # Single Data object
            if hasattr(data, 'name'):
                return f"Data: {data.name}"
            
            # List of Data objects (DataSet)
            if isinstance(data, list):
                data_names = []
                for item in data:
                    if hasattr(item, 'name'):
                        data_names.append(item.name)
                    else:
                        data_names.append(str(item))
                
                if data_names:
                    return f"Data: {', '.join(data_names)}"
            
            # Fallback to string representation
            return f"Data: {str(data)}"
            
        except Exception as e:
            logging.warning(f"⚠️ Error extracting data info: {e}")
            return "Data: Unknown"

    def _sanitize_name(self, name: str) -> str:
        """Sanitizes a name for use as DOT identifier."""
        if not name:
            return "unnamed"
        
        # Replace problematic characters with underscores
        sanitized = re.sub(r'[^a-zA-Z0-9_]', '_', str(name))
        
        # Ensure it starts with a letter or underscore
        if sanitized and sanitized[0].isdigit():
            sanitized = f"_{sanitized}"
        
        return sanitized or "unnamed"

    # Whitelist for CSS color/style values: allow hex, named colors, rgb/rgba/hsl,
    # spaces, commas, parentheses, dots, percents — nothing that could break HTML.
    _CSS_VALUE_RE = re.compile(r'^[a-zA-Z0-9#()\s,.\-%_]+$')

    def _safe_css_value(self, value: str, fallback: str = '#888888') -> str:
        """Returns a CSS-safe value, falling back to ``fallback`` if invalid.

        Prevents CSS injection / HTML attribute breakout in legend markup.
        Valid CSS color strings (``#rrggbb``, ``rgb(...)``, named colors) all
        pass the whitelist; the only values that fail are those containing
        characters like ``"`` or ``<`` that would break the surrounding
        ``style="..."`` HTML attribute.
        """
        if not value:
            return fallback
        value = str(value).strip()
        if self._CSS_VALUE_RE.match(value):
            return value
        logging.warning("Rejected unsafe CSS value %r — using fallback %r", value, fallback)
        return fallback

    def _escape_label(self, text: str) -> str:
        """Escapes text for use in DOT labels and HTML contexts."""
        if not text:
            return ""
        
        text = str(text)
        
        # Escape HTML special characters first
        text = html.escape(text)

        # Handle newlines for DOT (DOT uses \n for newlines)
        text = text.replace('\n', '\\n')
        text = text.replace('\r', '')
        text = text.replace('\t', ' ')
        
        # Limit length to prevent overly long labels
        if len(text) > 100:
            text = text[:97] + "..."
        
        return text

    def _clean_dot_code(self, dot_code: str) -> str:
        """Cleans DOT code to prevent encoding issues."""
        if not dot_code:
            return ""
        
        # Ensure proper encoding
        if isinstance(dot_code, bytes):
            dot_code = dot_code.decode('utf-8', errors='replace')
        
        # Remove any BOM characters
        dot_code = dot_code.lstrip('\ufeff')
        
        # Normalize line endings
        dot_code = dot_code.replace('\r\n', '\n').replace('\r', '\n')
        
        return dot_code

    def _is_safe_url(self, url: str) -> bool: # Added function
        """
        Checks if a URL is safe for use in hyperlinks.
        Allows relative paths and http/https schemes.
        """
        if not url:
            return False
        
        # Allow relative paths (do not start with scheme://)
        if not re.match(r'^[a-zA-Z]+://', url):
            return True # Assume relative paths are safe within the application context

        # Allow only http and https schemes
        parsed_url = urlparse(url)
        if parsed_url.scheme in ['http', 'https']:
            return True
        
        return False

    def _generate_manual_dot(self, threat_model, project_protocol_styles: Optional[Dict] = None, external_connections: Optional[List[Dict]] = None) -> str:
        """Generates DOT code from ThreatModel components using Jinja2 template."""
        template = self.template_env.get_template("threat_model.dot.j2")

        boundaries_data = self._prepare_boundaries_data(threat_model)
        actors_outside_boundaries_data = self._prepare_nodes_data(threat_model, "actor")
        servers_outside_boundaries_data = self._prepare_nodes_data(threat_model, "server")
        dataflows_data = self._prepare_dataflows_data(threat_model, project_protocol_styles)
        ghost_connections = self._build_ghost_connections(threat_model, external_connections or [])

        context = {
            "boundaries": boundaries_data,
            "actors_outside_boundaries": actors_outside_boundaries_data,
            "servers_outside_boundaries": servers_outside_boundaries_data,
            "dataflows": dataflows_data,
            "ghost_connections": ghost_connections,
        }
        return template.render(context)

    def _build_ghost_connections(self, threat_model, external_connections: List[Dict]) -> List[Dict]:
        """Builds ghost node data for external (parent model) connections.

        For incoming connections, wires to root servers of the child model (no incoming
        dataflows within the child). For outgoing, wires from leaf servers (no outgoing
        dataflows within the child). Falls back to the first server if none found.

        When a peer appears as both incoming and outgoing (e.g. a reverse proxy that both
        forwards requests in and receives responses out), a single ghost node is produced
        with direction="both" so the DOT template renders it in a dedicated bidirectional
        cluster instead of duplicating the node across the incoming and outgoing clusters.
        """
        if not external_connections:
            return []

        # Build intra-child sink and source sets
        child_sinks: set = set()
        child_sources: set = set()
        all_server_names: List[str] = []
        for s in getattr(threat_model, "servers", []):
            n = s.get("name", "") if isinstance(s, dict) else getattr(s, "name", "")
            if n:
                all_server_names.append(n)
        for df in getattr(threat_model, "dataflows", []):
            src = getattr(df, "source", None)
            snk = getattr(df, "sink", None)
            src_n = src.name if hasattr(src, "name") else str(src)
            snk_n = snk.name if hasattr(snk, "name") else str(snk)
            child_sources.add(src_n)
            child_sinks.add(snk_n)

        # Prefer explicitly declared entry points (entry_point=True in DSL) over
        # the topology heuristic (servers with no inbound / no outbound flows).
        entry_point_names = [
            (s.get("name", "") if isinstance(s, dict) else getattr(s, "name", ""))
            for s in getattr(threat_model, "servers", [])
            if (s.get("entry_point") if isinstance(s, dict) else getattr(s, "entry_point", False))
        ]
        entry_point_names = [n for n in entry_point_names if n]  # drop empty

        if entry_point_names:
            root_servers = entry_point_names
            leaf_servers = entry_point_names  # same server handles bidirectional traffic
        else:
            root_servers = [n for n in all_server_names if n not in child_sinks] or all_server_names[:1]
            leaf_servers = [n for n in all_server_names if n not in child_sources] or all_server_names[-1:]

        # A parent flow may name the component it reaches (to_component=) or leaves from
        # (from_component=): its ghost is wired there instead of to every entry component.
        server_by_lower = {n.lower(): n for n in all_server_names}

        def _internals(conn: Dict) -> List[str]:
            named = server_by_lower.get(str(conn.get("inner") or "").strip().lower())
            if named:
                return [named]
            return root_servers if conn["direction"] == "incoming" else leaf_servers

        # Group connections by peer so that a reverse-proxy pattern (same peer appears
        # as both incoming and outgoing) produces a single ghost node, not two duplicates.
        peer_info: Dict[str, Dict] = {}
        for conn in external_connections:
            peer = conn["peer"]
            if peer not in peer_info:
                peer_info[peer] = {
                    "directions": set(),
                    "protocols": [],
                    "is_encrypted": False,
                    "is_authenticated": False,
                    "internals": {"incoming": [], "outgoing": []},
                }
            peer_info[peer]["directions"].add(conn["direction"])
            for internal in _internals(conn):
                if internal not in peer_info[peer]["internals"][conn["direction"]]:
                    peer_info[peer]["internals"][conn["direction"]].append(internal)
            proto = conn.get("protocol", "") or ""
            if proto and proto not in peer_info[peer]["protocols"]:
                peer_info[peer]["protocols"].append(proto)
            peer_info[peer]["is_encrypted"] = peer_info[peer]["is_encrypted"] or bool(conn.get("is_encrypted"))
            peer_info[peer]["is_authenticated"] = peer_info[peer]["is_authenticated"] or bool(conn.get("is_authenticated"))

        ghost_nodes: List[Dict] = []
        for peer, info in peer_info.items():
            node_id = f"__ghost_{self._sanitize_name(peer)}"
            enc = "🔒" if info["is_encrypted"] else ""
            auth = "🔑" if info["is_authenticated"] else ""
            badges = " ".join(filter(None, [enc, auth]))
            node_label = f"{peer}{chr(10)}{badges}".strip()
            protocol = ", ".join(info["protocols"])
            # A peer that is both incoming and outgoing (bidirectional) appears in BOTH
            # the "in" cluster and the "out" cluster: "what enters the sub-model" and
            # "what exits it" are distinct architectural concepts, shown separately.
            for direction in ("incoming", "outgoing"):
                if direction not in info["directions"]:
                    continue
                for internal in info["internals"][direction]:
                    ghost_nodes.append({
                        "node_id": node_id,
                        "node_label": node_label,
                        "direction": direction,
                        "protocol": protocol,
                        "internal_node": self._escape_label(internal),
                    })
        return ghost_nodes

    def _prepare_boundaries_data(self, threat_model) -> List[Dict]:
        """Prepares hierarchical boundary data for the Jinja2 template."""
        
        # Build a dictionary of all boundaries, keyed by their PyTM object
        all_boundaries_by_obj = {info['boundary']: {'name': name, 'info': info, 'children': []} 
                                 for name, info in threat_model.boundaries.items()}
        
        # Identify root boundaries and populate children
        root_boundaries = []
        for name, info in threat_model.boundaries.items():
            boundary_obj = info['boundary']
            parent_obj = getattr(boundary_obj, 'inBoundary', None)
            
            if parent_obj and parent_obj in all_boundaries_by_obj:
                all_boundaries_by_obj[parent_obj]['children'].append(all_boundaries_by_obj[boundary_obj])
            else:
                root_boundaries.append(all_boundaries_by_obj[boundary_obj])

        # Recursively prepare data for rendering
        boundaries_data = []
        for root_node in root_boundaries:
            boundaries_data.append(self._prepare_boundary_node(root_node, threat_model))
            
        return boundaries_data

    def _prepare_boundary_node(self, boundary_node, threat_model):
        name = boundary_node['name']
        info = boundary_node['info']
        boundary_obj = info.get('boundary')
        color = info.get('color', 'lightgray')
        is_trusted = info.get('isTrusted', False)
        is_filled = info.get('isFilled', True)
        # B1: trust-based line style default — only when not explicitly set in the DSL
        line_style = info.get('line_style') or ('solid' if is_trusted else 'dashed')

        display_name = boundary_obj.name if boundary_obj and hasattr(boundary_obj, 'name') else name
        escaped_name = self._escape_label(display_name)
        safe_name = self._sanitize_name(name)

        style_parts = ["rounded"]
        if is_filled:
            style_parts.append("filled")

        if line_style in ['dashed', 'dotted', 'solid', 'bold']:
            style_parts.append(line_style)
        
        style_attr = info.get('style') # Get the style attribute
        if style_attr: # Add custom styles like "invis"
            for s in style_attr.split(','):
                style_parts.append(s.strip())

        actors_in_boundary = []
        if hasattr(threat_model, 'actors'):
            for actor_info in threat_model.actors:
                actor_boundary_obj = None
                if isinstance(actor_info, dict):
                    actor_boundary_obj = actor_info.get('boundary')

                actor_name = self._get_element_name(actor_info)
                if actor_boundary_obj == boundary_obj and actor_name:
                    actors_in_boundary.append({
                        "escaped_name": self._escape_label(actor_name),
                        "node_attrs": self._get_node_attributes(actor_info, 'actor')
                    })

        servers_in_boundary = []
        if hasattr(threat_model, 'servers'):
            for server_info in threat_model.servers:
                server_boundary_obj = None
                if isinstance(server_info, dict):
                    server_boundary_obj = server_info.get('boundary')

                server_name = self._get_element_name(server_info)
                if server_boundary_obj == boundary_obj and server_name:
                    servers_in_boundary.append({
                        "escaped_name": self._escape_label(server_name),
                        "node_attrs": self._get_node_attributes(server_info, 'server')
                    })
        
        # Recursively prepare child boundaries
        child_boundaries_data = []
        for child_node in boundary_node['children']:
            logging.info(f"DEBUG: Calling _prepare_boundary_node for child_node: {child_node['name']}")
            child_boundaries_data.append(self._prepare_boundary_node(child_node, threat_model))

        hidden_node_name = f"__hidden_node_{safe_name}"

        return {
            "safe_name": safe_name,
            "escaped_name": escaped_name,
            "is_trusted": is_trusted,
            "is_filled": is_filled,
            "color": color,
            "line_style": line_style,
            "style_parts": style_parts,
            "actors": actors_in_boundary,
            "servers": servers_in_boundary,
            "children": child_boundaries_data, # Add children here
            "hidden_node_name": hidden_node_name
        }

    def _prepare_nodes_data(self, threat_model, node_type: str) -> List[Dict]:
        """Prepares node data (actors/servers) not in boundaries for the Jinja2 template."""
        nodes_data = []
        elements = getattr(threat_model, f'{node_type}s', [])
        for element_info in elements:
            is_in_boundary = False
            if isinstance(element_info, dict):
                if element_info.get('boundary'):
                    is_in_boundary = True
            elif hasattr(element_info, 'inBoundary') and element_info.inBoundary:
                is_in_boundary = True

            if not is_in_boundary:
                el_name = self._get_element_name(element_info)
                if el_name:
                    nodes_data.append({
                        "escaped_name": self._escape_label(el_name),
                        "node_attrs": self._get_node_attributes(element_info, node_type)
                    })
        return nodes_data

    def _prepare_dataflows_data(self, threat_model, project_protocol_styles: Optional[Dict] = None) -> List[Dict]:
        dataflows_data = []
        dataflow_map = {}
        boundary_name_map = {name: info['boundary'] for name, info in threat_model.boundaries.items()}

        if hasattr(threat_model, 'dataflows'):
            for df in threat_model.dataflows:
                source_obj, dest_obj = df.source, df.sink
                source_name = self._get_element_name(source_obj)
                dest_name = self._get_element_name(dest_obj) # Initialize dest_name here

                try:
                    if not source_name or not dest_name:
                        logging.warning(f"⚠️ Skipping dataflow with missing source or destination")
                        continue

                    edge_attributes = self._get_edge_attributes_for_protocol(threat_model, getattr(df, 'protocol', None), project_protocol_styles)
                    lhead = ltail = ''

                    # Handle source being a boundary
                    if hasattr(source_obj, 'isBoundary') and source_obj.isBoundary:
                        sanitized_source_name = self._sanitize_name(source_name)
                        ltail = f'ltail=cluster_{sanitized_source_name}'
                        source_name = f'__hidden_node_{sanitized_source_name}'

                    # Handle destination being a boundary
                    if hasattr(dest_obj, 'isBoundary') and dest_obj.isBoundary:
                        sanitized_dest_name = self._sanitize_name(dest_name)
                        lhead = f'lhead=cluster_{sanitized_dest_name}'
                        dest_name = f'__hidden_node_{sanitized_dest_name}'

                    escaped_source = self._escape_label(source_name)
                    escaped_dest = self._escape_label(dest_name)
                    protocol = getattr(df, 'protocol', None)

                    label_parts = [df.name] if hasattr(df, 'name') and df.name else []
                    if protocol:
                        label_parts.append(f"Protocol: {protocol}")
                    data_info = self._extract_data_info(df)
                    if data_info:
                        label_parts.append(data_info)
                    if getattr(df, 'isEncrypted', False) or getattr(df, 'is_encrypted', False):
                        label_parts.append("🔒 Encrypted")
                    if getattr(df, 'authenticatedWith', False) or getattr(df, 'is_authenticated', False):
                        label_parts.append("🔐 Authenticated")

                    if label_parts:
                        escaped_parts = [html.escape(part) for part in label_parts]
                        label_str = "<BR/>".join(escaped_parts)
                        edge_attributes += f', label=<{label_str}>'
                        label = ""  # Set original label to empty to allow override
                    else:
                        label = "Data Flow"
                    
                    if lhead:
                        edge_attributes += f", {lhead}"
                    if ltail:
                        edge_attributes += f", {ltail}"

                    protocol_class = self._sanitize_name(protocol) if protocol else ''
                    class_attribute = f'class="protocol-{protocol_class}"' if protocol_class else ''
                    
                    # More robust source/sink IDs for edge matching
                    # We need to use the names BEFORE they are changed to __hidden_node_ for ID consistency
                    src_name_orig = self._get_element_name(df.source)
                    dst_name_orig = self._get_element_name(df.sink)
                    actual_src_id = self._sanitize_name(src_name_orig) if src_name_orig else "unnamed_src"
                    actual_dst_id = self._sanitize_name(dst_name_orig) if dst_name_orig else "unnamed_dst"
                    edge_id = f"edge_{actual_src_id}_{actual_dst_id}"
                    edge_attributes += f', id="{edge_id}"'

                    is_bidir = bool(getattr(df, "bidirectional", False))
                    key = (escaped_source, escaped_dest, protocol)
                    dataflow_map[key] = {
                        "label": label,
                        "edge_attributes": edge_attributes,
                        "class_attribute": class_attribute,
                        "is_bidir": is_bidir,
                    }
                except Exception as e:
                    logging.warning(f"⚠️ Error processing dataflow: {e}")
                    continue

        processed = set()
        for (src, dst, proto), info in dataflow_map.items():
            direction = ""
            if info.get("is_bidir"):
                # Single flow declared bidirectional=True: render as double-headed arrow
                label = f"{info['label']}\n↔️ Bidirectional"
                direction = "dir=\"both\", "
                processed.add((src, dst, proto))
                processed.add((dst, src, proto))  # prevent reverse flow from duplicating
            elif ((dst, src, proto) in dataflow_map) and ((dst, src, proto) not in processed):
                # Two explicit flows A→B and B→A with same protocol: merge into one arrow
                label = f"{info['label']}\n↔️ Bidirectional"
                direction = "dir=\"both\", "
                processed.add((src, dst, proto))
                processed.add((dst, src, proto))
            elif (src, dst, proto) not in processed:
                label = info["label"]
                processed.add((src, dst, proto))
            else:
                continue

            dataflows_data.append({
                "escaped_source": src,
                "escaped_dest": dst,
                "label": label,
                "edge_attributes": info["edge_attributes"],
                "class_attribute": info["class_attribute"],
                "direction": direction
            })
        return dataflows_data


    def _get_used_protocols(self, threat_model) -> set:
        """Extracts all unique protocols used in the dataflows of a given model."""
        used_protocols = set()
        if hasattr(threat_model, 'dataflows'):
            for df in threat_model.dataflows:
                protocol = getattr(df, 'protocol', None)
                if protocol:
                    used_protocols.add(protocol)
        return used_protocols

    def _generate_legend_html(self, threat_model, project_protocols=None, project_protocol_styles=None, show_severity_section: bool = True) -> str:
        """
        Generates HTML legend content.
        Uses project-wide protocol data if provided, otherwise falls back to the current model.
        Pass show_severity_section=False in editor/preview context where threats have not been generated yet.
        """
        legend_items = []

        # Node types legend (remains the same)
        legend_node_types = dict(self._LEGEND_NODE_COLORS)

        if hasattr(threat_model, 'actors'):
            for actor in threat_model.actors:
                color = actor.get('color') or '#FFFF99'
                if 'Actor' not in legend_node_types: # This check is now redundant if default_types are always added
                    legend_node_types['Actor'] = ('👤 Actor', color)
        if hasattr(threat_model, 'servers'):
            server_types_seen = set()
            for server in threat_model.servers:
                server_type = server.get('type') # Get the type attribute
                color = server.get('color')
                type_key, display_name = None, None

                if server_type == 'firewall' and 'Firewall' not in server_types_seen:
                    type_key, display_name, color = 'Firewall', '🔥 Firewall', color or '#FF6B6B'
                elif server_type == 'database' and 'Database' not in server_types_seen:
                    type_key, display_name, color = 'Database', '🗄️ Database', color or '#ADD8D6'
                elif server_type == 'router' and 'Router' not in server_types_seen: # New type
                    type_key, display_name, color = 'Router', '🌐 Router', color or '#FFD700'
                elif server_type == 'switch' and 'Switch' not in server_types_seen: # New type
                    type_key, display_name, color = 'Switch', '🔀 Switch', color or 'orange'
                elif server_type == 'web_server' and 'Web Server' not in server_types_seen: # New type
                    type_key, display_name, color = 'Web Server', '🌐 Web Server', color or 'lightgreen'
                elif server_type == 'api_gateway' and 'API Gateway' not in server_types_seen: # New type
                    type_key, display_name, color = 'API Gateway', '🔌 API Gateway', color or 'lightyellow'
                elif 'Server' not in server_types_seen: # Generic server fallback
                    type_key, display_name, color = 'Server', '🖥️ Server', color or '#90EE90'
                
                if type_key and type_key not in legend_node_types:
                    legend_node_types[type_key] = (display_name, color)
                    server_types_seen.add(type_key)
        for _, (label, color) in legend_node_types.items():
            safe_color = self._safe_css_value(color, '#888888')
            legend_items.append(f'''<div style="display: flex; align-items: center; margin-bottom: 3px;"><div style="width: 12px; height: 8px; background-color: {safe_color}; border: 1px solid #999; margin-right: 8px; border-radius: 2px;"></div><span style="font-size: 9px;">{label}</span></div>''')

        # B1: Boundary trust convention legend (green solid = trusted, red dashed = untrusted)
        boundary_types = [
            ("🔒 Trusted Zone",   "#2e7d32", "2px solid"),
            ("⚠ Untrusted Zone",  "#c62828", "2px dashed"),
        ]
        for label, color, border_style in boundary_types:
            legend_items.append(f'''<div style="display: flex; align-items: center; margin-bottom: 3px;"><div style="width: 20px; height: 15px; border: {border_style} {color}; margin-right: 8px; border-radius: 2px;"></div><span style="font-size: 11px;">{label}</span></div>''')

        # Threats section: threat-badge layer toggle, per-severity filters and the B2
        # heat-map button (omitted in editor/preview — threats not yet generated). The
        # template hides it entirely when the model has no threat data.
        if show_severity_section:
            legend_items.append('<div id="severity-legend-section" style="margin-top: 5px; border-top: 1px solid #eee; padding-top: 5px;">')
            legend_items.append('<div style="margin-bottom: 3px; font-weight: bold; font-size: 10px;">Threats:</div>')
            legend_items.append(
                '<label id="threat-layer-toggle-row" style="display:flex;align-items:center;gap:6px;margin-bottom:4px;font-size:10px;cursor:pointer;">'
                '<input type="checkbox" id="threat-layer-toggle" checked onchange="setThreatLayerVisible(this.checked)" style="margin:0;">'
                'Show threat badges</label>'
            )
            severity_levels = [
                ("CRITICAL", "Critical", "#dc2626"),
                ("HIGH",     "High",     "#ea580c"),
                ("MEDIUM",   "Medium",   "#d97706"),
                ("LOW",      "Low",      "#16a34a"),
            ]
            for sev_key, sev_label, sev_color in severity_levels:
                legend_items.append(
                    f'<div class="legend-item threat-sev-filter" data-severity="{sev_key}" '
                    f'title="Click to show/hide {sev_label.lower()} threats" '
                    f'style="display:flex;align-items:center;margin-bottom:3px;">'
                    f'<div style="width:12px;height:12px;border-radius:50%;background:{sev_color};margin-right:8px;"></div>'
                    f'<span style="font-size:10px;flex:1;">{sev_label}</span>'
                    f'<span class="threat-sev-count" data-severity="{sev_key}" style="font-size:10px;color:#666;margin-left:6px;"></span></div>'
                )
            # STRIDE filter: one letter chip per category. A click isolates that
            # category (click it again to show all); Shift/Ctrl-click combines several.
            legend_items.append(
                '<div id="threat-stride-row" style="margin:5px 0 2px;">'
                '<div style="font-size:9px;color:#666;margin-bottom:3px;">STRIDE (click to isolate)</div>'
                '<div style="display:flex;gap:3px;">'
            )
            for stride_name in STRIDE_ORDER:
                legend_items.append(
                    f'<button type="button" class="threat-stride-filter" data-stride="{stride_name}" '
                    f'title="{stride_name}" aria-pressed="false">{stride_name[0]}</button>'
                )
            legend_items.append('</div></div>')
            legend_items.append(
                '<div style="margin-top:4px;">'
                '<button id="severity-overlay-btn" onclick="toggleSeverityOverlay()" '
                'style="font-size:10px;padding:2px 7px;border:1px solid #aaa;border-radius:3px;cursor:pointer;background:#f5f5f5;">'
                '⬤ Show Heat Map</button></div>'
            )
            legend_items.append('</div>')

        # Determine which protocol data to use
        protocol_styles_to_use = project_protocol_styles if project_protocol_styles is not None else self._get_protocol_styles_from_model(threat_model)
        used_protocols_to_use = project_protocols if project_protocols is not None else self._get_used_protocols(threat_model)

        # Protocol colors legend
        if protocol_styles_to_use:
            legend_items.append('<div style="margin-top: 5px; margin-bottom: 3px; font-weight: bold; font-size: 10px;">Protocoles:</div>')
            for protocol, style in sorted(protocol_styles_to_use.items()):
                if protocol in used_protocols_to_use:
                    color = self._safe_css_value(style.get('color', '#000000'), '#000000')
                    line_style = self._safe_css_value(style.get('line_style', 'solid'), 'solid')
                    border_style = f"2px {line_style} {color}"
                    sanitized_protocol = self._sanitize_name(protocol)
                    legend_items.append(f'''<div class="legend-item" data-protocol="{sanitized_protocol}" style="display: flex; align-items: center; margin-bottom: 3px;"><div style="width: 20px; height: 0; border-top: {border_style}; margin-right: 8px;"></div><span style="font-size: 11px;">{html.escape(protocol)}</span></div>''')
        
        return ''.join(legend_items)
   
    def _generate_html_with_legend(self, svg_path: Path, html_output_path: Path, threat_model, graph_metadata: Optional[dict] = None, severity_map: Optional[dict] = None, report_url: str = "", threat_layer: Optional[dict] = None) -> Optional[Path]:
        """Generates HTML file with SVG and positioned legend.

        ``threat_layer`` (see threat_layer.build_threat_layer) drives the threat badges;
        when None it is built from the model's threats, if any were generated.
        """
        try:
            with open(svg_path, 'r', encoding='utf-8') as f:
                svg_content = f.read()
            legend_html = self._generate_legend_html(threat_model)
            if threat_layer is None:
                threat_layer = build_threat_layer(threat_model)
            html_content = self._create_complete_html(svg_content, legend_html, threat_model, graph_metadata, severity_map, report_url, threat_layer=threat_layer)
            with open(html_output_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            return html_output_path
        except Exception as e:
            logging.error(f"❌ Error generating HTML with legend: {e}")
            return None

    def _create_complete_html(self, svg_content: str, legend_html: str, threat_model, graph_metadata: Optional[dict] = None, severity_map: Optional[dict] = None, report_url: str = "", threat_layer: Optional[dict] = None) -> str:
        """Creates the complete HTML document with SVG and legend."""
        template = self.template_env.get_template("diagram_template.html")
        model_name = threat_model.name if hasattr(threat_model, 'name') else 'Threat Model'
        return template.render(
            title=f"Threat Diagram - {model_name}",
            svg_content=svg_content,
            legend_html=legend_html,
            graph_metadata_json=json.dumps(graph_metadata) if graph_metadata else "{}",
            severity_map_json=json.dumps(severity_map or {}),
            threat_layer_json=json.dumps(threat_layer or {}),
            svg_pan_zoom_js=svg_pan_zoom_js(),
            report_url=report_url,
        )

    def _get_protocol_styles_from_model(self, threat_model) -> Dict[str, Dict]:
        """
        Extracts defined protocol styles from the threat model.
        """
        try:
            if hasattr(threat_model, 'get_all_protocol_styles'):
                return threat_model.get_all_protocol_styles()
            if hasattr(threat_model, 'protocol_styles'):
                return threat_model.protocol_styles
        except Exception as e:
            logging.warning(f"⚠️ Error extracting protocol styles: {e}")
        
        return {}

    def generate_custom_svg_export(self, dot_code: str, output_file: str) -> Optional[str]:
        """
        Generates SVG using custom SVG generator for export purposes.
        This is a wrapper for generate_diagram_from_dot for backward compatibility.
        """
        return self.generate_diagram_from_dot(dot_code, output_file, "svg")
 
    def check_graphviz_installation(self) -> bool:
        """Checks if Graphviz is installed"""
        try:
            result = subprocess.run([self.dot_executable, "-V"],
                                  capture_output=True, text=True, check=True,
                                  env=minimal_subprocess_env())
            return result.returncode == 0
        except FileNotFoundError:
            return False
        except subprocess.CalledProcessError as e:
            
            return False

    def get_installation_instructions(self) -> str:
        """Returns Graphviz installation instructions"""
        return """
🔧 Graphviz Installation:

Graphviz 'dot' command not found. Please install Graphviz to generate diagrams.

Windows:
- Download from https://graphviz.org/download/ and, in the installer, choose
  "Add Graphviz to the system PATH" (it is off by default)
- Or use Chocolatey: choco install graphviz

macOS:
- Use Homebrew: brew install graphviz
- Or MacPorts: sudo port install graphviz

Linux (Ubuntu/Debian):
- sudo apt-get install graphviz

Linux (CentOS/RHEL):
- sudo yum install graphviz
- or sudo dnf install graphviz

After installation, restart your terminal or IDE.
"""

