"""
Plugin loader and registry for OSINT Toolkit.
Discovers tools located in plugins/, loads manifest.yaml and adapter.py.
"""

import importlib.util
from pathlib import Path
from typing import Any, Optional
import yaml
from app.core.schema import ToolManifest

BASE_DIR = Path(__file__).resolve().parent.parent.parent
PLUGINS_DIR = BASE_DIR / "plugins"


class Plugin:
    def __init__(self, manifest: ToolManifest, adapter_instance: Any, directory: Path):
        self.manifest = manifest
        self.adapter = adapter_instance
        self.directory = directory

    def build_command(self, user_input: str) -> list[str]:
        if hasattr(self.adapter, "build_command"):
            return self.adapter.build_command(user_input)
        # Default substitution from manifest
        return [arg.replace("{input}", user_input) for arg in self.manifest.command]

    def parse_output(self, raw: str) -> list[dict]:
        if hasattr(self.adapter, "parse_output"):
            return self.adapter.parse_output(raw)
        return []


_REGISTERED_PLUGINS: dict[str, Plugin] = {}


def load_plugin_from_directory(plugin_dir: Path) -> Optional[Plugin]:
    """Loads a single plugin from its directory."""
    manifest_file = plugin_dir / "manifest.yaml"
    adapter_file = plugin_dir / "adapter.py"

    if not manifest_file.exists():
        return None

    try:
        with open(manifest_file, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        manifest = ToolManifest(**data)
    except Exception as e:
        print(f"Error parsing manifest in {plugin_dir}: {e}")
        return None

    adapter_instance = None
    if adapter_file.exists():
        try:
            spec = importlib.util.spec_from_file_location(
                f"plugin_{manifest.id}", adapter_file
            )
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                adapter_cls = getattr(module, "Adapter", None)
                if adapter_cls:
                    adapter_instance = adapter_cls()
        except Exception as e:
            print(f"Error loading adapter for {manifest.id}: {e}")

    return Plugin(manifest, adapter_instance, plugin_dir)


def discover_plugins() -> dict[str, Plugin]:
    """Discovers all plugins in plugins/ directory, excluding _template."""
    global _REGISTERED_PLUGINS
    _REGISTERED_PLUGINS.clear()

    if not PLUGINS_DIR.exists():
        return _REGISTERED_PLUGINS

    for item in PLUGINS_DIR.iterdir():
        if item.is_dir() and not item.name.startswith("_") and not item.name.startswith("."):
            plugin = load_plugin_from_directory(item)
            if plugin:
                _REGISTERED_PLUGINS[plugin.manifest.id] = plugin

    return _REGISTERED_PLUGINS


def get_plugin(tool_id: str) -> Optional[Plugin]:
    """Retrieve a registered plugin by id."""
    if not _REGISTERED_PLUGINS:
        discover_plugins()
    return _REGISTERED_PLUGINS.get(tool_id)


def list_plugins() -> list[ToolManifest]:
    """Returns a list of all loaded plugin manifests."""
    if not _REGISTERED_PLUGINS:
        discover_plugins()
    return [p.manifest for p in _REGISTERED_PLUGINS.values()]
