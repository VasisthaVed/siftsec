# SPDX-License-Identifier: Apache-2.0
import importlib
import logging
import os
import pkgutil
from collections.abc import Iterable
from importlib.metadata import entry_points
from types import ModuleType

from siftsec.rules.base import BaseRule

logger = logging.getLogger("siftsec.rules.registry")

#: Environment variable that disables entry-point plugin discovery before import.
NO_PLUGINS_ENV_VAR = "SIFTSEC_NO_PLUGINS"

_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


def plugins_disabled_by_env() -> bool:
    """Return True when ``SIFTSEC_NO_PLUGINS`` disables plugin discovery."""
    return os.environ.get(NO_PLUGINS_ENV_VAR, "").strip().lower() in _TRUTHY_ENV_VALUES


class RuleRegistry:
    """Registry that dynamically discovers and manages SIFTSEC detection rules.

    Entry-point (external plugin) discovery is deferred: importing
    ``siftsec.rules`` only discovers built-in rule modules. Plugins are loaded
    lazily on first use (``get_rules`` / ``ensure_entry_points_discovered``),
    unless disabled via ``set_plugins_enabled(False)`` / ``disable_plugins()``
    (wired to the CLI ``--no-plugins`` flag after CLI parsing) or the
    ``SIFTSEC_NO_PLUGINS`` environment variable.
    """

    def __init__(self) -> None:
        self._rules: dict[str, BaseRule] = {}
        #: Master gate for entry-point discovery. Assigning ``False`` directly is
        #: honoured by ``ensure_entry_points_discovered`` (which also prunes any
        #: already-loaded plugin rules); prefer ``set_plugins_enabled``.
        self.plugins_enabled: bool = True
        self._entry_points_discovered: bool = False
        self._plugin_rule_ids: set[str] = set()

    # -- plugin gate -------------------------------------------------------

    def _plugins_allowed(self) -> bool:
        return self.plugins_enabled and not plugins_disabled_by_env()

    def set_plugins_enabled(self, enabled: bool) -> None:
        """Enable or disable entry-point plugin discovery for this registry."""
        self.plugins_enabled = enabled
        if not enabled:
            self._prune_plugin_rules()
            self._entry_points_discovered = False

    def disable_plugins(self) -> None:
        """Disable entry-point discovery and drop any already-loaded plugin rules."""
        self.set_plugins_enabled(False)

    def enable_plugins(self) -> None:
        """Re-enable entry-point discovery (loaded lazily on next use)."""
        self.plugins_enabled = True

    def _prune_plugin_rules(self) -> None:
        for rule_id in self._plugin_rule_ids:
            self._rules.pop(rule_id, None)
        self._plugin_rule_ids.clear()

    def ensure_entry_points_discovered(self, group: str = "siftsec.rules") -> None:
        """Load entry-point plugins once, unless plugins are disabled.

        Idempotent and re-entrancy safe: the discovered flag is set before any
        plugin ``load()`` runs, so a plugin calling ``get_rules`` cannot recurse.
        """
        if not self._plugins_allowed():
            self._prune_plugin_rules()
            self._entry_points_discovered = False
            return
        if self._entry_points_discovered:
            return
        self._entry_points_discovered = True
        for ep in entry_points(group=group):
            try:
                loaded = ep.load()
            except Exception:  # noqa: BLE001 - one broken plugin must not wedge the registry
                logger.warning("Failed to load rule plugin %r; skipping", ep.name, exc_info=True)
                continue
            if isinstance(loaded, BaseRule):
                self.register(loaded)
                self._plugin_rule_ids.add(loaded.rule_id)
            else:
                logger.warning(
                    "Rule plugin %r did not resolve to a BaseRule instance; skipping", ep.name
                )

    # -- registration / discovery ------------------------------------------

    def register(self, rule: BaseRule) -> None:
        self._rules[rule.rule_id] = rule

    def discover_package(self, package: ModuleType, exclude: set[str] | None = None) -> None:
        """Auto-discover and import all rule modules recursively within a package."""
        skip = exclude or {"base", "registry", "remediation"}
        prefix = f"{package.__name__}."
        for _, module_name, is_pkg in pkgutil.walk_packages(package.__path__, prefix):
            short_name = module_name.rsplit(".", maxsplit=1)[-1]
            if is_pkg or short_name in skip or short_name.startswith("_"):
                continue
            importlib.import_module(module_name)

    def discover_entry_points(self, group: str = "siftsec.rules") -> None:
        """Load external third-party rule plugins via Python entry points.

        Deferred/idempotent: no-op while plugins are disabled, and only the
        first enabled call actually loads entry points.
        """
        self.ensure_entry_points_discovered(group)

    def get_rules(self, services: Iterable[str] | None = None) -> list[BaseRule]:
        self.ensure_entry_points_discovered()
        if not services:
            return list(self._rules.values())
        norm_services = {s.lower() for s in services}
        return [r for r in self._rules.values() if r.service.lower() in norm_services]

    def get_rule(self, rule_id: str) -> BaseRule | None:
        self.ensure_entry_points_discovered()
        return self._rules.get(rule_id)


registry = RuleRegistry()
