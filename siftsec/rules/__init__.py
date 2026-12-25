# SPDX-License-Identifier: Apache-2.0
import siftsec.rules as _rules_pkg
from siftsec.rules.registry import registry

# Dynamically discover all built-in rule modules in siftsec/rules.
registry.discover_package(_rules_pkg)

# NOTE: external entry-point plugins are intentionally NOT discovered here.
# Importing this package happens before CLI parsing, so eager discovery would
# make ``--no-plugins`` (and SIFTSEC_NO_PLUGINS) impossible to honour. Plugin
# discovery is deferred to ``registry.ensure_entry_points_discovered()``, which
# runs lazily on first ``get_rules()``/``get_rule()`` use after the CLI has had
# a chance to disable plugins.
