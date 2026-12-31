"""Unified audit planning, specialist coordination and report consolidation."""

from pathlib import Path

PLUGIN_ID = "flint-audit"
VERSION = "0.1.0"
SCHEMA_VERSION = "1.0"
PACKAGE = Path(__file__).resolve().parents[2]
BUNDLE = PACKAGE / "bundled"
