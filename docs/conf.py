"""Sphinx configuration for the keyprism documentation."""

from __future__ import annotations

project = "keyprism"
copyright = "2026, keyprism contributors"
release = "0.1.0"

extensions = ["sphinx.ext.autodoc", "sphinx.ext.napoleon"]
autodoc_typehints = "description"
nitpicky = True
nitpick_ignore = [("py:class", "pathlib.Path")]
exclude_patterns = ["_build"]
html_theme = "alabaster"
