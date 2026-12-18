"""Параметры сборки HTML-справки Sphinx."""

import sys
from pathlib import Path

# Sphinx импортирует модули из корня проекта и читает их docstrings.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

project = "Анализатор сети"
language = "ru"
extensions = ["sphinx.ext.autodoc", "sphinx.ext.napoleon"]
autoclass_content = "both"
autodoc_typehints = "description"
autodoc_default_options = {
    "members": True,
    "private-members": True,
    "undoc-members": True,
    "member-order": "bysource",
}
napoleon_use_ivar = True
html_theme = "alabaster"
html_show_sourcelink = False
html_copy_source = False
