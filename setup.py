"""Build script for TraceFed-LAN (tracefed-lan).

Licence: MIT, Copyright (c) 2026 Nour Ali Eid ALHomaidat (see LICENSE).
Authors: Nour Ali Eid ALHomaidat, Bilal Alqudah.

All package metadata (name, version, licence, authors, dependencies, optional extras and the
command-line tools) is declared once, in pyproject.toml, as recommended by PEP 621; setuptools reads it
from there. This file is kept so that tools and workflows that still call setup.py keep working.

Install:
    pip install .               # the library and its command-line tools
    pip install -e ".[all]"     # editable, with the replay, Flower, notebook and test extras
Build a wheel and a source archive:
    python -m pip install build && python -m build
"""
from setuptools import setup

if __name__ == "__main__":
    setup()
