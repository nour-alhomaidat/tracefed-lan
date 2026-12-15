"""TraceFed-LAN: retrospective, peer-observed contact tracing for proactive and reversible worm
containment in local area networks.

The package is called ``trustfed`` for historical reasons; exposure tracing lives in
``trustfed.exposure`` and the deterministic round every leader computes in ``trustfed.committee``.
See the documentation in ``docs/`` and the paper for the design.
"""
from ._version import __version__

__all__ = ["__version__"]
