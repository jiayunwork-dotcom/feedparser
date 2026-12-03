"""Compatibility module name for :mod:`feedparser.linkview`.

The public API is available as ``feedparser.prepare_link_view`` and
``feedparser.LinkView``; this module simply re-exports the implementation
for callers that import it by the ``link_view`` module name.
"""

from .linkview import LinkView, prepare_link_view

__all__ = ['LinkView', 'prepare_link_view']
