.. _link-view:

Trust-Aware Link Views
======================

A reader that already has a subscription open must follow the user's
changes to site trust without downloading or parsing the feed again.
:func:`feedparser.prepare_link_view` parses Atom or RSS XML bytes exactly
once with the standard parser (including its strict-to-loose fallback)
and returns a :class:`feedparser.LinkView` that applies an allowlist of
HTTP(S) origins to every link and anchor.

Usage
-----

``base`` is the initial absolute address of the subscription. ``origins``
lists the allowed HTTP(S) origins; each item is an
``"scheme://host[:port]"`` string or a ``(scheme, host[, port])`` tuple.
Hosts are compared case-insensitively and the default ports are ``80`` for
``http`` and ``443`` for ``https``. The initial ``base`` origin must be
allowed, and invalid arguments raise :class:`ValueError`::

    >>> import feedparser
    >>> view = feedparser.prepare_link_view(
    ...     xml_bytes,
    ...     base="https://reader.example.org/feeds/news.xml",
    ...     origins=["https://reader.example.org", "https://example.com:8443"],
    ... )
    >>> snapshot = view.snapshot()
    >>> snapshot["feed"]["link"]
    'https://reader.example.org/stories/1'
    >>> [link["href"] for link in snapshot["entries"][0]["links"]]
    ['https://reader.example.org/stories/1',
     'https://example.com:8443/related']

``snapshot()`` returns a fresh, independent dictionary with ``feed`` and
``entries`` keys. Within one snapshot the filtered ``links`` list, the
preferred ``link``, and every rewritten anchor come from the same version
of the origin configuration. Returned snapshots never change when trust
settings move.

The link rules are:

* ``links`` keeps the allowed link entries in their original document
  order.
* ``link`` is the **last** allowed HTML/XHTML ``alternate`` link; an RSS
  text ``<link>`` counts as one.
* If no such alternate survives, an allowed RSS permalink ``<guid>`` is
  used as ``link``. The GUID always remains the entry's ``id``.
* Otherwise ``link`` is omitted.

An address is usable only when it has a host, carries no user
information, uses HTTP or HTTPS, and its origin is allowed. Relative
addresses resolve against the inherited trusted base (the ``base``
argument), refined by ``xml:base`` branches using the same address rules:
a failed ``xml:base`` leaves that branch without a base, an allowed
absolute ``xml:base`` restores a base for its subtree, and sibling
branches are unaffected. HTML ``<base>`` elements inside content do not
participate.

Anchors in titles, summaries, and HTML/XHTML content are rewritten per
their branch base. Allowed addresses are rendered as absolute URLs; a
rejected anchor keeps its text and the usual feedparser cleaning but
loses only its ``href`` attribute::

    >>> view.snapshot()["entries"][0]["summary"]
    'Read <a href="https://trusted.example.org/article">the article</a> '
    'and <a>the untrusted mirror</a>.'

Updating trust
--------------

Use :meth:`feedparser.LinkView.set_origin` to allow or revoke one origin
at any time. It returns ``None``; invalid origins or a non-boolean
``allowed`` argument raise :class:`ValueError` and leave the current
configuration unchanged. Concurrent updates for different origins all
take effect because the origin set is updated under a lock::

    >>> view.set_origin("https://untrusted.example.org", allowed=False)
    >>> view.snapshot()["entries"][0]["link"]
    'https://reader.example.org/stories/1'
    >>> view.set_origin("https://untrusted.example.org", allowed=True)
    >>> view.snapshot()["entries"][0]["link"]
    'https://untrusted.example.org/story/9'

Neither ``snapshot()`` nor ``set_origin()`` re-reads or re-parses the XML:
the parsed model is retained for the lifetime of the view, and
re-allowing an origin restores the corresponding links and anchor hrefs
from that cached model. Previously returned snapshots stay exactly as
they were.

The ordinary :func:`feedparser.parse` API is unchanged.
