.. _atom-withdrawals:

Atom Withdrawals and Advisory Stores
====================================

Slow mirrors must not restore advisories that were withdrawn upstream.
:program:`Universal Feed Parser` can parse Atom 1.0 feeds that announce
withdrawals with `Atom Tombstones
<https://www.rfc-editor.org/rfc/rfc6721>`_ ``deleted-entry`` elements,
and can durably record which advisories are active and which were
withdrawn.


Parsing withdrawals
-------------------

Pass ``atom_withdrawals=True`` to :func:`feedparser.parse`. The input
must be Atom 1.0 document bytes or an HTTP(S) URL; redirects are
refused (never followed) and only ``200`` responses are parsed. The
result's ``entries`` keep the usual fields of the feed's direct
entries, and a new ``withdrawals`` list contains one
``{"ref": id, "when": timestamp}`` dictionary per direct
``deleted-entry`` element, in document order::

    >>> import feedparser
    >>> d = feedparser.parse(data, atom_withdrawals=True)
    >>> [entry['id'] for entry in d.entries]
    ['urn:example:adv-1', 'urn:example:adv-3']
    >>> d.withdrawals
    [{'ref': 'urn:example:adv-2', 'when': '2026-01-02T03:04:05Z'}]

Entry ``id``/``updated`` values come from the entry's direct Atom
children; withdrawals come from the ``ref``/``when`` attributes of
``deleted-entry`` elements in the
``http://purl.org/atompub/tombstones/1.0`` namespace. Ids are stripped
of surrounding whitespace and compared case-sensitively.

Parsing is strict. :exc:`ValueError` is raised when:

* a required field is missing, duplicated, or empty (entry ``id`` and
  ``updated``; ``deleted-entry`` ``ref`` and ``when``),
* a timestamp is not valid UTC ``YYYY-MM-DDTHH:MM:SSZ``,
* the XML is not a well-formed Atom 1.0 feed,
* the input is not Atom 1.0 bytes or an HTTP(S) URL, or
* the server responds with anything but ``200`` — except ``304`` to a
  conditional request, which returns two empty lists::

    >>> d = feedparser.parse(url, etag='"advisory-v1"', atom_withdrawals=True)
    >>> d.status
    304
    >>> d.entries, d.withdrawals
    ([], [])


Storing advisory decisions
--------------------------

:class:`feedparser.AdvisoryStore` persists, per subscription, the
latest decision for every advisory id — an entry body or a withdrawal
timestamp — plus the ETag of each committed ``200`` response, keyed by
subscription and request URL::

    >>> store = feedparser.AdvisoryStore('/var/lib/mirror/advisories.json')
    >>> store.apply('https://example.org/advisories.atom',
    ...             'https://example.org/advisories.atom')
    >>> snapshot = store.snapshot('https://example.org/advisories.atom')
    >>> sorted(snapshot['active'])
    ['urn:example:adv-1', 'urn:example:adv-3']
    >>> snapshot['withdrawn']
    {'urn:example:adv-2': '2026-01-02T03:04:05Z'}

``store.apply(source, data)`` returns ``None``. *source* must be a
non-empty string and *data* must be document bytes or an HTTP(S) URL,
otherwise :exc:`ValueError` is raised. When *data* is a URL, the ETag
saved from the previous committed ``200`` response for that
subscription and URL is sent as ``If-None-Match``; a ``304`` response
changes nothing, and a committed ``200`` response replaces the saved
ETag (or clears it when the response has none).

Decisions merge per id:

* the decision with the later timestamp wins;
* in the same second a withdrawal beats an entry;
* a tie between entries keeps the first committer;
* within one document, records apply in order of appearance;
* unknown ids can be withdrawn, and only a strictly later entry can
  restore such an id;
* ids not mentioned in a document keep their committed decision.

Entry bodies, withdrawals, and ETags commit together: an invalid
document changes nothing, reopening the store never exposes a partial
update, and concurrent replays of older documents cannot overwrite
newer decisions. ``store.snapshot(source)`` returns a consistent
``{"active": {id: entry}, "withdrawn": {id: when}}`` view; unknown
subscriptions return two empty dicts.
