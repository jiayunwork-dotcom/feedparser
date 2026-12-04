.. _capture:

Forensic Capture and Offline Replay
====================================

When security advisories are collected from RSS/Atom feeds, the exact
response that was received has to remain re-parseable during later
review — including responses compressed with more than one
``Content-Encoding`` layer. Feedparser's forensic capture mode archives
the raw accepted response and replays it later without network access.

Capturing a response
-------------------

Pass a local filesystem path as ``capture`` to :func:`feedparser.parse`
together with an HTTP(S) URL::

    >>> import feedparser
    >>> result = feedparser.parse(
    ...     'https://advisories.example.org/feed.xml',
    ...     capture='/var/lib/feedparser/captures/adv-2026-12-04.json',
    ... )
    >>> result.entries[0].title
    'Example security advisory'
    >>> result.href
    'https://advisories.example.org/feed.xml'
    >>> result.wire_sha256
    '9f2c...'  # SHA-256 of the body exactly as received
    >>> result.decoded_sha256
    '3a71...'  # SHA-256 of the body after all encoding layers

The call follows redirects and accepts **only the final response with
status ``200``**. The archive is a self-contained JSON document written
atomically (a unique temporary file in the same directory followed by
``os.replace``) and contains:

* the final URL after redirects (``final_url``);
* every original response header as an ordered list of
  ``[name, value]`` pairs, preserving header casing, order, and repeated
  header lines;
* the **undecoded wire body** as base64 (the bytes received before any
  ``Content-Encoding`` layer is removed);
* the lowercase hexadecimal SHA-256 of the wire body.

The returned result is parsed from the bytes received by this process,
never re-read from the archive path, so two processes collecting the
same path concurrently each receive a result and digests for their own
response. A reader of the path always observes one complete,
successfully written archive.

Replaying an archive
--------------------

Use :func:`feedparser.parse_capture` to re-parse an archive offline::

    >>> replay = feedparser.parse_capture(
    ...     '/var/lib/feedparser/captures/adv-2026-12-04.json'
    ... )
    >>> replay.entries[0].title
    'Example security advisory'
    >>> replay.wire_sha256 == result.wire_sha256
    True
    >>> replay.decoded_sha256 == result.decoded_sha256
    True

No network request is made. Replay uses the archived final URL as the
base URI together with the archived ``Content-Location`` and
``Content-Type`` headers, so character-encoding detection and relative
URI resolution match the original collection. Reading the same archive
 repeatedly yields identical results.

Content-Encoding layers
-----------------------

All ``Content-Encoding`` header lines are visited in received order, and
each line is split on commas; the resulting tokens form one ordered
coding table. Coding names are stripped of surrounding whitespace and
compared case-insensitively. Layers are peeled **from the back of the
table toward the front** (the reverse of the order in which the codings
were applied)::

    Content-Encoding: gzip, deflate

means the wire body is ``deflate(gzip(document))`` and is decoded by
first inflating the outer ``deflate`` layer and then gunzipping the
inner ``gzip`` layer. The same table is produced by two separate header
lines (``Content-Encoding: gzip`` and ``Content-Encoding: deflate``).

The supported codings are ``gzip`` and ``deflate``. A ``deflate`` layer
may be either a zlib-wrapped stream (RFC 1950) or a bare raw deflate
stream (RFC 1951); a recognizable zlib header selects the wrapped
decoder and a stream without that header is decoded as raw deflate.
When no ``Content-Encoding`` header is present the body is read
unchanged.

Limits and errors
-----------------

The received wire body and the output of every decompressed layer are
each capped at **16 MiB** (``16 * 1024 * 1024`` bytes). Exactly the
limit is accepted; crossing it raises as soon as the cap is reached
while streaming through the decompressor, without decompressing the
whole layer first.

Collection and replay raise :exc:`ValueError` for:

* a final status other than ``200`` (including a redirect chain ending
  in an error status);
* a response body read interrupted mid-transfer or an empty body;
* an empty coding token (for example ``gzip,``, ``,gzip``,
  ``gzip,,deflate``, or a blank ``Content-Encoding`` value);
* an unsupported/unknown coding (such as ``br`` or ``identity``);
* more than four ``Content-Encoding`` layers;
* an incomplete or corrupt gzip/deflate stream, or a layer whose output
  exceeds 16 MiB;
* a document that parses with bozo errors;
* an archive whose JSON, structure, headers, URL, or body is incomplete
  or corrupt, or whose stored wire checksum does not match.

Local filesystem failures (for example the capture directory does not
exist, permission denied, or the archive path is a directory) propagate
as :exc:`OSError`. A failed collection never replaces an existing
archive at ``capture``: the previous complete archive remains readable
through :func:`feedparser.parse_capture`.

When ``capture`` is omitted, ``feedparser.parse`` behaves exactly as
before — the historical HTTP fetch and single-pass decompression path
is unchanged.

Programmatic API
----------------

.. autofunction:: feedparser.parse_capture

The capture-aware ``parse`` keyword is documented with
:func:`feedparser.parse`. The low-level helpers in
:mod:`feedparser.capture` (``decode_content``, ``parse_coding_table``,
``collect_capture``) are available for custom pipelines but are not
part of the stable public surface.
