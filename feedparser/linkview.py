# Trust-aware link views for already-open feed subscriptions.
# Copyright 2010-2025 Kurt McKee <contactme@kurtmckee.org>
# Copyright 2002-2008 Mark Pilgrim
# All rights reserved.
#
# This file is a part of feedparser.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
# * Redistributions of source code must retain the above copyright notice,
#   this list of conditions and the following disclaimer.
# * Redistributions in binary form must reproduce the above copyright notice,
#   this list of conditions and the following disclaimer in the documentation
#   and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS 'AS IS'
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""Trust-aware link views for Atom and RSS documents.

A reader that already has a subscription open must be able to follow
changes to the user's site-trust settings without downloading or parsing
the feed again. :func:`prepare_link_view` parses Atom or RSS XML bytes
exactly once with the standard feedparser machinery and returns a
:class:`LinkView`.

The view applies an allowlist of HTTP(S) origins to every link it exposes:

* ``links`` keeps the allowed link entries in their original document order.
* The preferred ``link`` is the last allowed HTML/XHTML ``alternate`` link
  (an RSS text ``<link>`` counts). When there is none, an allowed RSS
  permalink ``<guid>`` is used; the ``id``/GUID itself is always retained.
* Anchors in titles, summaries, and HTML/XHTML content are processed
  against their inherited ``xml:base`` branch base. Allowed addresses are
  rendered as absolute URLs; rejected anchors lose only their ``href``
  attribute while the text and feedparser's usual cleaning are untouched.

:meth:`LinkView.set_origin` allows or revokes one origin and atomically
publishes a new immutable origin configuration. Every
:meth:`LinkView.snapshot` is rendered from one consistent configuration
and returns independent deep copies, so returned snapshots never change
when the trust settings move on.
"""

import copy
import html as _html
import io
import re
import threading
import urllib.parse
import xml.sax

from .api import parse as _parse

#: Default ports used when an origin item omits its port.
DEFAULT_PORTS = {'http': 80, 'https': 443}

_HTTP_SCHEMES = frozenset(DEFAULT_PORTS)

#: Matches an HTML/XHTML anchor start tag in feedparser-cleaned markup.
#: feedparser re-serializes tags with lower-cased names and double-quoted
#: attributes, and escapes any raw ``>`` inside attribute values.
_ANCHOR_TAG_RE = re.compile(
    r'<(?:[A-Za-z][\w.\-]*:)?a\b[^>]*>',
    re.IGNORECASE,
)

#: Content types feedparser treats as HTML/XHTML markup.
_HTML_TYPE_MARKERS = ('html',)

#: Content fields that may carry sanitized HTML anchors.
_HTML_TEXT_FIELDS = ('title', 'summary', 'subtitle', 'rights', 'info')


def _origin_key_from_url(url):
    """Return the canonical ``(scheme, host, port)`` key for *url*.

    Return ``None`` when *url* is not a usable HTTP(S) address: it has no
    host, carries user information, uses another scheme, or has an
    invalid/out-of-range port. Host comparison is case-insensitive and a
    missing port is filled in from the scheme default.
    """

    if not isinstance(url, str) or not url:
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    scheme = (parts.scheme or '').lower()
    if scheme not in _HTTP_SCHEMES:
        return None
    host = parts.hostname
    if not host:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = DEFAULT_PORTS[scheme]
    return scheme, host.lower(), port


def _parse_origin_item(item):
    """Validate one origin item and return its canonical origin key.

    An item is either an origin string of the form
    ``scheme://host[:port]`` (with no path, query, fragment, or user
    information) or a ``(scheme, host)`` / ``(scheme, host, port)``
    tuple/list.
    """

    if isinstance(item, str):
        try:
            parts = urllib.parse.urlsplit(item)
        except ValueError as error:
            raise ValueError('invalid origin %r: %s' % (item, error)) from error
        scheme = (parts.scheme or '').lower()
        if scheme not in _HTTP_SCHEMES:
            raise ValueError(
                'origin %r must use the http or https scheme' % item
            )
        host = parts.hostname
        if not host:
            raise ValueError('origin %r must include a host' % item)
        if parts.username is not None or parts.password is not None:
            raise ValueError(
                'origin %r must not include user information' % item
            )
        if parts.query or parts.fragment or parts.path not in ('', '/'):
            raise ValueError(
                'origin %r must contain only a scheme, host, and optional port'
                % item
            )
        try:
            port = parts.port
        except ValueError as error:
            raise ValueError('invalid port in origin %r: %s' % (item, error)) from error
        if port is None:
            port = DEFAULT_PORTS[scheme]
        return scheme, host.lower(), port

    if isinstance(item, (tuple, list)):
        if len(item) not in (2, 3):
            raise ValueError(
                'origin tuple must be (scheme, host) or '
                '(scheme, host, port), got %r' % (item,)
            )
        scheme_value, host_value = item[0], item[1]
        port_value = item[2] if len(item) == 3 else None
        if not isinstance(scheme_value, str):
            raise ValueError('origin scheme must be a string, got %r' % (scheme_value,))
        scheme = scheme_value.strip().lower()
        if scheme not in _HTTP_SCHEMES:
            raise ValueError('origin scheme must be http or https, got %r' % (scheme_value,))
        if not isinstance(host_value, str) or not host_value.strip():
            raise ValueError('origin host must be a non-empty string')
        host = host_value.strip()
        if host[:1] == '[' and host[-1:] == ']':
            host = host[1:-1]
        if any(ch.isspace() for ch in host):
            raise ValueError('origin host must not contain whitespace: %r' % (host_value,))
        if port_value is None:
            port = DEFAULT_PORTS[scheme]
        else:
            if isinstance(port_value, bool) or not isinstance(port_value, int):
                raise ValueError('origin port must be an integer, got %r' % (port_value,))
            if not 1 <= port_value <= 65535:
                raise ValueError('origin port must be between 1 and 65535: %r' % (port_value,))
            port = port_value
        return scheme, host.lower(), port

    raise ValueError(
        'origin must be an "scheme://host[:port]" string or a '
        '(scheme, host[, port]) tuple, got %r' % (item,)
    )


def _coerce_origins(origins):
    """Normalize the ``origins`` iterable into a frozenset of keys."""

    if isinstance(origins, (str, bytes)) or not hasattr(origins, '__iter__'):
        raise ValueError('origins must be an iterable of HTTP(S) origin items')
    keys = set()
    for item in origins:
        keys.add(_parse_origin_item(item))
    return frozenset(keys)


def _parse_base(base):
    """Validate the initial absolute *base* address and return its key."""

    if not isinstance(base, str) or not base:
        raise ValueError('base must be a non-empty absolute HTTP(S) URL string')
    try:
        parts = urllib.parse.urlsplit(base)
    except ValueError as error:
        raise ValueError('invalid base %r: %s' % (base, error)) from error
    scheme = (parts.scheme or '').lower()
    if scheme not in _HTTP_SCHEMES:
        raise ValueError('base %r must be an absolute http(s) URL' % base)
    host = parts.hostname
    if not host:
        raise ValueError('base %r must include a host' % base)
    if parts.username is not None or parts.password is not None:
        raise ValueError('base %r must not include user information' % base)
    try:
        port = parts.port
    except ValueError as error:
        raise ValueError('invalid port in base %r: %s' % (base, error)) from error
    key = scheme, host.lower(), port if port is not None else DEFAULT_PORTS[scheme]
    return key


def _is_allowed_url(url, origins):
    """Return whether *url* is a usable address whose origin is allowed."""

    key = _origin_key_from_url(url)
    return key is not None and key in origins


def _is_html_type(content_type):
    """Return whether a feedparser content type denotes HTML/XHTML."""

    if not isinstance(content_type, str):
        return False
    lowered = content_type.lower()
    return any(marker in lowered for marker in _HTML_TYPE_MARKERS)


def _is_html_alternate(link):
    """Return whether a parsed link slot is an HTML/XHTML alternate link."""

    rel = link.get('rel', 'alternate')
    if isinstance(rel, str):
        rel = rel.strip().lower()
    if rel not in (None, '', 'alternate'):
        return False
    content_type = link.get('type', 'text/html')
    # Links without a type default to text/html in both Atom and RSS.
    if content_type is None or content_type == '':
        return True
    return _is_html_type(content_type)


def _process_anchor_tag(tag, origins):
    """Apply the origin policy to one serialized ``<a ...>`` tag.

    Allowed anchors are returned byte-for-byte unchanged (their href is
    already absolute after the single feedparser parse). Rejected anchors
    have only their ``href`` attribute removed; every other attribute and
    the tag itself are preserved.
    """

    match = re.match(r'<(?:[A-Za-z][\w.\-]*:)?a', tag, re.IGNORECASE)
    name_end = match.end() if match else 2
    n = len(tag)
    i = name_end
    href_span = None  # (whitespace_start, token_end, decoded_value)

    while i < n:
        whitespace_start = i
        while i < n and tag[i].isspace():
            i += 1
        if i >= n or tag[i] == '>':
            break
        attribute_start = i
        while i < n and tag[i] not in ' \t\n\r\f/>=':
            i += 1
        attribute_name = tag[attribute_start:i]

        j = i
        while j < n and tag[j].isspace():
            j += 1
        value = None
        token_end = i
        if j < n and tag[j] == '=':
            j += 1
            while j < n and tag[j].isspace():
                j += 1
            if j < n and tag[j] in '"\'':
                quote = tag[j]
                k = j + 1
                while k < n and tag[k] != quote:
                    k += 1
                value = tag[j + 1:k]
                token_end = min(k + 1, n)
                i = token_end
            else:
                k = j
                while k < n and tag[k] not in ' \t\n\r\f>':
                    k += 1
                value = tag[j:k]
                token_end = k
                i = k
        else:
            token_end = i

        if attribute_name.lower() == 'href':
            href_span = (whitespace_start, token_end, value)
            break

    if href_span is None:
        return tag

    whitespace_start, token_end, raw_value = href_span
    candidate = _html.unescape(raw_value) if raw_value is not None else ''
    if _is_allowed_url(candidate, origins):
        return tag

    # Remove the href attribute together with the whitespace separating it
    # from the preceding attribute (or the tag name), leaving all other
    # attributes and their formatting intact.
    return tag[:whitespace_start] + tag[token_end:]


def _rewrite_anchors(markup, origins):
    """Return *markup* with every anchor href filtered by *origins*."""

    if not isinstance(markup, str) or 'a' not in markup.lower():
        return markup
    return _ANCHOR_TAG_RE.sub(
        lambda match: _process_anchor_tag(match.group(0), origins),
        markup,
    )


class _GuidPermalinkScanner(xml.sax.handler.ContentHandler):
    """Record ``isPermaLink`` flags for each entry/item's GUID/id.

    This is a best-effort strict scan of the same bytes. It only supplies
    the permalink hint that feedparser's result does not retain; when the
    document is not well-formed (the strict parse falls back to the loose
    parser) the scan fails and the view relies solely on the parsed result.
    """

    def __init__(self):
        super().__init__()
        self.flags = []

    def startElementNS(self, name, qname, attrs):  # noqa: N802 (SAX API)
        _namespace, local_name = name
        local_name = (local_name or '').lower()
        if local_name in ('entry', 'item'):
            self.flags.append(None)
        if local_name not in ('guid', 'id') or not self.flags:
            return
        is_permalink = None
        for (_attr_namespace, attr_local), attr_value in attrs.items():
            if (attr_local or '').lower() == 'ispermalink':
                is_permalink = attr_value
                break
        if is_permalink is None:
            for qname_attr in attrs.getQNames():
                if qname_attr.lower().endswith(':ispermalink') or qname_attr.lower() == 'ispermalink':
                    is_permalink = attrs.getValueByQName(qname_attr)
                    break
        if is_permalink is None:
            self.flags[-1] = True
        else:
            self.flags[-1] = is_permalink.strip().lower() == 'true'


def _scan_guid_permalinks(data):
    """Return a list of per-entry permalink flags, or ``None`` on failure."""

    scanner = _GuidPermalinkScanner()
    parser = xml.sax.make_parser()
    try:
        parser.setFeature(xml.sax.handler.feature_namespaces, 1)
        parser.setContentHandler(scanner)
        parser.parse(io.BytesIO(data))
    except Exception:
        # Ill-formed documents are handled by feedparser's loose parser;
        # the view must use only the data that parser produced.
        return None
    return scanner.flags


class LinkView:
    """A consistent, origin-filtered view of one parsed feed.

    Instances are created by :func:`prepare_link_view`; they are not
    intended to be constructed directly.

    The parsed feed and entries are retained as an immutable model. Each
    call to :meth:`snapshot` renders a fresh deep copy against the
    currently allowed origin set, so snapshots are independent and stay
    valid after later :meth:`set_origin` calls.
    """

    def __init__(self, result, base, origins, guid_flags=None):
        self._result = result
        self._base = base
        self._origins = frozenset(origins)
        self._guid_flags = guid_flags
        self._lock = threading.Lock()

    @property
    def base(self):
        """The initial absolute base URL supplied to the factory."""

        return self._base

    def set_origin(self, origin, *, allowed):
        """Allow or revoke one HTTP(S) origin.

        :param origin: An origin string (``scheme://host[:port]``) or a
            ``(scheme, host[, port])`` tuple/list, using the same rules as
            the ``origins`` argument of :func:`prepare_link_view`.
        :param bool allowed: ``True`` to allow the origin, ``False`` to
            revoke it.

        :return: ``None``

        :raises ValueError: if *origin* or *allowed* is invalid. Invalid
            updates leave the current origin configuration unchanged.

        Concurrent updates for different origins are all applied: the
        read-modify-write of the origin set is serialized.
        """

        key = _parse_origin_item(origin)
        if not isinstance(allowed, bool):
            raise ValueError('allowed must be a boolean, got %r' % (allowed,))
        with self._lock:
            if allowed:
                new_origins = self._origins | {key}
            else:
                new_origins = self._origins - {key}
            self._origins = new_origins
        return None

    def _render_context(self, context, origins, *, is_entry, entry_index=None):
        """Render one feed/entry dict against one frozen *origins* set."""

        links = context.get('links')
        allowed_links = []
        preferred = None
        if isinstance(links, list):
            for link in links:
                if not isinstance(link, dict):
                    continue
                href = link.get('href')
                if isinstance(href, str) and not _is_allowed_url(href, origins):
                    # Defensive resolution for any reference the parser did
                    # not make absolute against the inherited base.
                    key = _origin_key_from_url(href)
                    if key is None and href:
                        try:
                            resolved = urllib.parse.urljoin(self._base, href)
                        except ValueError:
                            resolved = href
                        if _is_allowed_url(resolved, origins):
                            link['href'] = resolved
                            href = resolved
                        else:
                            continue
                    else:
                        continue
                elif not isinstance(href, str):
                    continue
                allowed_links.append(link)
                if _is_html_alternate(link):
                    preferred = link.get('href')

        context['links'] = allowed_links

        if preferred is None and is_entry:
            guid = context.get('id')
            permalink = True
            if self._guid_flags is not None and entry_index is not None:
                if entry_index < len(self._guid_flags):
                    permalink = self._guid_flags[entry_index] is not False
            if (
                    permalink
                    and isinstance(guid, str)
                    and _is_allowed_url(guid, origins)
            ):
                preferred = guid

        if preferred is not None:
            context['link'] = preferred
        else:
            context.pop('link', None)

        # Filter anchors in HTML/XHTML text fields and their *_detail
        # companions so that every representation of the same text stays
        # consistent within this version.
        content = context.get('content')
        html_content_values = []
        if isinstance(content, list):
            for item in content:
                if (
                        isinstance(item, dict)
                        and _is_html_type(item.get('type'))
                        and isinstance(item.get('value'), str)
                ):
                    html_content_values.append(item['value'])

        for field in _HTML_TEXT_FIELDS:
            value = context.get(field)
            detail = context.get(field + '_detail')
            detail_is_html = isinstance(detail, dict) and _is_html_type(
                detail.get('type')
            )
            if detail_is_html:
                if isinstance(value, str):
                    context[field] = _rewrite_anchors(value, origins)
                if isinstance(detail, dict) and isinstance(detail.get('value'), str):
                    detail['value'] = _rewrite_anchors(detail['value'], origins)
            elif isinstance(value, str) and value in html_content_values:
                # feedparser copies HTML content into a summary-like field
                # (e.g. an Atom <content> with no <summary>) without adding
                # a matching *_detail; rewrite that alias too so the same
                # version's anchors cannot disagree.
                context[field] = _rewrite_anchors(value, origins)

        # Rewrite anchors in the body content list itself.
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and _is_html_type(item.get('type')):
                    value = item.get('value')
                    if isinstance(value, str):
                        item['value'] = _rewrite_anchors(value, origins)

        return context

    def snapshot(self):
        """Return a consistent, independent ``{"feed": ..., "entries": ...}``.

        The ``feed`` and ``entries`` structures are deep copies rendered
        against a single snapshot of the allowed-origin configuration:
        the link list, preferred link, and every anchor in the returned
        data therefore belong to the same version. Mutating the returned
        dictionary or later calling :meth:`set_origin` never affects a
        previously returned snapshot.
        """

        with self._lock:
            origins = self._origins

        feed = copy.deepcopy(self._result.get('feed', {}))
        entries = copy.deepcopy(self._result.get('entries', []))

        self._render_context(feed, origins, is_entry=False)
        for index, entry in enumerate(entries):
            if isinstance(entry, dict):
                self._render_context(
                    entry, origins, is_entry=True, entry_index=index
                )
        return {'feed': feed, 'entries': entries}


def prepare_link_view(data, *, base, origins):
    """Parse Atom/RSS XML *data* once and return a trust-aware link view.

    :param data: The Atom or RSS document as XML ``bytes`` (or
        ``bytearray``/``memoryview``). The standard feedparser parser is
        used once, including its strict-to-loose fallback; when strict
        parsing falls back, only the loose parser's data is used.
    :param str base: The initial absolute document address. It must be an
        HTTP(S) URL with a host and no user information, and its origin
        must be listed in *origins*. Relative addresses resolve against
        this inherited trusted base unless an ``xml:base`` branch changes
        it.
    :param origins: An iterable of allowed HTTP(S) origins. Each item is
        an ``"scheme://host[:port]"`` string or a
        ``(scheme, host[, port])`` tuple. Hosts are compared
        case-insensitively and default ports are ``80`` for http and
        ``443`` for https. The initial *base* origin must be allowed.

    :return: A :class:`LinkView` whose :meth:`LinkView.snapshot` returns
        ``{"feed": ..., "entries": ...}`` and whose
        :meth:`LinkView.set_origin` updates the trust list.

    :raises ValueError: if *data* is not XML bytes, or *base* or any
        *origins* item is invalid, or the initial base origin is not
        allowed.
    """

    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
    else:
        raise ValueError('data must be Atom or RSS XML bytes')

    origin_keys = _coerce_origins(origins)
    base_key = _parse_base(base)
    if base_key not in origin_keys:
        base_origin = '%s://%s' % (base_key[0], base_key[1])
        if base_key[2] != DEFAULT_PORTS[base_key[0]]:
            base_origin += ':%d' % base_key[2]
        raise ValueError(
            'the initial base origin %s is not in the allowed origins'
            % base_origin
        )

    # The single feedparser parse. Content-Location supplies the trusted
    # initial base for relative resolution and the xml:base stack. The
    # response-header lookup in api.py is case-sensitive on the lower-cased
    # key used by the HTTP layer. Relative-URI resolution and HTML
    # sanitization are explicitly enabled so the view always builds on the
    # standard cleaned, absolute-URL model (the same defaults as parse()).
    result = _parse(
        raw,
        response_headers={'content-location': base},
        resolve_relative_uris=True,
        sanitize_html=True,
    )

    guid_flags = _scan_guid_permalinks(raw)

    return LinkView(result=result, base=base, origins=origin_keys, guid_flags=guid_flags)
