# Atom 1.0 withdrawal (tombstone) parsing and advisory storage.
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

"""Strict Atom 1.0 withdrawal parsing and persistent advisory storage.

Slow mirrors must not be able to restore advisories that were withdrawn
upstream. This module provides two building blocks:

* :func:`parse_withdrawals` (exposed as ``feedparser.parse(...,
  atom_withdrawals=True)``) strictly parses an Atom 1.0 document and
  recognizes ``deleted-entry`` tombstones in the
  ``http://purl.org/atompub/tombstones/1.0`` namespace.
* :class:`AdvisoryStore` (exposed as ``feedparser.AdvisoryStore``)
  durably records which advisory ids are active and which were
  withdrawn, so that replayed older documents cannot resurrect
  withdrawn advisories.
"""

import collections
import contextlib
import datetime
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree

from . import http
from .util import FeedParserDict

try:
    import fcntl
except ImportError:  # pragma: no cover (non-POSIX platforms)
    fcntl = None

ATOM_NAMESPACE = 'http://www.w3.org/2005/Atom'
TOMBSTONES_NAMESPACE = 'http://purl.org/atompub/tombstones/1.0'

_ATOM_FEED = '{%s}feed' % ATOM_NAMESPACE
_ATOM_ENTRY = '{%s}entry' % ATOM_NAMESPACE
_ATOM_ID = '{%s}id' % ATOM_NAMESPACE
_ATOM_UPDATED = '{%s}updated' % ATOM_NAMESPACE
_DELETED_ENTRY = '{%s}deleted-entry' % TOMBSTONES_NAMESPACE

_UTC_FORMAT = '%Y-%m-%dT%H:%M:%SZ'
_UTC_RE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')

# A single decision extracted from a document: `kind` is 'entry' or
# 'withdrawal', `id` is the (whitespace-stripped, case-sensitive) entry
# id or deleted-entry ref, `when` is the UTC timestamp of the decision,
# and `entry` is the fully parsed entry dict (None for withdrawals).
_Record = collections.namedtuple('_Record', ('kind', 'id', 'when', 'entry'))

# The result of an HTTP fetch that refused to follow redirects.
_Fetched = collections.namedtuple('_Fetched', ('status', 'headers', 'data', 'etag', 'href'))


def _validate_utc(value, description):
    """Require *value* to be a valid UTC ``YYYY-MM-DDTHH:MM:SSZ`` timestamp."""

    if not _UTC_RE.fullmatch(value or ''):
        raise ValueError(
            '%s must be a UTC timestamp of the form YYYY-MM-DDTHH:MM:SSZ' % description
        )
    try:
        datetime.datetime.strptime(value, _UTC_FORMAT)
    except ValueError:
        raise ValueError('%s is not a valid UTC timestamp: %r' % (description, value))


def _extract_records(data):
    """Extract entry/withdrawal records from an Atom 1.0 document.

    Only direct children of the feed are considered: Atom ``entry``
    elements contribute their direct ``id``/``updated`` children, and
    tombstone ``deleted-entry`` elements contribute their ``ref``/``when``
    attributes. Records are returned in document order.

    :raises ValueError: if the document is not well-formed Atom 1.0, or
        a required field is missing, duplicated, or empty, or a
        timestamp is not valid UTC ``YYYY-MM-DDTHH:MM:SSZ``.
    """

    try:
        root = xml.etree.ElementTree.fromstring(data)
    except xml.etree.ElementTree.ParseError as error:
        raise ValueError('the document is not well-formed XML: %s' % error)
    if root.tag != _ATOM_FEED:
        raise ValueError('the document is not an Atom 1.0 feed')
    records = []
    for child in root:
        if child.tag == _ATOM_ENTRY:
            ids = [element for element in child if element.tag == _ATOM_ID]
            updateds = [element for element in child if element.tag == _ATOM_UPDATED]
            if len(ids) != 1:
                raise ValueError('each entry must contain exactly one id element')
            if len(updateds) != 1:
                raise ValueError('each entry must contain exactly one updated element')
            entry_id = (ids[0].text or '').strip()
            if not entry_id:
                raise ValueError('entry ids must not be empty')
            updated = updateds[0].text or ''
            _validate_utc(updated, 'entry updated timestamps')
            records.append(_Record('entry', entry_id, updated, None))
        elif child.tag == _DELETED_ENTRY:
            ref = child.get('ref')
            when = child.get('when')
            if ref is None:
                raise ValueError('each deleted-entry must contain a ref attribute')
            if when is None:
                raise ValueError('each deleted-entry must contain a when attribute')
            ref = ref.strip()
            if not ref:
                raise ValueError('deleted-entry refs must not be empty')
            _validate_utc(when, 'deleted-entry when timestamps')
            records.append(_Record('withdrawal', ref, when, None))
    return records


def _parse_document(data, response_headers=None):
    """Validate and parse an Atom 1.0 withdrawals document.

    Returns ``(records, result)`` where *records* are the document-order
    records with their fully parsed entry dicts attached, and *result*
    is the standard feedparser result augmented with a ``withdrawals``
    list of ``{"ref": id, "when": timestamp}`` dicts in document order.
    """

    records = _extract_records(data)
    from .api import parse
    result = parse(data, response_headers=response_headers or {})
    entries = result['entries']
    if len(entries) != len([record for record in records if record.kind == 'entry']):
        # The generic parser collected entries that are not direct
        # children of the feed (or missed some that are).
        raise ValueError('the document is not a well-formed Atom 1.0 feed')
    entry_iter = iter(entries)
    full_records = []
    for record in records:
        if record.kind != 'entry':
            full_records.append(record)
            continue
        entry = next(entry_iter)
        if entry.get('id') != record.id or entry.get('updated') != record.when:
            raise ValueError('the document is not a well-formed Atom 1.0 feed')
        full_records.append(record._replace(entry=entry))
    result['withdrawals'] = [
        {'ref': record.id, 'when': record.when}
        for record in records
        if record.kind == 'withdrawal'
    ]
    return full_records, result


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse to follow redirects; the redirect response is returned."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _StatusPassthroughHandler(urllib.request.HTTPDefaultErrorHandler):
    """Return responses for any status instead of raising HTTPError."""

    def http_error_default(self, req, fp, code, msg, headers):
        fp.status = code
        return fp


def _fetch(url, etag=None, agent=None, request_headers=None):
    """Download *url* without following redirects, and decompress the body.

    This reuses feedparser's HTTP request construction and decompression
    support. Redirects are refused: the 3xx response is returned to the
    caller instead of being followed.

    :raises ValueError: if the URL cannot be retrieved at all.
    """

    if not agent:
        from . import USER_AGENT
        agent = USER_AGENT
    try:
        sanitized_url, auth = http._sanitize_url(url)
        request = http._build_urllib2_request(
            sanitized_url, agent, http.ACCEPT_HEADER, etag, None, None, auth,
            request_headers or {},
        )
        opener = urllib.request.build_opener(_NoRedirectHandler(), _StatusPassthroughHandler())
        opener.addheaders = []  # only send our custom User-Agent
        response = opener.open(request)
        try:
            data = response.read()
        finally:
            response.close()
        # lowercase all of the HTTP headers for comparisons per RFC 2616
        headers = {key.lower(): value for key, value in response.headers.items()}
        data = http._decompress(headers, data)
    except ValueError:
        raise
    except Exception as error:
        raise ValueError('the URL %r could not be retrieved: %s' % (url, error))
    status = getattr(response, 'status', None) or 200
    response_etag = headers.get('etag')
    if isinstance(response_etag, bytes):
        response_etag = response_etag.decode('utf-8', 'ignore')
    return _Fetched(status, headers, data, response_etag or None, url)


def _load(data, etag=None, agent=None, request_headers=None):
    """Fetch (if needed) and parse an Atom 1.0 withdrawals document.

    Returns ``(records, result)``. *records* is ``None`` when the server
    answered 304 Not Modified to a conditional request; in that case
    *result* contains two empty lists.

    :raises ValueError: for any input or response that is not a 200
        response carrying a well-formed Atom 1.0 withdrawals document.
    """

    headers = {}
    status = href = response_etag = None
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    elif isinstance(data, str) and urllib.parse.urlparse(data).scheme in ('http', 'https'):
        fetched = _fetch(data, etag=etag, agent=agent, request_headers=request_headers)
        status, headers, href = fetched.status, fetched.headers, fetched.href
        if status == 304:
            if etag is None:
                raise ValueError(
                    'the server returned 304 Not Modified '
                    'but no If-None-Match header was sent'
                )
            result = FeedParserDict(
                bozo=False,
                entries=[],
                withdrawals=[],
                feed=FeedParserDict(),
                headers=headers,
                status=status,
                href=href,
            )
            if fetched.etag:
                result['etag'] = fetched.etag
            return None, result
        if status != 200:
            raise ValueError('the server returned an unexpected HTTP status: %s' % status)
        raw = fetched.data
        response_etag = fetched.etag
    else:
        raise ValueError(
            'atom_withdrawals requires Atom 1.0 document bytes or an HTTP(S) URL'
        )
    records, result = _parse_document(raw, response_headers=headers)
    if status is not None:
        result['status'] = status
        result['href'] = href
        if response_etag:
            result['etag'] = response_etag
    return records, result


def parse_withdrawals(data, etag=None, agent=None, request_headers=None):
    """Parse an Atom 1.0 document, recognizing tombstone withdrawals.

    :param data: Atom 1.0 document bytes, or an HTTP(S) URL to download
        (redirects are refused, and only 200 responses are parsed).
    :param str etag: HTTP ``ETag`` request header value, sent as
        ``If-None-Match``. When the server responds 304 Not Modified,
        the result contains two empty lists.
    :param str agent: HTTP ``User-Agent`` request header.
    :param dict request_headers: Additional HTTP request headers.

    :return: A :class:`FeedParserDict` whose ``entries`` are the direct
        Atom entries with their usual fields, and whose ``withdrawals``
        lists ``{"ref": id, "when": timestamp}`` dicts in document order.

    :raises ValueError: if the input is not Atom 1.0 bytes or an
        HTTP(S) URL, if the response is not 200 (or 304 to a
        conditional request), or if the document is not a well-formed
        Atom 1.0 withdrawals document.
    """

    records, result = _load(data, etag=etag, agent=agent, request_headers=request_headers)
    return result


def _merge_records(committed, records):
    """Merge *records* into the *committed* record dict, in order.

    For each id the decision with the later timestamp wins. On ties a
    withdrawal beats an entry, while a tie between entries keeps the
    first committer. Ids that are not mentioned keep their committed
    decision untouched.
    """

    for record in records:
        current = committed.get(record.id)
        if current is not None:
            if record.when < current['when']:
                continue  # an older decision cannot replace a newer one
            if record.when == current['when']:
                # Withdrawals win ties; otherwise the first committer stands.
                if record.kind == 'entry' or current['kind'] == 'withdrawal':
                    continue
        committed[record.id] = {
            'kind': record.kind,
            'when': record.when,
            'entry': record.entry if record.kind == 'entry' else None,
        }


class _StoreEncoder(json.JSONEncoder):
    """JSON encoder that preserves time.struct_time values."""

    def default(self, value):
        if isinstance(value, time.struct_time):
            return {'__struct_time__': list(value)}
        return json.JSONEncoder.default(self, value)


def _store_object_hook(value):
    marker = value.get('__struct_time__')
    if (
            isinstance(marker, list)
            and len(marker) == 9
            and all(isinstance(part, int) for part in marker)
    ):
        return time.struct_time(tuple(marker))
    return value


_path_locks = {}
_path_locks_guard = threading.Lock()


def _path_lock(path):
    """Return the process-wide lock shared by every store using *path*."""

    key = os.path.abspath(path)
    with _path_locks_guard:
        lock = _path_locks.get(key)
        if lock is None:
            lock = _path_locks[key] = threading.RLock()
        return lock


class AdvisoryStore:
    """Durable record of active and withdrawn advisories per subscription.

    The store keeps, for each subscription *source*, the latest decision
    for every advisory id (an entry body or a withdrawal timestamp) plus
    the HTTP ETags of committed 200 responses, keyed by request URL.
    Decisions, withdrawals, and ETags are committed together; a document
    that fails to parse changes nothing.

    :param path: Filesystem path of the JSON state file. It is created
        on the first write; sibling ``.lock``/temporary files may appear
        next to it.

    Usage::

        store = feedparser.AdvisoryStore('/var/lib/mirror/advisories.json')
        store.apply('https://example.org/advisories.atom',
                    'https://example.org/advisories.atom')
        snapshot = store.snapshot('https://example.org/advisories.atom')
        for advisory_id, entry in snapshot['active'].items():
            ...  # republish the current entry
        # snapshot['withdrawn'] maps ids to their withdrawal timestamps;
        # never restore those from a slow mirror.
    """

    def __init__(self, path):
        self.path = os.fspath(path)
        self._lock = _path_lock(self.path)

    @contextlib.contextmanager
    def _locked(self):
        """Serialize access to the state file, across threads and processes."""

        with self._lock:
            if fcntl is None:  # pragma: no cover (non-POSIX platforms)
                yield
                return
            directory = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(directory, exist_ok=True)
            fd = os.open(self.path + '.lock', os.O_CREAT | os.O_RDWR, 0o644)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read(self):
        try:
            with open(self.path, 'rb') as fp:
                state = json.load(fp, object_hook=_store_object_hook)
        except FileNotFoundError:
            return {'sources': {}}
        if not isinstance(state, dict) or not isinstance(state.get('sources'), dict):
            raise ValueError('the advisory store at %r is corrupt' % self.path)
        return state

    def _write(self, state):
        directory = os.path.dirname(os.path.abspath(self.path))
        fd, temporary = tempfile.mkstemp(dir=directory, prefix='.advisories-', suffix='.tmp')
        try:
            with os.fdopen(fd, 'wb') as fp:
                payload = json.dumps(state, cls=_StoreEncoder, sort_keys=True)
                fp.write(payload.encode('utf-8'))
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def apply(self, source, data):
        """Commit the decisions contained in *data* for *source*.

        :param str source: Subscription identifier; must be a non-empty
            string.
        :param data: Atom 1.0 document bytes, or an HTTP(S) URL. For a
            URL, the ETag saved from the previous committed 200 response
            for this subscription and URL is sent as ``If-None-Match``;
            a 304 response changes nothing, a committed 200 response
            replaces the saved ETag (or clears it when the response has
            none).

        Decisions merge per id: the later timestamp wins, ties go to
        withdrawals, and ties between entries keep the first committer.
        Within a single document, records apply in order of appearance.
        Withdrawals of unknown ids are recorded, and only a strictly
        later entry can restore such an id. Ids not mentioned in the
        document keep their committed decision.

        :return: ``None``
        :raises ValueError: if *source* is not a non-empty string, or
            the document or response is invalid (see
            :func:`parse_withdrawals`); invalid documents change nothing.
        """

        if not isinstance(source, str) or not source:
            raise ValueError('source must be a non-empty string')
        is_url = (
            isinstance(data, str)
            and urllib.parse.urlparse(data).scheme in ('http', 'https')
        )
        if not is_url and not isinstance(data, (bytes, bytearray)):
            raise ValueError('data must be Atom 1.0 document bytes or an HTTP(S) URL')
        with self._locked():
            state = self._read()
            subscription = state['sources'].get(source)
            etag = None
            if is_url and subscription is not None:
                etag = subscription['etags'].get(data)
            records, result = _load(data, etag=etag)
            if records is None:
                # 304 Not Modified: nothing changes, including the ETag.
                return None
            if subscription is None:
                subscription = state['sources'][source] = {'etags': {}, 'records': {}}
            if is_url:
                new_etag = result.get('etag')
                if new_etag:
                    subscription['etags'][data] = new_etag
                else:
                    subscription['etags'].pop(data, None)
            _merge_records(subscription['records'], records)
            self._write(state)
        return None

    def snapshot(self, source):
        """Return a consistent snapshot of the decisions for *source*.

        :return: ``{"active": {id: entry}, "withdrawn": {id: when}}``;
            both dicts are empty for unknown subscriptions.
        """

        with self._locked():
            state = self._read()
        subscription = state['sources'].get(source)
        active = {}
        withdrawn = {}
        if subscription is not None:
            for advisory_id, record in subscription['records'].items():
                if record['kind'] == 'entry':
                    active[advisory_id] = FeedParserDict(record['entry'])
                else:
                    withdrawn[advisory_id] = record['when']
        return {'active': active, 'withdrawn': withdrawn}
