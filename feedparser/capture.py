# Forensic capture mode for feedparser.
# Copyright 2026 Kurt McKee <contactme@kurtmckee.org>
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

"""Forensic capture and offline replay of HTTP(S) feed responses.

``feedparser.parse(url, capture=path)`` downloads an HTTP(S) feed the
same way the regular parser does, but additionally:

* accepts only the final response whose status is exactly ``200``
  (redirects are followed and the final URL is recorded);
* preserves the final URL, every original response header line (in
  received order, including repeated headers), and the still-compressed
  wire body in a self-contained archive at *path*;
* decodes ``Content-Encoding`` layers strictly: every header line and
  every comma-separated token forms one ordered coding table, and layers
  are peeled from the last coding back to the first;
* enforces a 16 MiB cap on the received wire body and on every decoded
  layer output, streaming decompression so an oversize layer is rejected
  as soon as the cap is crossed;
* parses the decoded document and refuses (``ValueError``) when the
  result is bozo.

The archive is written atomically (unique temporary file plus
``os.replace``), so concurrent collectors targeting the same path each
return their own response's result and every reader observes one
complete archive.

``feedparser.parse_capture(path)`` replays an archive without network
access, using the archived final URL, ``Content-Location`` and
``Content-Type`` for encoding detection and relative URI resolution.
Both entry points return the usual parse result plus lowercase
hexadecimal ``wire_sha256`` (SHA-256 of the undecoded body) and
``decoded_sha256`` (SHA-256 of the body after all encoding layers).
"""

import base64
import binascii
import contextlib
import hashlib
import http.client as http_client
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zlib

from . import http as feedparser_http

#: Maximum accepted size (in bytes) of the received wire body and of
#: every decompressed layer output. Exactly 16 MiB is allowed.
MAX_BODY_SIZE = 16 * 1024 * 1024

#: Maximum number of Content-Encoding layers in one response.
MAX_ENCODING_LAYERS = 4

#: Size of the chunks used when reading the response stream.
_READ_CHUNK_SIZE = 64 * 1024

ARCHIVE_FORMAT = 'feedparser-capture'
ARCHIVE_VERSION = 1

_SHA256_HEX_RE = re.compile(r'^[0-9a-f]{64}$')

SUPPORTED_CODINGS = frozenset(('gzip', 'deflate'))


# ---------------------------------------------------------------------------
# Content-Encoding table and strict layered decoding
# ---------------------------------------------------------------------------

def parse_coding_table(header_pairs):
    """Return the ordered Content-Encoding coding table.

    Every ``Content-Encoding`` response header line is visited in
    received order; each line may itself contain a comma-separated list
    of codings. Coding names are stripped of surrounding whitespace but
    otherwise returned verbatim (comparisons are case-insensitive).
    """

    codings = []
    for name, value in header_pairs:
        if name.lower() != 'content-encoding':
            continue
        if isinstance(value, bytes):
            value = value.decode('latin-1')
        for token in str(value).split(','):
            codings.append(token.strip())
    return codings


def _has_zlib_header(data):
    """Return True when *data* begins with a valid zlib (RFC 1950) header."""

    if len(data) < 2:
        return False
    cmf, flg = data[0], data[1]
    # CM = 8 denotes the deflate compression method.
    if (cmf & 0x0F) != 8:
        return False
    # The two header bytes are chosen so that (CMF*256 + FLG) is a
    # multiple of 31.
    return ((cmf << 8) | flg) % 31 == 0


def _inflate(wbits, data, description):
    """Decompress *data* with a streaming capped decompressor.

    At most ``MAX_BODY_SIZE + 1`` output bytes are ever requested from
    zlib per call, so an expanding layer is rejected as soon as the cap
    is crossed instead of decompressing the whole stream.

    :raises ValueError: if the stream is corrupt, incomplete, or its
        output exceeds :data:`MAX_BODY_SIZE`.
    """

    decompressor = zlib.decompressobj(wbits)
    output = bytearray()
    pending = data
    try:
        while pending:
            # Ask for one byte more than the remaining budget so that an
            # output of exactly MAX_BODY_SIZE still passes while the
            # first oversized byte is detected immediately.
            max_length = MAX_BODY_SIZE - len(output) + 1
            if max_length <= 0:
                raise ValueError(
                    '%s layer expands beyond the 16 MiB limit' % description
                )
            piece = decompressor.decompress(pending, max_length)
            if piece:
                output.extend(piece)
            if len(output) > MAX_BODY_SIZE:
                raise ValueError(
                    '%s layer expands beyond the 16 MiB limit' % description
                )
            # When max_length is reached the unconsumed input is reported
            # here; in that case the size check above has already raised.
            pending = decompressor.unconsumed_tail
        tail = decompressor.flush()
        if tail:
            output.extend(tail)
        if len(output) > MAX_BODY_SIZE:
            raise ValueError(
                '%s layer expands beyond the 16 MiB limit' % description
            )
    except zlib.error as error:
        raise ValueError(
            '%s compressed stream is incomplete or corrupt' % description
        ) from error
    if not decompressor.eof:
        raise ValueError(
            '%s compressed stream is incomplete' % description
        )
    return bytes(output)


def _decode_layer(coding, data):
    if coding == 'gzip':
        # wbits=31 enables gzip (RFC 1952) framing and CRC verification.
        return _inflate(zlib.MAX_WBITS | 16, data, 'gzip')

    # deflate: a zlib-wrapped stream (RFC 1950) or a bare raw deflate
    # stream (RFC 1951). A recognizable zlib header selects the wrapped
    # decoder; otherwise the body is read as a raw stream directly.
    if _has_zlib_header(data):
        return _inflate(zlib.MAX_WBITS, data, 'deflate')
    try:
        return _inflate(-zlib.MAX_WBITS, data, 'deflate')
    except ValueError as error:
        cause = error.__cause__
        if isinstance(cause, zlib.error) and 'header check' in str(cause).lower():
            # The first bytes looked raw but zlib's header check is what
            # failed; retry once with the zlib wrapper for streams whose
            # header heuristic was inconclusive.
            return _inflate(zlib.MAX_WBITS, data, 'deflate')
        raise


def decode_content(header_pairs, wire):
    """Decode the *wire* body according to the archived response headers.

    The coding table is read in received order and layers are removed
    from the back of the table toward the front.

    :raises ValueError: for an empty coding token, an unsupported coding,
        more than four layers, an incomplete/corrupt stream, or a body
        that exceeds the 16 MiB limits.
    """

    codings = parse_coding_table(header_pairs)
    if len(codings) > MAX_ENCODING_LAYERS:
        raise ValueError(
            'Content-Encoding declares %d compression layers; at most %d '
            'are supported' % (len(codings), MAX_ENCODING_LAYERS)
        )
    for coding in codings:
        if coding == '':
            raise ValueError(
                'Content-Encoding contains an empty coding (a blank or '
                'comma-only encoding entry)'
            )
        if coding.lower() not in SUPPORTED_CODINGS:
            raise ValueError(
                'unsupported Content-Encoding coding: %r; only gzip and '
                'deflate are supported' % coding
            )

    data = wire
    for coding in reversed(codings):
        data = _decode_layer(coding.lower(), data)
    if len(data) > MAX_BODY_SIZE:
        raise ValueError('decoded body exceeds the 16 MiB limit')
    return data


# ---------------------------------------------------------------------------
# HTTP collection
# ---------------------------------------------------------------------------

def _headers_to_dict(header_pairs):
    """Lowercase header names into the mapping feedparser's core expects.

    Duplicate header names collapse to the last value; compression has
    already been decoded from the complete ordered table by this point.
    """

    headers = {}
    for name, value in header_pairs:
        headers[name.lower()] = value
    return headers


def _read_body_capped(response):
    """Read the response body with the wire-size cap and truncation checks."""

    declared_length = getattr(response, 'length', None)
    if isinstance(declared_length, int) and declared_length > MAX_BODY_SIZE:
        raise ValueError('response body exceeds the 16 MiB capture limit')

    chunks = []
    total = 0
    try:
        while True:
            chunk = response.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BODY_SIZE:
                raise ValueError('response body exceeds the 16 MiB capture limit')
            chunks.append(chunk)

        # http.client's bounded read() reports a short fixed-length body
        # as a normal EOF instead of raising IncompleteRead. A positive
        # remaining Content-Length here means the connection ended before
        # the declared body was fully received.
        if not response.chunked:
            remaining = getattr(response, 'length', None)
            if isinstance(remaining, int) and remaining > 0:
                raise ValueError(
                    'response body was interrupted before the declared '
                    'Content-Length was received'
                )
    except ValueError:
        raise
    except (http_client.IncompleteRead, http_client.HTTPException, OSError) as error:
        raise ValueError('the response body read was interrupted: %s' % error) from error

    return b''.join(chunks)


def _fetch_wire(url, agent=None, referrer=None, request_headers=None):
    """Fetch *url*, following redirects, and return ``(final_url, headers, wire)``.

    Only a final HTTP 200 response is returned; every other status (and
    every transport/protocol failure) raises :class:`ValueError`.
    Network and response-read failures are collection failures and are
    converted to :class:`ValueError`; local archive I/O is handled
    separately and keeps its :class:`OSError` type.
    """

    from . import USER_AGENT

    if not agent:
        agent = USER_AGENT

    sanitized_url, auth = feedparser_http._sanitize_url(url)
    request = feedparser_http._build_urllib2_request(
        sanitized_url,
        agent,
        feedparser_http.ACCEPT_HEADER,
        None,
        None,
        referrer,
        auth,
        request_headers or {},
    )
    opener = urllib.request.build_opener()
    opener.addheaders = []  # the request already carries our User-Agent

    try:
        response = opener.open(request)
    except urllib.error.HTTPError as error:
        raise ValueError(
            'the server returned HTTP status %s for %r' % (error.code, url)
        ) from error
    except (urllib.error.URLError, OSError, http_client.HTTPException) as error:
        raise ValueError('could not retrieve %r: %s' % (url, error)) from error

    try:
        status = getattr(response, 'status', None)
        if status is None:
            status = getattr(response, 'code', None)
        if status != 200:
            raise ValueError(
                'the final response for %r has HTTP status %r; only 200 is '
                'accepted' % (url, status)
            )

        final_url = getattr(response, 'url', None)
        if not isinstance(final_url, str) or not final_url:
            geturl = getattr(response, 'geturl', None)
            final_url = geturl() if callable(geturl) else url
        header_pairs = [
            (str(name), str(value)) for name, value in response.headers.items()
        ]
        wire = _read_body_capped(response)
    finally:
        response.close()

    return final_url, header_pairs, wire


# ---------------------------------------------------------------------------
# Archive serialization (atomic, self-contained JSON envelope)
# ---------------------------------------------------------------------------

def _write_archive(path, final_url, header_pairs, wire, wire_digest):
    """Atomically write the capture archive at *path*.

    The payload is written to a unique temporary file in the same
    directory, fsynced, and renamed into place with ``os.replace``.
    Readers therefore observe either the previous complete archive or
    the new complete archive, never a partially written file. Any
    :class:`OSError` from the local filesystem propagates unchanged.
    """

    envelope = {
        'format': ARCHIVE_FORMAT,
        'version': ARCHIVE_VERSION,
        'final_url': final_url,
        'headers': [[name, value] for name, value in header_pairs],
        'wire_sha256': wire_digest,
        'body_b64': base64.b64encode(wire).decode('ascii'),
    }
    payload = json.dumps(
        envelope, ensure_ascii=False, separators=(',', ':')
    ).encode('utf-8')

    destination = os.fspath(path)
    directory = os.path.dirname(os.path.abspath(destination))
    fd, temporary = tempfile.mkstemp(
        prefix='.feedparser-capture-', suffix='.tmp', dir=directory
    )
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def _read_envelope(envelope):
    """Validate a decoded archive envelope and return its contents.

    :raises ValueError: if the envelope is not a complete, structurally
        valid capture archive with a matching body checksum.
    """

    if not isinstance(envelope, dict):
        raise ValueError('capture archive is not a JSON object')
    if envelope.get('format') != ARCHIVE_FORMAT:
        raise ValueError('capture archive has an unknown format marker')
    if envelope.get('version') != ARCHIVE_VERSION:
        raise ValueError('capture archive has an unsupported version')

    final_url = envelope.get('final_url')
    if not isinstance(final_url, str) or not final_url.strip():
        raise ValueError('capture archive is missing the final URL')
    if urllib.parse.urlparse(final_url).scheme.lower() not in ('http', 'https'):
        raise ValueError('capture archive final URL must be an HTTP(S) URL')

    raw_headers = envelope.get('headers')
    if not isinstance(raw_headers, list):
        raise ValueError('capture archive is missing the response headers')
    header_pairs = []
    for pair in raw_headers:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError('capture archive contains a malformed header entry')
        name, value = pair
        if not isinstance(name, str) or not name:
            raise ValueError('capture archive contains a header with an invalid name')
        if not isinstance(value, str):
            raise ValueError('capture archive contains a header with an invalid value')
        header_pairs.append((name, value))

    body_b64 = envelope.get('body_b64')
    if not isinstance(body_b64, str) or not body_b64:
        raise ValueError('capture archive is missing the response body')
    try:
        wire = base64.b64decode(body_b64, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError('capture archive body is not valid base64') from error
    if not wire:
        raise ValueError('capture archive response body is empty')
    if len(wire) > MAX_BODY_SIZE:
        raise ValueError('capture archive body exceeds the 16 MiB limit')

    stored_digest = envelope.get('wire_sha256')
    if not isinstance(stored_digest, str) or not _SHA256_HEX_RE.fullmatch(stored_digest):
        raise ValueError('capture archive is missing a valid wire_sha256')
    wire_digest = hashlib.sha256(wire).hexdigest()
    if stored_digest != wire_digest:
        raise ValueError('capture archive body checksum mismatch; the archive is corrupt')

    return final_url, header_pairs, wire, wire_digest


def _parse_decoded(decoded, header_pairs, final_url, resolve_relative_uris, sanitize_html):
    """Run feedparser's document pipeline and enforce a non-bozo result."""

    from . import api

    result = api.parse_parsed_bytes(
        decoded,
        response_headers=_headers_to_dict(header_pairs),
        href=final_url,
        resolve_relative_uris=resolve_relative_uris,
        sanitize_html=sanitize_html,
    )
    if result.get('bozo'):
        cause = result.get('bozo_exception')
        message = 'the captured feed could not be parsed without bozo errors'
        if cause is not None:
            message = '%s: %s' % (message, cause)
        raise ValueError(message) from cause
    result['status'] = 200
    result['href'] = final_url
    return result


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def collect_capture(url, capture_path, agent=None, referrer=None,
                    request_headers=None, resolve_relative_uris=None,
                    sanitize_html=None):
    """Collect *url* in forensic mode and persist the archive at *capture_path*.

    This is the implementation behind ``feedparser.parse(url, capture=path)``.
    The returned result is parsed from the exact bytes received by this
    process (never re-read from *capture_path*), so concurrent collectors
    sharing a path each return their own response's parse and digests.

    :raises ValueError: for any collection, decoding, or parsing failure.
    :raises OSError: when the archive cannot be written locally.
    """

    if not isinstance(url, str) or urllib.parse.urlparse(url).scheme.lower() not in (
        'http', 'https'
    ):
        raise ValueError('capture mode requires an HTTP(S) URL as the first argument')

    final_url, header_pairs, wire = _fetch_wire(
        url, agent=agent, referrer=referrer, request_headers=request_headers
    )

    # The wire digest is taken over the bytes exactly as received, before
    # any Content-Encoding layer is removed.
    wire_digest = hashlib.sha256(wire).hexdigest()

    decoded = decode_content(header_pairs, wire)
    decoded_digest = hashlib.sha256(decoded).hexdigest()

    # Parse and validate before touching the archive so a failed
    # collection leaves any previous archive at capture_path intact.
    result = _parse_decoded(
        decoded, header_pairs, final_url,
        resolve_relative_uris, sanitize_html,
    )
    result['wire_sha256'] = wire_digest
    result['decoded_sha256'] = decoded_digest

    # Local filesystem errors propagate as OSError, unwrapped.
    _write_archive(capture_path, final_url, header_pairs, wire, wire_digest)
    return result


def parse_capture(path, resolve_relative_uris=None, sanitize_html=None):
    """Replay a capture archive previously written by ``parse(..., capture=path)``.

    No network access is performed. The archived final URL is used as
    the base URL, together with the archived ``Content-Location`` and
    ``Content-Type`` headers, so character-encoding recognition and
    relative URI resolution match the original collection.

    :return: A :class:`feedparser.FeedParserDict` with ``feed``,
        ``entries``, ``href``, ``wire_sha256`` and ``decoded_sha256``.

    :raises ValueError: if the archive is incomplete or corrupt, its
        headers/URL/body are invalid, decoding fails, or the document
        parses with bozo.
    :raises OSError: if the archive file cannot be read locally.
    """

    archive_path = os.fspath(path)
    try:
        with open(archive_path, 'rb') as stream:
            raw = stream.read()
    except OSError:
        raise

    try:
        envelope = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(
            'capture archive %r is incomplete or corrupt' % archive_path
        ) from error

    final_url, header_pairs, wire, wire_digest = _read_envelope(envelope)
    decoded = decode_content(header_pairs, wire)
    decoded_digest = hashlib.sha256(decoded).hexdigest()

    result = _parse_decoded(
        decoded, header_pairs, final_url,
        resolve_relative_uris, sanitize_html,
    )
    result['wire_sha256'] = wire_digest
    result['decoded_sha256'] = decoded_digest
    return result
