# Tests for forensic capture mode: feedparser.parse(url, capture=path)
# and feedparser.parse_capture(path).
#
# This file is part of feedparser and is distributed under the BSD 2-clause
# license (see LICENSE).

"""End-to-end and unit tests for the capture/archive chain.

A programmable localhost HTTP server serves responses with arbitrary
status codes, repeated/comma-separated Content-Encoding headers,
layered gzip/deflate payloads, truncation, and oversized bodies.
"""

import base64
import gzip
import hashlib
import http.server
import json
import multiprocessing
import os
import shutil
import socket
import tempfile
import threading
import unittest
import zlib

import feedparser
from feedparser import capture as capture_module

HOST = '127.0.0.1'
MIB = 1024 * 1024

ATOM_FEED = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<feed xmlns="http://www.w3.org/2005/Atom">'
    '<title>Security Advisories</title>'
    '<link href="/"/>'
    '<id>urn:feed:capture-test</id>'
    '<updated>2026-12-04T00:00:00Z</updated>'
    '<entry>'
    '<id>urn:adv:1</id>'
    '<title>First advisory</title>'
    '<updated>2026-12-04T01:00:00Z</updated>'
    '<link href="entries/1.html"/>'
    '<summary>Advisory body.</summary>'
    '</entry>'
    '</feed>'
).encode('utf-8')

ILLFORMED = b'<feed><entry><title>broken</title></entry>'  # missing closing


def gzip_layer(data):
    return gzip.compress(data)


def zlib_layer(data):
    return zlib.compress(data)


def raw_deflate_layer(data):
    compressor = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return compressor.compress(data) + compressor.flush()


def build_layered(plain, codings):
    """Build a wire body by applying *codings* in table order to *plain*.

    The capture decoder peels layers in reverse table order, so the wire
    is produced by applying the table entries forward.
    """

    data = plain
    for coding in codings:
        if coding == 'gzip':
            data = gzip_layer(data)
        elif coding == 'deflate':
            data = zlib_layer(data)
        elif coding == 'raw-deflate':
            data = raw_deflate_layer(data)
        else:  # pragma: no cover - test bug
            raise AssertionError(coding)
    return data


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


class CaptureHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    # path -> dict(status=, headers=[(name, value), ...], body=b'',
    #               mode='normal'|'truncate'|'oversized')
    routes = {}

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split('?', 1)[0]
        route = self.routes.get(path)
        if route is None:
            self.reply(404, [('Content-Type', 'text/plain')], b'not found')
            return
        status = route.get('status', 200)
        headers = list(route.get('headers', []))
        body = route.get('body', b'')
        mode = route.get('mode', 'normal')
        if mode == 'truncate':
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header('Content-Length', '100')
            self.end_headers()
            try:
                self.wfile.write(b'short')
                self.wfile.flush()
            except OSError:
                pass
            self.close_connection = True
            return
        if mode == 'oversized-wire':
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            try:
                # Write in chunks so a client that gives up early does not
                # raise inside the handler in a way that kills the server.
                for offset in range(0, len(body), 64 * 1024):
                    self.wfile.write(body[offset:offset + 64 * 1024])
                    self.wfile.flush()
            except OSError:
                pass
            return
        self.reply(status, headers, body)

    def reply(self, status, headers, body):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except OSError:
                pass


class CaptureServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.httpd = http.server.HTTPServer((HOST, 0), CaptureHandler)
        self.port = self.httpd.server_address[1]

    def run(self):
        self.httpd.serve_forever()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def url(self, path):
        return 'http://%s:%d%s' % (HOST, self.port, path)


class CaptureTestBase(unittest.TestCase):
    server = None

    @classmethod
    def setUpClass(cls):
        cls.server = CaptureServer()
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        CaptureHandler.routes = {}
        self.tmpdir = tempfile.mkdtemp(prefix='feedparser-capture-test-')
        self.capture_path = os.path.join(self.tmpdir, 'capture.json')

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def route(self, path, **kwargs):
        CaptureHandler.routes[path] = kwargs

    def capture(self, path, **kwargs):
        return feedparser.parse(self.server.url(path), capture=self.capture_path, **kwargs)

    def read_archive(self):
        with open(self.capture_path, 'rb') as fp:
            return json.loads(fp.read().decode('utf-8'))


class HappyPathTests(CaptureTestBase):
    def test_plain_feed_round_trip(self):
        self.route('/feed', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
        ], body=ATOM_FEED)
        result = self.capture('/feed')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['version'], 'atom10')
        self.assertEqual([e['title'] for e in result['entries']], ['First advisory'])
        self.assertEqual(result['href'], self.server.url('/feed'))
        self.assertEqual(result['wire_sha256'], sha256_hex(ATOM_FEED))
        self.assertEqual(result['decoded_sha256'], sha256_hex(ATOM_FEED))

        replayed = feedparser.parse_capture(self.capture_path)
        self.assertFalse(replayed['bozo'], replayed.get('bozo_exception'))
        self.assertEqual(replayed['entries'][0]['title'], 'First advisory')
        self.assertEqual(replayed['href'], self.server.url('/feed'))
        self.assertEqual(replayed['wire_sha256'], result['wire_sha256'])
        self.assertEqual(replayed['decoded_sha256'], result['decoded_sha256'])
        # Repeated reads are identical.
        again = feedparser.parse_capture(self.capture_path)
        self.assertEqual(dict(replayed), dict(again))

        envelope = self.read_archive()
        self.assertEqual(envelope['format'], 'feedparser-capture')
        self.assertEqual(envelope['version'], 1)
        self.assertEqual(envelope['final_url'], self.server.url('/feed'))
        self.assertIn(
            ['Content-Type', 'application/atom+xml; charset=utf-8'],
            envelope['headers'],
        )
        self.assertEqual(base64.b64decode(envelope['body_b64'], validate=True), ATOM_FEED)

    def test_gzip_single_layer(self):
        wire = gzip_layer(ATOM_FEED)
        self.route('/gzip', headers=[
            ('Content-Type', 'application/rss+xml; charset=utf-8'),
            ('Content-Encoding', 'gzip'),
        ], body=wire)
        result = self.capture('/gzip')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['entries'][0]['title'], 'First advisory')
        self.assertEqual(result['wire_sha256'], sha256_hex(wire))
        self.assertEqual(result['decoded_sha256'], sha256_hex(ATOM_FEED))
        replayed = feedparser.parse_capture(self.capture_path)
        self.assertEqual(replayed['wire_sha256'], sha256_hex(wire))
        self.assertEqual(replayed['decoded_sha256'], sha256_hex(ATOM_FEED))
        self.assertEqual(replayed['entries'][0]['title'], 'First advisory')

    def test_deflate_zlib_and_raw_variants(self):
        for name, encoder, header_value in (
            ('zlib', zlib_layer, 'deflate'),
            ('raw', raw_deflate_layer, 'deflate'),
        ):
            path = '/deflate-' + name
            wire = encoder(ATOM_FEED)
            self.route(path, headers=[
                ('Content-Type', 'application/xml; charset=utf-8'),
                ('Content-Encoding', header_value),
            ], body=wire)
            result = self.capture(path)
            self.assertFalse(result['bozo'], result.get('bozo_exception'))
            self.assertEqual(result['entries'][0]['id'], 'urn:adv:1')
            self.assertEqual(result['decoded_sha256'], sha256_hex(ATOM_FEED))
            replayed = feedparser.parse_capture(self.capture_path)
            self.assertEqual(replayed['decoded_sha256'], sha256_hex(ATOM_FEED))

    def test_two_layers_comma_in_one_header(self):
        codings = ['gzip', 'deflate']
        wire = build_layered(ATOM_FEED, codings)
        self.route('/two-comma', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Encoding', 'gzip, deflate'),
        ], body=wire)
        result = self.capture('/two-comma')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['entries'][0]['summary'], 'Advisory body.')
        self.assertEqual(result['wire_sha256'], sha256_hex(wire))
        self.assertEqual(result['decoded_sha256'], sha256_hex(ATOM_FEED))
        replayed = feedparser.parse_capture(self.capture_path)
        self.assertEqual(replayed['entries'][0]['summary'], 'Advisory body.')
        self.assertEqual(replayed['wire_sha256'], sha256_hex(wire))

    def test_two_layers_separate_header_lines(self):
        codings = ['gzip', 'deflate']
        wire = build_layered(ATOM_FEED, codings)
        self.route('/two-lines', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Encoding', 'gzip'),
            ('Content-Encoding', 'deflate'),
        ], body=wire)
        result = self.capture('/two-lines')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['decoded_sha256'], sha256_hex(ATOM_FEED))
        envelope = self.read_archive()
        self.assertEqual(
            [v for n, v in envelope['headers'] if n == 'Content-Encoding'],
            ['gzip', 'deflate'],
        )
        self.assertEqual(
            capture_module.parse_coding_table(envelope['headers']),
            ['gzip', 'deflate'],
        )

    def test_coding_names_trimmed_and_case_insensitive(self):
        codings = ['gzip', 'deflate']
        wire = build_layered(ATOM_FEED, codings)
        self.route('/case', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Encoding', '  GZIP ,  Deflate  '),
        ], body=wire)
        result = self.capture('/case')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['decoded_sha256'], sha256_hex(ATOM_FEED))

    def test_four_layers_accepted(self):
        codings = ['gzip', 'deflate', 'gzip', 'deflate']
        wire = build_layered(ATOM_FEED, codings)
        self.route('/four', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Encoding', ','.join(codings)),
        ], body=wire)
        result = self.capture('/four')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['decoded_sha256'], sha256_hex(ATOM_FEED))

    def test_redirect_final_url_is_archived(self):
        self.route('/redirect', status=302, headers=[('Location', '/feed')], body=b'')
        self.route('/feed', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
        ], body=ATOM_FEED)
        result = self.capture('/redirect')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['href'], self.server.url('/feed'))
        envelope = self.read_archive()
        self.assertEqual(envelope['final_url'], self.server.url('/feed'))
        replayed = feedparser.parse_capture(self.capture_path)
        self.assertEqual(replayed['href'], self.server.url('/feed'))

    def test_content_location_drives_relative_links(self):
        self.route('/feeds/adv.xml', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Location', 'http://%s:%d/archive/cl.xml' % (HOST, self.server.port)),
        ], body=ATOM_FEED)
        result = self.capture('/feeds/adv.xml')
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(
            result['entries'][0]['link'],
            'http://%s:%d/archive/entries/1.html' % (HOST, self.server.port),
        )
        replayed = feedparser.parse_capture(self.capture_path)
        self.assertEqual(
            replayed['entries'][0]['link'],
            'http://%s:%d/archive/entries/1.html' % (HOST, self.server.port),
        )

    def test_relative_links_resolve_against_final_url_without_content_location(self):
        self.route('/feeds/adv.xml', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
        ], body=ATOM_FEED)
        result = self.capture('/feeds/adv.xml')
        self.assertEqual(
            result['entries'][0]['link'],
            'http://%s:%d/feeds/entries/1.html' % (HOST, self.server.port),
        )
        replayed = feedparser.parse_capture(self.capture_path)
        self.assertEqual(
            replayed['entries'][0]['link'],
            'http://%s:%d/feeds/entries/1.html' % (HOST, self.server.port),
        )


class FailureTests(CaptureTestBase):
    def assert_raises_value_error(self, path, **kwargs):
        before = None
        if os.path.exists(self.capture_path):
            with open(self.capture_path, 'rb') as fp:
                before = fp.read()
        with self.assertRaises(ValueError):
            self.capture(path, **kwargs)
        if before is not None:
            with open(self.capture_path, 'rb') as fp:
                self.assertEqual(fp.read(), before)
        return before

    def test_status_404_and_500_raise(self):
        self.route('/missing', status=404, headers=[('Content-Type', 'text/plain')], body=b'nope')
        self.assert_raises_value_error('/missing')
        self.route('/boom', status=500, headers=[], body=b'err')
        self.assert_raises_value_error('/boom')

    def test_redirect_to_error_status_raises(self):
        self.route('/redir-404', status=302, headers=[('Location', '/missing')], body=b'')
        self.route('/missing', status=404, headers=[], body=b'')
        self.assert_raises_value_error('/redir-404')

    def test_empty_body_raises(self):
        self.route('/empty', headers=[('Content-Type', 'application/atom+xml')], body=b'')
        self.assert_raises_value_error('/empty')

    def test_bozo_document_raises_and_keeps_old_archive(self):
        # First collect a good archive.
        self.route('/good', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
        ], body=ATOM_FEED)
        good = self.capture('/good')
        self.assertFalse(good['bozo'])
        with open(self.capture_path, 'rb') as fp:
            good_bytes = fp.read()

        # Then a bozo document on the same capture path.
        self.route('/bad', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
        ], body=ILLFORMED)
        with self.assertRaises(ValueError):
            self.capture('/bad')
        with open(self.capture_path, 'rb') as fp:
            self.assertEqual(fp.read(), good_bytes)
        replayed = feedparser.parse_capture(self.capture_path)
        self.assertEqual(replayed['entries'][0]['title'], 'First advisory')

    def test_truncated_response_raises(self):
        self.route('/trunc', headers=[('Content-Type', 'application/atom+xml')],
                   body=b'', mode='truncate')
        self.assert_raises_value_error('/trunc')

    def test_connection_refused_raises_value_error(self):
        dead = socket.socket()
        dead.bind((HOST, 0))
        port = dead.getsockname()[1]
        dead.close()
        with self.assertRaises(ValueError):
            feedparser.parse('http://%s:%d/feed' % (HOST, port),
                             capture=self.capture_path)
        self.assertFalse(os.path.exists(self.capture_path))

    def test_unknown_encoding_raises(self):
        self.route('/br', headers=[
            ('Content-Type', 'application/atom+xml'),
            ('Content-Encoding', 'br'),
        ], body=b'\x00\x00')
        self.assert_raises_value_error('/br')

    def test_empty_coding_token_raises(self):
        for header in ('gzip,', ',gzip', 'gzip,,deflate', '   '):
            self.route('/empty-coding', headers=[
                ('Content-Type', 'application/atom+xml'),
                ('Content-Encoding', header),
            ], body=b'whatever')
            with self.assertRaises(ValueError):
                self.capture('/empty-coding')

    def test_more_than_four_layers_raises(self):
        self.route('/five', headers=[
            ('Content-Type', 'application/atom+xml'),
            ('Content-Encoding', 'gzip,gzip,gzip,gzip,gzip'),
        ], body=b'x')
        self.assert_raises_value_error('/five')

    def test_incomplete_gzip_raises(self):
        wire = gzip_layer(ATOM_FEED)[:-8]
        self.route('/bad-gzip', headers=[
            ('Content-Type', 'application/atom+xml'),
            ('Content-Encoding', 'gzip'),
        ], body=wire)
        self.assert_raises_value_error('/bad-gzip')

    def test_garbage_gzip_raises(self):
        self.route('/garbage-gzip', headers=[
            ('Content-Type', 'application/atom+xml'),
            ('Content-Encoding', 'gzip'),
        ], body=b'this is not gzip data at all')
        self.assert_raises_value_error('/garbage-gzip')

    def test_capture_requires_http_url(self):
        with self.assertRaises(ValueError):
            feedparser.parse(ATOM_FEED, capture=self.capture_path)
        with self.assertRaises(ValueError):
            feedparser.parse('/etc/hosts', capture=self.capture_path)

    def test_archive_write_error_is_oserror(self):
        bad_path = os.path.join(self.tmpdir, 'no-such-directory', 'capture.json')
        self.route('/feed', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
        ], body=ATOM_FEED)
        with self.assertRaises(OSError):
            feedparser.parse(self.server.url('/feed'), capture=bad_path)

    def test_parse_capture_missing_file_is_oserror(self):
        with self.assertRaises(OSError):
            feedparser.parse_capture(os.path.join(self.tmpdir, 'missing.json'))


class ArchiveCorruptionTests(CaptureTestBase):
    def setUp(self):
        super().setUp()
        self.route('/feed', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
        ], body=ATOM_FEED)
        self.good = self.capture('/feed')

    def _corrupt_and_expect_value_error(self, mutate):
        archive = self.capture_path
        with open(archive, 'rb') as fp:
            data = fp.read()
        mutate(archive, data)
        with self.assertRaises(ValueError):
            feedparser.parse_capture(archive)

    def test_truncated_file(self):
        def mutate(path, data):
            with open(path, 'wb') as fp:
                fp.write(data[: len(data) // 2])
        self._corrupt_and_expect_value_error(mutate)

    def test_garbage_bytes(self):
        def mutate(path, data):
            with open(path, 'wb') as fp:
                fp.write(b'\x00\x01\x02not a json archive' * 10)
        self._corrupt_and_expect_value_error(mutate)

    def test_appended_trailing_bytes(self):
        def mutate(path, data):
            with open(path, 'ab') as fp:
                fp.write(b'{' + b'x' * 20)
        self._corrupt_and_expect_value_error(mutate)

    def test_body_byte_flip_detected_by_checksum(self):
        envelope = self.read_archive()
        body = bytearray(base64.b64decode(envelope['body_b64']))
        body[0] ^= 0xFF
        envelope['body_b64'] = base64.b64encode(bytes(body)).decode('ascii')
        with open(self.capture_path, 'w', encoding='utf-8') as fp:
            json.dump(envelope, fp)
        with self.assertRaises(ValueError):
            feedparser.parse_capture(self.capture_path)

    def test_missing_final_url(self):
        envelope = self.read_archive()
        del envelope['final_url']
        with open(self.capture_path, 'w', encoding='utf-8') as fp:
            json.dump(envelope, fp)
        with self.assertRaises(ValueError):
            feedparser.parse_capture(self.capture_path)

    def test_bad_format_marker(self):
        envelope = self.read_archive()
        envelope['format'] = 'something-else'
        with open(self.capture_path, 'w', encoding='utf-8') as fp:
            json.dump(envelope, fp)
        with self.assertRaises(ValueError):
            feedparser.parse_capture(self.capture_path)


class SizeLimitTests(unittest.TestCase):
    def test_wire_exactly_16mib_allowed_at_fetch_layer(self):
        server = CaptureServer()
        server.start()
        try:
            body = b'A' * capture_module.MAX_BODY_SIZE
            CaptureHandler.routes['/exact'] = {
                'status': 200,
                'headers': [('Content-Type', 'application/octet-stream')],
                'body': body,
            }
            final_url, headers, wire = capture_module._fetch_wire(server.url('/exact'))
            self.assertEqual(len(wire), capture_module.MAX_BODY_SIZE)
        finally:
            server.stop()

    def test_wire_over_16mib_rejected_streamingly(self):
        server = CaptureServer()
        server.start()
        try:
            body = b'A' * (capture_module.MAX_BODY_SIZE + 64 * 1024)
            CaptureHandler.routes['/big'] = {
                'status': 200,
                'headers': [('Content-Type', 'application/octet-stream')],
                'body': body,
                'mode': 'oversized-wire',
            }
            with self.assertRaises(ValueError):
                capture_module._fetch_wire(server.url('/big'))
        finally:
            server.stop()

    def test_layer_output_exactly_16mib_passes(self):
        plain = b'0' * capture_module.MAX_BODY_SIZE
        wire = zlib_layer(plain)
        decoded = capture_module.decode_content(
            [('Content-Encoding', 'deflate')], wire)
        self.assertEqual(len(decoded), capture_module.MAX_BODY_SIZE)

    def test_layer_output_over_16mib_fails_without_full_decompression(self):
        # A tiny compressed stream expanding well past the cap (zip bomb).
        plain = b'0' * (capture_module.MAX_BODY_SIZE + 10 * MIB)
        wire = zlib_layer(plain)
        self.assertLess(len(wire), 100 * 1024)
        with self.assertRaises(ValueError):
            capture_module.decode_content(
                [('Content-Encoding', 'deflate')], wire)
        gzip_wire = gzip_layer(plain)
        with self.assertRaises(ValueError):
            capture_module.decode_content(
                [('Content-Encoding', 'gzip')], gzip_wire)

    def test_five_layers_rejected_before_decoding(self):
        with self.assertRaises(ValueError):
            capture_module.decode_content(
                [('Content-Encoding', 'gzip,gzip,gzip,gzip,gzip')], b'x')


def _capture_process_worker(url, capture_path, queue):
    """Module-level worker: collect one URL into the shared capture path."""

    try:
        result = feedparser.parse(url, capture=capture_path)
        queue.put({
            'ok': True,
            'url': url,
            'href': result['href'],
            'wire_sha256': result['wire_sha256'],
            'decoded_sha256': result['decoded_sha256'],
            'titles': [entry['title'] for entry in result['entries']],
        })
    except BaseException as error:  # report any failure back to the parent
        queue.put({'ok': False, 'url': url,
                   'error': '%s: %s' % (type(error).__name__, error)})


class ConcurrencyProcessTests(CaptureTestBase):
    """Two processes collecting the same path concurrently.

    Each process must return parse/digests for its own response; a
    reader of the archive must observe one complete successful result.
    """

    def test_two_processes_same_path(self):
        feed_a = ATOM_FEED.replace(b'First advisory', b'Process A advisory')
        feed_b = ATOM_FEED.replace(b'First advisory', b'Process B advisory')
        wire_a = gzip_layer(feed_a)
        wire_b = zlib_layer(feed_b)
        self.route('/proc-a', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Encoding', 'gzip'),
        ], body=wire_a)
        self.route('/proc-b', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Encoding', 'deflate'),
        ], body=wire_b)

        context = multiprocessing.get_context('fork')
        queue = context.Queue()
        processes = [
            context.Process(target=_capture_process_worker,
                            args=(self.server.url('/proc-a'), self.capture_path, queue)),
            context.Process(target=_capture_process_worker,
                            args=(self.server.url('/proc-b'), self.capture_path, queue)),
        ]
        for proc in processes:
            proc.start()
        for proc in processes:
            proc.join(timeout=60)
            self.assertEqual(proc.exitcode, 0,
                             'worker process exited with %r' % proc.exitcode)

        infos = [queue.get(timeout=10) for _ in processes]
        self.assertTrue(all(info['ok'] for info in infos), infos)
        by_url = {info['url']: info for info in infos}
        expectations = {
            self.server.url('/proc-a'): (wire_a, feed_a, 'A'),
            self.server.url('/proc-b'): (wire_b, feed_b, 'B'),
        }
        for url, (wire, plain, label) in expectations.items():
            info = by_url[url]
            self.assertEqual(info['wire_sha256'], sha256_hex(wire), label)
            self.assertEqual(info['decoded_sha256'], sha256_hex(plain), label)
            self.assertEqual(info['titles'], ['Process %s advisory' % label])

        # The archive is one complete successful result (A or B).
        replayed = feedparser.parse_capture(self.capture_path)
        known = {
            sha256_hex(wire_a): ('A', feed_a),
            sha256_hex(wire_b): ('B', feed_b),
        }
        archive_wire = replayed['wire_sha256']
        self.assertIn(archive_wire, known)
        label, plain = known[archive_wire]
        self.assertEqual(replayed['decoded_sha256'], sha256_hex(plain))
        self.assertEqual(
            replayed['entries'][0]['title'],
            'Process %s advisory' % label,
        )


class LegacyBehaviorTests(CaptureTestBase):
    def test_parse_without_capture_uses_original_path(self):
        # The old lenient single-layer behavior must remain untouched.
        wire = gzip_layer(ATOM_FEED)
        self.route('/gzip', headers=[
            ('Content-Type', 'application/atom+xml; charset=utf-8'),
            ('Content-Encoding', 'gzip'),
        ], body=wire)
        result = feedparser.parse(self.server.url('/gzip'))
        self.assertFalse(result['bozo'], result.get('bozo_exception'))
        self.assertEqual(result['entries'][0]['title'], 'First advisory')
        self.assertFalse(os.path.exists(self.capture_path))


if __name__ == '__main__':
    unittest.main(verbosity=2)
