# Tests for feedparser.parse(..., atom_withdrawals=True) and feedparser.AdvisoryStore.
# Copyright 2010-2025 Kurt McKee <contactme@kurtmckee.org>
# All rights reserved.
#
# This file is part of feedparser.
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

"""Tests for Atom 1.0 withdrawal parsing and the advisory store.

The HTTP tests reuse the repository's fixtures (``tests/http``,
``tests/compression``, ``tests/wellformed/atom10``) plus the
withdrawals-specific fixtures in ``tests/withdrawals``, served by a
fixture server that mirrors ``tests/runtests.py``: ``Header:`` lines in
a fixture become response headers, and a request whose
``If-None-Match``/``If-Modified-Since`` matches a fixture's
``ETag``/``Last-Modified`` is answered with 304.
"""

import http.server
import os
import posixpath
import re
import tempfile
import threading
import unittest

import feedparser

HOST = '127.0.0.1'
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_fixture(relative_path):
    with open(os.path.join(ROOT, relative_path), 'rb') as fp:
        return fp.read()


def make_document(records):
    """Build an Atom 1.0 withdrawals document from compact record tuples."""

    parts = [
        '<feed xmlns="http://www.w3.org/2005/Atom" '
        'xmlns:at="http://purl.org/atompub/tombstones/1.0">'
    ]
    for record in records:
        kind, advisory_id, when = record[:3]
        if kind == 'entry':
            title = record[3] if len(record) > 3 else advisory_id
            parts.append(
                '<entry><id>%s</id><updated>%s</updated>'
                '<title>%s</title></entry>' % (advisory_id, when, title)
            )
        else:
            parts.append(
                '<at:deleted-entry ref="%s" when="%s"/>' % (advisory_id, when)
            )
    parts.append('</feed>')
    return ''.join(parts).encode('utf-8')


class WithdrawalsRequestHandler(http.server.BaseHTTPRequestHandler):
    """Serve repository fixtures and programmable dynamic endpoints."""

    headers_re = re.compile(br"^Header:\s+([^:]+):(.+)$", re.MULTILINE)
    requests = []  # (path, if-none-match) pairs, in order
    dynamic = {}  # path -> (status, headers, body)

    @classmethod
    def reset(cls):
        cls.requests = []
        cls.dynamic = {}

    def do_GET(self):
        if_none_match = self.headers.get('If-None-Match')
        self.requests.append((self.path, if_none_match))
        parsed = posixpath.normpath(self.path).lstrip('/')
        if self.path in self.dynamic:
            status, headers, body = self.dynamic[self.path]
            self.reply(status, headers, body)
            return
        if self.path == '/dynamic/redirect':
            self.reply(302, {'Location': '/dynamic/target'}, b'')
            return
        if self.path == '/dynamic/always-304':
            self.reply(304, {}, b'')
            return
        path = os.path.join(ROOT, parsed)
        if not (
                parsed.startswith('tests/')
                and '..' not in parsed.split('/')
                and os.path.isfile(path)
        ):
            self.reply(404, {}, b'not found')
            return
        with open(path, 'rb') as fp:
            blob = fp.read()
        if parsed.startswith('tests/compression') or parsed.endswith('.gz'):
            headers = {
                'Content-Encoding': 'gzip' if parsed.endswith('gz') else 'deflate',
            }
            body = blob
        else:
            headers = {
                key.decode('utf-8'): value.decode('utf-8').strip()
                for key, value in self.headers_re.findall(blob)
            }
            body = blob
        # Mirror tests/runtests.py: answer 304 to matching conditional requests.
        if (
                self.headers.get('If-Modified-Since') == headers.get('Last-Modified', 'nom')
                or if_none_match == headers.get('ETag', 'nomatch')
        ):
            self.reply(304, {}, b'')
            return
        # Fixtures may declare their status with a `Header: Status:` line.
        status = int(headers.pop('Status', 200))
        self.reply(status, headers, body if status == 200 else b'')

    def reply(self, status, headers, body):
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *args):
        pass


class FixtureServer(threading.Thread):
    def __init__(self):
        threading.Thread.__init__(self)
        self.daemon = True
        self.httpd = http.server.HTTPServer((HOST, 0), WithdrawalsRequestHandler)
        self.port = self.httpd.server_address[1]

    def run(self):
        self.httpd.serve_forever()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def url(self, path):
        return 'http://%s:%s%s' % (HOST, self.port, path)


class ParseWithdrawalsBytesTest(unittest.TestCase):
    def test_entries_keep_original_fields_and_withdrawals_are_listed(self):
        result = feedparser.parse(read_fixture('tests/withdrawals/basic.xml'),
                                  atom_withdrawals=True)
        self.assertEqual(
            [entry['id'] for entry in result['entries']],
            ['urn:example:adv-1', 'urn:example:adv-3'],
        )
        entry = result['entries'][0]
        self.assertEqual(entry['updated'], '2026-01-01T00:00:00Z')
        self.assertEqual(entry['title'], 'First advisory')
        self.assertEqual(entry['summary'], 'The first advisory body.')
        self.assertEqual(
            entry['updated_parsed'],
            (2026, 1, 1, 0, 0, 0, 3, 1, 0),
        )
        self.assertEqual(
            result['withdrawals'],
            [{'ref': 'urn:example:adv-2', 'when': '2026-01-02T03:04:05Z'}],
        )

    def test_withdrawals_follow_document_order(self):
        document = make_document([
            ('withdrawal', 'urn:w:1', '2026-01-01T00:00:00Z'),
            ('entry', 'urn:e:1', '2026-01-02T00:00:00Z'),
            ('withdrawal', 'urn:w:2', '2026-01-03T00:00:00Z'),
            ('withdrawal', 'urn:w:1', '2026-01-04T00:00:00Z'),
        ])
        result = feedparser.parse(document, atom_withdrawals=True)
        self.assertEqual(
            result['withdrawals'],
            [
                {'ref': 'urn:w:1', 'when': '2026-01-01T00:00:00Z'},
                {'ref': 'urn:w:2', 'when': '2026-01-03T00:00:00Z'},
                {'ref': 'urn:w:1', 'when': '2026-01-04T00:00:00Z'},
            ],
        )

    def test_ids_are_stripped_and_case_sensitive(self):
        result = feedparser.parse(read_fixture('tests/withdrawals/whitespace_ids.xml'),
                                  atom_withdrawals=True)
        self.assertEqual(
            [entry['id'] for entry in result['entries']],
            ['urn:example:padded', 'urn:example:Case', 'urn:example:case'],
        )
        self.assertEqual(
            result['withdrawals'],
            [{'ref': 'urn:example:spaced', 'when': '2026-04-04T00:00:00Z'}],
        )

    def test_only_feed_level_deleted_entries_are_withdrawals(self):
        result = feedparser.parse(read_fixture('tests/withdrawals/nested_deleted_entry.xml'),
                                  atom_withdrawals=True)
        self.assertEqual(
            result['withdrawals'],
            [{'ref': 'urn:example:direct', 'when': '2026-05-03T00:00:00Z'}],
        )

    def test_atom_fixture_missing_updated_is_rejected(self):
        # tests/wellformed/atom10/entry_id.xml has an id but no updated.
        with self.assertRaises(ValueError):
            feedparser.parse(read_fixture('tests/wellformed/atom10/entry_id.xml'),
                             atom_withdrawals=True)

    def test_invalid_documents_are_rejected(self):
        fixtures = [
            'missing_id.xml',
            'duplicate_id.xml',
            'empty_id.xml',
            'missing_updated.xml',
            'duplicate_updated.xml',
            'bad_updated_offset.xml',
            'invalid_updated_date.xml',
            'missing_ref.xml',
            'empty_ref.xml',
            'missing_when.xml',
            'bad_when.xml',
            'not_atom.xml',
            'illformed.xml',
        ]
        for fixture in fixtures:
            with self.subTest(fixture=fixture):
                with self.assertRaises(ValueError):
                    feedparser.parse(
                        read_fixture('tests/withdrawals/' + fixture),
                        atom_withdrawals=True,
                    )

    def test_unsupported_inputs_are_rejected(self):
        for data in (
                'not-a-url',
                'ftp://example.com/feed.atom',
                'feed:http://example.com/feed.atom',
                '/etc/passwd',
                None,
                42,
                object(),
        ):
            with self.subTest(data=repr(data)):
                with self.assertRaises(ValueError):
                    feedparser.parse(data, atom_withdrawals=True)
        with self.assertRaises(ValueError):
            feedparser.parse(__file__, atom_withdrawals=True)
        with open(__file__, 'rb') as fileobj:
            with self.assertRaises(ValueError):
                feedparser.parse(fileobj, atom_withdrawals=True)

    def test_normal_parse_is_unchanged(self):
        data = read_fixture('tests/withdrawals/basic.xml')
        result = feedparser.parse(data)
        self.assertIn('entries', result)
        self.assertNotIn('withdrawals', result)
        self.assertEqual(len(result['entries']), 2)
        # A non-Atom document still parses normally.
        rss = feedparser.parse(read_fixture('tests/withdrawals/not_atom.xml'))
        self.assertEqual(len(rss['entries']), 1)


class ParseWithdrawalsHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer()
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        WithdrawalsRequestHandler.reset()

    def url(self, path):
        return self.server.url(path)

    def test_200_response_is_parsed(self):
        result = feedparser.parse(self.url('/tests/withdrawals/basic.xml'),
                                  atom_withdrawals=True)
        self.assertEqual(result['status'], 200)
        self.assertEqual(len(result['entries']), 2)
        self.assertEqual(len(result['withdrawals']), 1)

    def test_etag_response_header_is_exposed(self):
        result = feedparser.parse(self.url('/tests/withdrawals/with_etag.xml'),
                                  atom_withdrawals=True)
        self.assertEqual(result['status'], 200)
        self.assertEqual(result['etag'], '"advisory-v1"')

    def test_if_none_match_is_sent_and_304_returns_empty_lists(self):
        result = feedparser.parse(
            self.url('/tests/withdrawals/with_etag.xml'),
            etag='"advisory-v1"',
            atom_withdrawals=True,
        )
        self.assertEqual(result['status'], 304)
        self.assertEqual(result['entries'], [])
        self.assertEqual(result['withdrawals'], [])
        self.assertEqual(
            WithdrawalsRequestHandler.requests,
            [('/tests/withdrawals/with_etag.xml', '"advisory-v1"')],
        )

    def test_repository_304_fixture(self):
        result = feedparser.parse(
            self.url('/tests/http/http_status_304.xml'),
            etag='"abc123"',
            atom_withdrawals=True,
        )
        self.assertEqual(result['status'], 304)
        self.assertEqual(result['entries'], [])
        self.assertEqual(result['withdrawals'], [])

    def test_304_without_if_none_match_is_rejected(self):
        with self.assertRaises(ValueError):
            feedparser.parse(self.url('/dynamic/always-304'), atom_withdrawals=True)

    def test_redirects_are_refused_and_not_followed(self):
        for fixture in (
                'http_status_301.xml',
                'http_status_302.xml',
                'http_status_303.xml',
                'http_status_307.xml',
        ):
            with self.subTest(fixture=fixture):
                with self.assertRaises(ValueError):
                    feedparser.parse(self.url('/tests/http/' + fixture),
                                     atom_withdrawals=True)
        # The redirect target was never requested.
        requested = [path for path, _ in WithdrawalsRequestHandler.requests]
        self.assertNotIn('/tests/http/target.xml', requested)

    def test_dynamic_redirect_is_not_followed(self):
        with self.assertRaises(ValueError):
            feedparser.parse(self.url('/dynamic/redirect'), atom_withdrawals=True)
        requested = [path for path, _ in WithdrawalsRequestHandler.requests]
        self.assertEqual(requested, ['/dynamic/redirect'])

    def test_other_statuses_are_rejected(self):
        with self.assertRaises(ValueError):
            feedparser.parse(self.url('/tests/http/http_status_404.xml'),
                             atom_withdrawals=True)

    def test_connection_errors_are_rejected(self):
        # Nothing listens on the redirect fixtures' hardcoded port 8097.
        with self.assertRaises(ValueError):
            feedparser.parse('http://127.0.0.1:1/none', atom_withdrawals=True)

    def test_gzip_and_deflate_responses_are_decompressed(self):
        result = feedparser.parse(self.url('/tests/withdrawals/gzip.xml.gz'),
                                  atom_withdrawals=True)
        self.assertEqual([entry['id'] for entry in result['entries']],
                         ['urn:example:gzipped'])
        self.assertEqual(len(result['withdrawals']), 1)
        # The repository's compression fixtures hold an empty Atom feed.
        for fixture in ('gzip.gz', 'deflate.z'):
            with self.subTest(fixture=fixture):
                result = feedparser.parse(
                    self.url('/tests/compression/' + fixture),
                    atom_withdrawals=True,
                )
                self.assertEqual(result['entries'], [])
                self.assertEqual(result['withdrawals'], [])

    def test_corrupt_gzip_is_rejected(self):
        with self.assertRaises(ValueError):
            feedparser.parse(self.url('/tests/compression/gzip-struct-error.gz'),
                             atom_withdrawals=True)


class AdvisoryStoreTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, 'advisories.json')
        self.store = feedparser.AdvisoryStore(self.path)

    def tearDown(self):
        self.directory.cleanup()

    def test_apply_returns_none(self):
        self.assertIsNone(
            self.store.apply('sub', make_document([
                ('entry', 'urn:a', '2026-01-01T00:00:00Z'),
            ]))
        )

    def test_source_must_be_a_non_empty_string(self):
        document = make_document([('entry', 'urn:a', '2026-01-01T00:00:00Z')])
        for source in ('', None, 42, b'bytes'):
            with self.subTest(source=repr(source)):
                with self.assertRaises(ValueError):
                    self.store.apply(source, document)

    def test_data_must_be_bytes_or_http_url(self):
        for data in ('not-a-url', 'ftp://example.com/x', None, 42):
            with self.subTest(data=repr(data)):
                with self.assertRaises(ValueError):
                    self.store.apply('sub', data)

    def test_snapshot_of_unknown_subscription_is_empty(self):
        self.assertEqual(
            self.store.snapshot('unknown'),
            {'active': {}, 'withdrawn': {}},
        )

    def test_apply_and_snapshot(self):
        self.store.apply('sub', read_fixture('tests/withdrawals/basic.xml'))
        snapshot = self.store.snapshot('sub')
        self.assertEqual(
            sorted(snapshot['active']),
            ['urn:example:adv-1', 'urn:example:adv-3'],
        )
        self.assertEqual(
            snapshot['active']['urn:example:adv-1']['title'],
            'First advisory',
        )
        self.assertEqual(
            snapshot['withdrawn'],
            {'urn:example:adv-2': '2026-01-02T03:04:05Z'},
        )

    def test_subscriptions_are_independent(self):
        self.store.apply('one', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z'),
        ]))
        self.store.apply('two', make_document([
            ('withdrawal', 'urn:a', '2026-01-01T00:00:00Z'),
        ]))
        self.assertEqual(sorted(self.store.snapshot('one')['active']), ['urn:a'])
        self.assertEqual(
            self.store.snapshot('two')['withdrawn'],
            {'urn:a': '2026-01-01T00:00:00Z'},
        )

    def test_later_timestamp_wins(self):
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-02T00:00:00Z', 'new'),
        ]))
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z', 'old'),
        ]))
        self.assertEqual(
            self.store.snapshot('sub')['active']['urn:a']['title'],
            'new',
        )

    def test_withdrawal_wins_same_second(self):
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z'),
        ]))
        self.store.apply('sub', make_document([
            ('withdrawal', 'urn:a', '2026-01-01T00:00:00Z'),
        ]))
        snapshot = self.store.snapshot('sub')
        self.assertNotIn('urn:a', snapshot['active'])
        self.assertEqual(
            snapshot['withdrawn'],
            {'urn:a': '2026-01-01T00:00:00Z'},
        )

    def test_entry_tie_keeps_first_committer(self):
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z', 'first'),
        ]))
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z', 'second'),
        ]))
        self.assertEqual(
            self.store.snapshot('sub')['active']['urn:a']['title'],
            'first',
        )

    def test_document_records_apply_in_order(self):
        self.store.apply('sub', read_fixture('tests/withdrawals/interleaved.xml'))
        snapshot = self.store.snapshot('sub')
        # Entry then withdrawal in the same second: the withdrawal stands.
        self.assertEqual(
            snapshot['withdrawn'],
            {'urn:example:same': '2026-03-01T00:00:00Z'},
        )
        # Two entries for one id: the later timestamp wins.
        self.assertEqual(
            snapshot['active']['urn:example:pair']['title'],
            'Later',
        )

    def test_unknown_id_can_be_withdrawn(self):
        self.store.apply('sub', make_document([
            ('withdrawal', 'urn:ghost', '2026-01-01T00:00:00Z'),
        ]))
        self.assertEqual(
            self.store.snapshot('sub')['withdrawn'],
            {'urn:ghost': '2026-01-01T00:00:00Z'},
        )

    def test_only_a_later_entry_restores_a_withdrawal(self):
        self.store.apply('sub', make_document([
            ('withdrawal', 'urn:a', '2026-01-01T00:00:00Z'),
        ]))
        # An entry in the same second loses the tie to the withdrawal.
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z', 'same second'),
        ]))
        self.assertNotIn('urn:a', self.store.snapshot('sub')['active'])
        # A strictly later entry restores the id.
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:01Z', 'restored'),
        ]))
        snapshot = self.store.snapshot('sub')
        self.assertEqual(snapshot['active']['urn:a']['title'], 'restored')
        self.assertNotIn('urn:a', snapshot['withdrawn'])

    def test_unmentioned_ids_are_untouched(self):
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z', 'A'),
            ('withdrawal', 'urn:b', '2026-01-02T00:00:00Z'),
        ]))
        self.store.apply('sub', make_document([
            ('entry', 'urn:c', '2026-01-03T00:00:00Z', 'C'),
        ]))
        snapshot = self.store.snapshot('sub')
        self.assertEqual(sorted(snapshot['active']), ['urn:a', 'urn:c'])
        self.assertEqual(snapshot['active']['urn:a']['title'], 'A')
        self.assertEqual(snapshot['withdrawn'], {'urn:b': '2026-01-02T00:00:00Z'})

    def test_invalid_document_changes_nothing(self):
        self.store.apply('sub', make_document([
            ('entry', 'urn:a', '2026-01-01T00:00:00Z', 'A'),
        ]))
        before = self.store.snapshot('sub')
        with self.assertRaises(ValueError):
            self.store.apply('sub', read_fixture('tests/withdrawals/missing_id.xml'))
        self.assertEqual(self.store.snapshot('sub'), before)

    def test_state_survives_reopening(self):
        self.store.apply('sub', read_fixture('tests/withdrawals/basic.xml'))
        before = self.store.snapshot('sub')
        reopened = feedparser.AdvisoryStore(self.path)
        after = reopened.snapshot('sub')
        self.assertEqual(after['withdrawn'], before['withdrawn'])
        self.assertEqual(sorted(after['active']), sorted(before['active']))
        # time.struct_time values round-trip through the JSON state file.
        self.assertEqual(
            after['active']['urn:example:adv-1']['updated_parsed'],
            before['active']['urn:example:adv-1']['updated_parsed'],
        )

    def test_concurrent_replays_do_not_clobber_newer_decisions(self):
        newest = make_document([
            ('entry', 'urn:k', '2026-02-10T00:00:00Z', 'newest'),
        ])
        self.store.apply('sub', newest)

        def replay():
            store = feedparser.AdvisoryStore(self.path)
            for day in range(1, 10):
                store.apply('sub', make_document([
                    ('entry', 'urn:k', '2026-02-0%dT00:00:00Z' % day, 'stale'),
                ]))
                store.apply('sub', make_document([
                    ('withdrawal', 'urn:k', '2026-02-0%dT00:00:00Z' % day),
                ]))

        threads = [threading.Thread(target=replay) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        snapshot = self.store.snapshot('sub')
        self.assertEqual(snapshot['active']['urn:k']['title'], 'newest')
        self.assertNotIn('urn:k', snapshot['withdrawn'])


class AdvisoryStoreHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer()
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def setUp(self):
        WithdrawalsRequestHandler.reset()
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, 'advisories.json')
        self.store = feedparser.AdvisoryStore(self.path)

    def tearDown(self):
        self.directory.cleanup()

    def url(self, path):
        return self.server.url(path)

    def test_apply_fetches_and_commits(self):
        url = self.url('/tests/withdrawals/with_etag.xml')
        self.assertIsNone(self.store.apply('sub', url))
        snapshot = self.store.snapshot('sub')
        self.assertEqual(sorted(snapshot['active']), ['urn:example:etag-1'])
        self.assertEqual(
            snapshot['withdrawn'],
            {'urn:example:etag-2': '2026-02-02T00:00:00Z'},
        )

    def test_committed_etag_is_sent_and_304_changes_nothing(self):
        url = self.url('/tests/withdrawals/with_etag.xml')
        self.store.apply('sub', url)
        before = self.store.snapshot('sub')
        self.store.apply('sub', url)
        self.assertEqual(self.store.snapshot('sub'), before)
        self.assertEqual(
            WithdrawalsRequestHandler.requests,
            [(url.replace(self.server.url(''), ''), None),
             (url.replace(self.server.url(''), ''), '"advisory-v1"')],
        )

    def test_etag_is_cleared_when_response_has_none(self):
        url = self.url('/dynamic/advisories')
        WithdrawalsRequestHandler.dynamic[url.replace(self.server.url(''), '')] = (
            200, {'ETag': '"one"'}, make_document([
                ('entry', 'urn:a', '2026-01-01T00:00:00Z'),
            ])
        )
        self.store.apply('sub', url)
        WithdrawalsRequestHandler.dynamic[url.replace(self.server.url(''), '')] = (
            200, {}, make_document([
                ('entry', 'urn:b', '2026-01-02T00:00:00Z'),
            ])
        )
        self.store.apply('sub', url)
        self.store.apply('sub', url)
        self.assertEqual(
            [if_none_match for _, if_none_match in WithdrawalsRequestHandler.requests],
            [None, '"one"', None],
        )

    def test_etags_are_tracked_per_subscription_and_url(self):
        path = '/dynamic/advisories'
        WithdrawalsRequestHandler.dynamic[path] = (
            200, {'ETag': '"shared"'}, make_document([
                ('entry', 'urn:a', '2026-01-01T00:00:00Z'),
            ])
        )
        url = self.url(path)
        self.store.apply('one', url)
        self.store.apply('two', url)
        self.store.apply('one', url)
        self.store.apply('two', url)
        self.assertEqual(
            [if_none_match for _, if_none_match in WithdrawalsRequestHandler.requests],
            [None, None, '"shared"', '"shared"'],
        )

    def test_invalid_response_changes_nothing(self):
        url = self.url('/tests/withdrawals/basic.xml')
        self.store.apply('sub', url)
        before = self.store.snapshot('sub')
        with self.assertRaises(ValueError):
            self.store.apply('sub', self.url('/tests/http/http_status_404.xml'))
        with self.assertRaises(ValueError):
            self.store.apply('sub', self.url('/tests/withdrawals/illformed.xml'))
        self.assertEqual(self.store.snapshot('sub'), before)


if __name__ == '__main__':
    unittest.main()
