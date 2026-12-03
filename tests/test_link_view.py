# Tests for feedparser.prepare_link_view() and feedparser.LinkView.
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

"""Tests for the trust-aware link view.

The tests use the link-view fixtures in ``tests/linkview`` together with
repository fixtures under ``tests/wellformed``. They cover origin
normalization and validation, snapshot link/anchor filtering, the
preferred-link and GUID fallback rules, ``xml:base`` branch semantics
(including failure, recovery, and sibling isolation), versioned
snapshots, concurrent origin updates, and strict-to-loose fallback.
"""

import html as html_module
import os
import re
import sys
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:  # allow running directly from a checkout
    sys.path.insert(0, ROOT)

import feedparser  # noqa: E402
from feedparser import linkview as linkview_module  # noqa: E402


def read_fixture(relative_path):
    with open(os.path.join(ROOT, relative_path), 'rb') as fp:
        return fp.read()


_HREF_RE = re.compile(r'<a\b[^>]*\shref\s*=\s*"([^"]*)"', re.IGNORECASE)


def hrefs_in_html(markup):
    """Extract decoded href values from serialized anchor tags."""

    if not isinstance(markup, str):
        return []
    return [html_module.unescape(value) for value in _HREF_RE.findall(markup)]


BRANCHING = 'tests/linkview/branching.xml'
RSS_GUID = 'tests/linkview/rss_guid.xml'
ILLFORMED = 'tests/linkview/illformed.xml'

BRANCH_BASE = 'https://feed.example.org/feed.xml'
BRANCH_ORIGINS = ['https://feed.example.org', 'https://allowed.example.org']

RSS_BASE = 'https://reader.example.org/feed.xml'
RSS_ORIGINS = [
    'https://reader.example.org',
    'https://link.example.org',
    'https://guid.example.org',
    'https://desc.example.org',
]


def branching_view(origins=None, base=BRANCH_BASE):
    return feedparser.prepare_link_view(
        read_fixture(BRANCHING),
        base=base,
        origins=BRANCH_ORIGINS if origins is None else origins,
    )


class AnchorRewriterTest(unittest.TestCase):
    ORIGINS = feedparser.linkview._coerce_origins(['https://allowed.example'])

    def test_allowed_anchor_is_unchanged(self):
        markup = '<a href="https://allowed.example/a?x=1&amp;y=2">ok</a>'
        self.assertEqual(
            feedparser.linkview._rewrite_anchors(markup, self.ORIGINS),
            markup,
        )

    def test_denied_anchor_loses_only_href_and_keeps_other_attributes(self):
        markup = (
            '<p>Hi <a class="ext" target="_blank" rel="noopener" '
            'href="https://denied.example/x">Denied</a> end.</p>'
        )
        expected = (
            '<p>Hi <a class="ext" target="_blank" rel="noopener">Denied</a> end.</p>'
        )
        self.assertEqual(
            feedparser.linkview._rewrite_anchors(markup, self.ORIGINS),
            expected,
        )

    def test_denied_href_first_still_removes_cleanly(self):
        self.assertEqual(
            feedparser.linkview._rewrite_anchors(
                '<a href="https://denied.example/z" title="t">x</a>', self.ORIGINS
            ),
            '<a title="t">x</a>',
        )

    def test_non_http_and_userinfo_anchors_are_rejected(self):
        for href in (
            'javascript:alert(1)',
            'mailto:a@b.example',
            'ftp://allowed.example/x',
            'https://user@allowed.example/x',
            '/relative/path',
        ):
            with self.subTest(href=href):
                result = feedparser.linkview._rewrite_anchors(
                    '<a href="%s">x</a>' % href, self.ORIGINS
                )
                self.assertNotIn('href', result)
                self.assertIn('>x</a>', result)

    def test_tags_without_href_are_untouched(self):
        markup = '<a name="anchor"></a><a>no href</a>'
        self.assertEqual(
            feedparser.linkview._rewrite_anchors(markup, self.ORIGINS),
            markup,
        )


class PrepareLinkViewValidationTest(unittest.TestCase):
    def test_returns_a_view_with_snapshot_and_set_origin(self):
        view = branching_view()
        self.assertIsInstance(view, feedparser.LinkView)
        self.assertTrue(hasattr(view, 'snapshot'))
        self.assertTrue(hasattr(view, 'set_origin'))
        snapshot = view.snapshot()
        self.assertEqual(set(snapshot), {'feed', 'entries'})
        self.assertIn('links', snapshot['feed'])
        self.assertEqual(len(snapshot['entries']), 6)

    def test_data_must_be_xml_bytes(self):
        for data in ('<feed/>', None, 42, object()):
            with self.subTest(data=repr(data)):
                with self.assertRaises(ValueError):
                    feedparser.prepare_link_view(
                        data, base=BRANCH_BASE, origins=BRANCH_ORIGINS
                    )
        # bytearray and memoryview are accepted.
        view = feedparser.prepare_link_view(
            bytearray(b'<feed xmlns="http://www.w3.org/2005/Atom"><title>x</title></feed>'),
            base='https://example.com/',
            origins=['https://example.com'],
        )
        self.assertEqual(len(view.snapshot()['entries']), 0)
        view = feedparser.prepare_link_view(
            memoryview(b'<rss version="2.0"><channel><title>x</title></channel></rss>'),
            base='https://example.com/',
            origins=['https://example.com'],
        )
        self.assertEqual(len(view.snapshot()['entries']), 0)

    def test_base_must_be_absolute_http_https_with_host(self):
        bad_bases = [
            'ftp://example.com/feed',
            'mailto:a@example.com',
            'https://',
            'https:///path',
            '/relative/feed.xml',
            'not a url',
            '',
            None,
            42,
            'https://user@example.com/feed',
            'https://user:pass@example.com/feed',
            'https://example.com:bad/feed',
            'https://example.com:99999/feed',
        ]
        for base in bad_bases:
            with self.subTest(base=repr(base)):
                with self.assertRaises(ValueError):
                    feedparser.prepare_link_view(
                        b'<feed/>', base=base, origins=['https://example.com']
                    )

    def test_initial_base_origin_must_be_allowed(self):
        with self.assertRaises(ValueError):
            feedparser.prepare_link_view(
                b'<feed/>',
                base='https://base.example/feed.xml',
                origins=['https://other.example'],
            )
        # The base origin is matched case-insensitively with default ports.
        view = feedparser.prepare_link_view(
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>x</title></feed>',
            base='HTTPS://BASE.EXAMPLE:443/feed.xml',
            origins=['https://base.example'],
        )
        self.assertIsNotNone(view.snapshot())

    def test_origin_items_are_validated(self):
        bad_origins = [
            'ftp://example.com',
            'http://',
            'https://',
            'https://user@example.com',
            'https://user:pass@example.com',
            'https://example.com:bad',
            'https://example.com:99999',
            'https://example.com/path',
            'https://example.com?x=1',
            'https://example.com#frag',
            'not-an-origin',
            42,
            None,
            ['https://example.com', 'ftp://example.com'],
            [('https', 'example.com', 70000)],
            [('ftp', 'example.com')],
            [('https', '')],
            [('https', 'example.com', '8080')],
            [('https', 'example.com', True)],
            [('https', 'example.com', 1, 2)],
            'https://example.com',  # a single string is not an iterable list
        ]
        for origins in bad_origins:
            with self.subTest(origins=repr(origins)):
                with self.assertRaises(ValueError):
                    feedparser.prepare_link_view(
                        b'<feed/>', base='https://example.com/', origins=origins
                    )

    def test_origin_forms_normalize_case_and_default_ports(self):
        document = (
            b'<feed xmlns="http://www.w3.org/2005/Atom">'
            b'<link href="https://host.example/one" rel="alternate"/>'
            b'<link href="http://port.example:8080/two" rel="alternate"/>'
            b'<link href="https://defport.example/three" rel="alternate"/>'
            b'</feed>'
        )
        view = feedparser.prepare_link_view(
            document,
            base='https://host.example/feed',
            origins=[
                'HTTPS://HOST.EXAMPLE',          # case + default port
                ('http', 'PORT.EXAMPLE', 8080),  # tuple with explicit port
                ('https', 'DEFPORT.EXAMPLE'),    # tuple with default port
                'https://trailing.example/',     # lone trailing slash
            ],
        )
        # The trailing-slash origin does not match any link here, but the
        # normalized set is accepted.
        snapshot = view.snapshot()
        self.assertEqual(
            [link['href'] for link in snapshot['feed']['links']],
            [
                'https://host.example/one',
                'http://port.example:8080/two',
                'https://defport.example/three',
            ],
        )

    def test_empty_origins_cannot_allow_the_base(self):
        with self.assertRaises(ValueError):
            feedparser.prepare_link_view(
                b'<feed/>', base='https://example.com/', origins=[]
            )

    def test_set_origin_validates_its_arguments(self):
        view = branching_view()
        for bad_origin in ('ftp://example.com', 'https://', 'not an origin', 42):
            with self.subTest(origin=repr(bad_origin)):
                with self.assertRaises(ValueError):
                    view.set_origin(bad_origin, allowed=True)
        for bad_allowed in (1, 0, 'yes', None, object()):
            with self.subTest(allowed=repr(bad_allowed)):
                with self.assertRaises(ValueError):
                    view.set_origin('https://new.example', allowed=bad_allowed)
        self.assertIsNone(view.set_origin('https://new.example', allowed=True))
        self.assertIsNone(view.set_origin('https://new.example', allowed=False))


class BranchingSnapshotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.view = branching_view()
        cls.snapshot = cls.view.snapshot()

    def test_snapshot_has_feed_and_entries(self):
        self.assertEqual(set(self.snapshot), {'feed', 'entries'})
        self.assertEqual(len(self.snapshot['entries']), 6)

    def test_feed_links_keep_allowed_items_in_order(self):
        self.assertEqual(
            [link['href'] for link in self.snapshot['feed']['links']],
            [
                'https://feed.example.org/feed/feed-alt',
                'https://allowed.example.org/feed-top',
                'https://feed.example.org/feed-self',
            ],
        )
        # Rel/type metadata from the parse is preserved.
        by_href = {link['href']: link for link in self.snapshot['feed']['links']}
        self.assertEqual(by_href['https://feed.example.org/feed-self']['rel'], 'self')
        self.assertEqual(
            by_href['https://allowed.example.org/feed-top']['type'],
            'text/html',
        )
        # The denied alternate is gone entirely.
        self.assertNotIn(
            'https://denied.example.org/feed-denied',
            [link['href'] for link in self.snapshot['feed']['links']],
        )

    def test_feed_preferred_link_is_last_allowed_html_alternate(self):
        # feed-top is the last allowed HTML alternate; the denied
        # feed-denied came after it but is excluded.
        self.assertEqual(
            self.snapshot['feed']['link'],
            'https://allowed.example.org/feed-top',
        )

    def test_default_branch_uses_inherited_feed_base(self):
        entry = self.snapshot['entries'][0]
        self.assertEqual(entry['title'], 'Default branch')
        self.assertEqual(entry['link'], 'https://feed.example.org/feed/entry-alt')
        self.assertEqual(
            [link['href'] for link in entry['links']],
            ['https://feed.example.org/feed/entry-alt'],
        )
        self.assertEqual(
            entry['summary'],
            'See <a href="https://feed.example.org/feed/sum-local">local</a> '
            'and <a href="https://allowed.example.org/anchor">allowed</a>.',
        )
        # The *_detail companion stays consistent with the top-level field.
        self.assertEqual(entry['summary_detail']['value'], entry['summary'])

    def test_denied_xml_base_branch_loses_its_links_and_anchors(self):
        entry = self.snapshot['entries'][1]
        self.assertEqual(entry['title'], 'Denied branch')
        # The branch's own relative link resolves to the denied origin and
        # is removed.
        self.assertNotIn(
            'https://denied.example.org/branch/branch-link',
            [link['href'] for link in entry['links']],
        )
        # The nested allowed absolute xml:base recovers its link.
        self.assertEqual(
            entry['link'],
            'https://allowed.example.org/recovered/recovered-link',
        )
        self.assertEqual(
            [link['href'] for link in entry['links']],
            ['https://allowed.example.org/recovered/recovered-link'],
        )
        recovered = entry['links'][0]
        self.assertEqual(recovered.get('xml:base'), 'https://allowed.example.org/recovered/')
        # The relative anchor in the denied branch loses only its href;
        # the absolute allowed anchor is kept.
        self.assertIn('<a>x</a>', entry['summary'])
        self.assertNotIn('branch-anchor', entry['summary'])
        self.assertIn(
            '<a href="https://allowed.example.org/branch-allowed">kept</a>',
            entry['summary'],
        )
        self.assertEqual(entry['summary_detail']['value'], entry['summary'])

    def test_userinfo_xml_base_is_rejected(self):
        entry = self.snapshot['entries'][2]
        self.assertEqual(entry['title'], 'Userinfo branch')
        self.assertEqual(entry['links'], [])
        self.assertNotIn('link', entry)
        self.assertEqual(entry['summary'], '<a>u</a>')

    def test_relative_xml_base_chain_resolves_against_inherited_base(self):
        entry = self.snapshot['entries'][3]
        self.assertEqual(
            entry['link'],
            'https://feed.example.org/feed/sub/chain-link',
        )

    def test_html_base_does_not_participate(self):
        entry = self.snapshot['entries'][4]
        content = entry['content'][0]['value']
        self.assertIn(
            '<a href="https://feed.example.org/feed/html-test">html test</a>',
            content,
        )
        self.assertNotIn('htmlbase.example.org', content)
        self.assertNotIn('<base', content)
        # The entry-level link is unaffected by the HTML <base> tag.
        self.assertEqual(
            entry['link'],
            'https://feed.example.org/feed/htmlbase-entry',
        )

    def test_sibling_branch_keeps_the_inherited_base(self):
        entry = self.snapshot['entries'][5]
        self.assertEqual(
            entry['link'],
            'https://feed.example.org/feed/after-link',
        )

    def test_snapshot_is_independent_of_later_updates(self):
        snapshot = self.view.snapshot()
        snapshot['feed']['link'] = 'mutated'
        snapshot['feed']['links'].append({'href': 'mutated'})
        snapshot['entries'][0]['summary'] = 'mutated'
        again = self.view.snapshot()
        self.assertEqual(
            again['feed']['link'],
            'https://allowed.example.org/feed-top',
        )
        self.assertEqual(len(again['feed']['links']), 3)
        self.assertIn('sum-local', again['entries'][0]['summary'])


class RssGuidSnapshotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.view = feedparser.prepare_link_view(
            read_fixture(RSS_GUID), base=RSS_BASE, origins=RSS_ORIGINS
        )
        cls.snapshot = cls.view.snapshot()

    def test_rss_text_link_is_the_feed_link(self):
        self.assertEqual(
            self.snapshot['feed']['link'],
            'https://reader.example.org/feed.xml',
        )
        # The channel description anchor is resolved against the base.
        self.assertIn(
            '<a href="https://reader.example.org/channel-rel">channel relative</a>',
            self.snapshot['feed']['subtitle'],
        )

    def test_last_allowed_alternate_beats_guid(self):
        entry = self.snapshot['entries'][0]
        self.assertEqual(entry['id'], 'https://guid.example.org/guid/1')
        self.assertEqual(entry['link'], 'https://link.example.org/post/1')
        self.assertEqual(
            [link['href'] for link in entry['links']],
            ['https://link.example.org/post/1'],
        )
        self.assertIn(
            '<a href="https://reader.example.org/desc-rel">relative description link</a>',
            entry['summary'],
        )
        self.assertIn(
            '<a href="https://desc.example.org/absolute">absolute description link</a>',
            entry['summary'],
        )
        self.assertEqual(
            entry['content'][0]['value'],
            '<p>Body <a href="https://reader.example.org/body-rel">body relative</a></p>',
        )

    def test_allowed_permalink_guid_is_the_fallback_link(self):
        entry = self.snapshot['entries'][1]
        self.assertEqual(entry['id'], 'https://guid.example.org/guid/2')
        self.assertEqual(entry['link'], 'https://guid.example.org/guid/2')
        self.assertEqual(entry['links'], [])
        # The GUID remains the ID regardless of link fallback.
        self.assertEqual(entry['id'], 'https://guid.example.org/guid/2')

    def test_non_permalink_guid_is_not_a_link(self):
        entry = self.snapshot['entries'][2]
        self.assertEqual(entry['id'], 'https://guid.example.org/not-a-permalink')
        self.assertNotIn('link', entry)

    def test_denied_guid_is_not_used_and_id_is_kept(self):
        entry = self.snapshot['entries'][3]
        self.assertEqual(entry['id'], 'https://denied-guid.example.org/g')
        self.assertNotIn('link', entry)

    def test_denied_link_falls_back_to_allowed_guid(self):
        entry = self.snapshot['entries'][4]
        self.assertEqual(entry['id'], 'https://guid.example.org/guid/5')
        self.assertEqual(entry['links'], [])
        self.assertEqual(entry['link'], 'https://guid.example.org/guid/5')


class OriginUpdateTest(unittest.TestCase):
    def setUp(self):
        self.view = branching_view()

    def test_set_origin_returns_none(self):
        self.assertIsNone(self.view.set_origin('https://new.example', allowed=True))
        self.assertIsNone(self.view.set_origin('https://new.example', allowed=False))

    def test_revoke_and_reallow_restores_everything(self):
        before = self.view.snapshot()
        self.view.set_origin('https://allowed.example.org', allowed=False)
        revoked = self.view.snapshot()

        # Feed: the allowed-origin preferred link and self... self is feed
        # origin; feed-top disappears and feed-alt becomes preferred.
        self.assertEqual(
            [link['href'] for link in revoked['feed']['links']],
            [
                'https://feed.example.org/feed/feed-alt',
                'https://feed.example.org/feed-self',
            ],
        )
        self.assertEqual(
            revoked['feed']['link'],
            'https://feed.example.org/feed/feed-alt',
        )
        # Default entry loses its allowed anchor href but keeps the local one.
        default = revoked['entries'][0]
        self.assertEqual(
            default['summary'],
            'See <a href="https://feed.example.org/feed/sum-local">local</a> '
            'and <a>allowed</a>.',
        )
        # Denied-branch entry loses its recovered (allowed-origin) link.
        denied = revoked['entries'][1]
        self.assertEqual(denied['links'], [])
        self.assertNotIn('link', denied)
        self.assertIn('<a>kept</a>', denied['summary'])

        # The previously returned snapshot is frozen at the old version.
        self.assertEqual(before['feed']['link'], 'https://allowed.example.org/feed-top')
        self.assertEqual(
            before['entries'][1]['link'],
            'https://allowed.example.org/recovered/recovered-link',
        )

        # Re-allowing restores the exact previous version from the cached
        # parse model (no XML re-read).
        self.view.set_origin('https://allowed.example.org', allowed=True)
        restored = self.view.snapshot()
        self.assertEqual(restored, before)

    def test_revoking_base_origin_removes_base_derived_links(self):
        self.view.set_origin('https://feed.example.org', allowed=False)
        snapshot = self.view.snapshot()
        # Only the allowed.example.org feed-top survives at feed level.
        self.assertEqual(
            [link['href'] for link in snapshot['feed']['links']],
            ['https://allowed.example.org/feed-top'],
        )
        self.assertEqual(snapshot['feed']['link'], 'https://allowed.example.org/feed-top')
        # The denied-branch recovery link is on allowed.example.org and stays.
        denied = snapshot['entries'][1]
        self.assertEqual(
            denied['link'],
            'https://allowed.example.org/recovered/recovered-link',
        )
        # Base-derived entries lose their links and anchor hrefs.
        default = snapshot['entries'][0]
        self.assertEqual(default['links'], [])
        self.assertNotIn('link', default)
        self.assertIn('<a>local</a>', default['summary'])
        htmlbase_entry = snapshot['entries'][4]
        self.assertNotIn('link', htmlbase_entry)
        self.assertIn(
            '<a>html test</a>',
            htmlbase_entry['content'][0]['value'],
        )
        # Re-allowing the base origin restores the full original view.
        self.view.set_origin('https://feed.example.org', allowed=True)
        self.assertEqual(self.view.snapshot(), branching_view().snapshot())

    def test_failed_update_leaves_no_change(self):
        before = self.view.snapshot()
        for origin, allowed in (
            ('ftp://evil.example', True),
            ('https://example.com:bad', True),
            ('https://ok.example', 'yes'),
            (42, True),
        ):
            with self.assertRaises(ValueError):
                self.view.set_origin(origin, allowed=allowed)  # type: ignore[arg-type]
        self.assertEqual(self.view.snapshot(), before)

    def test_each_snapshot_is_one_consistent_version(self):
        # Across a sequence of origin toggles, every snapshot's preferred
        # link must be the last allowed HTML alternate of that same
        # snapshot's link list, and every surviving anchor href must be
        # allowed under the same origin configuration.
        from feedparser.linkview import _is_html_alternate, _is_allowed_url

        current_origins = list(BRANCH_ORIGINS)

        def assert_consistent(snapshot):
            origins = linkview_module._coerce_origins(current_origins)
            for context in (snapshot['feed'], *snapshot['entries']):
                alternates = [
                    link['href']
                    for link in context['links']
                    if _is_html_alternate(link)
                ]
                if alternates:
                    self.assertEqual(context.get('link'), alternates[-1])
                    self.assertTrue(_is_allowed_url(context['link'], origins))
                else:
                    # The branching fixture is Atom-only with URN ids, so
                    # no GUID fallback can produce a preferred link.
                    self.assertNotIn('link', context)
                for field in ('title', 'summary', 'subtitle'):
                    value = context.get(field)
                    for href in hrefs_in_html(value):
                        self.assertTrue(
                            _is_allowed_url(href, origins),
                            'anchor %r survived under %r' % (href, current_origins),
                        )
                for content in context.get('content', []) or []:
                    for href in hrefs_in_html(content.get('value')):
                        self.assertTrue(
                            _is_allowed_url(href, origins),
                            'content anchor %r survived' % href,
                        )

        assert_consistent(self.view.snapshot())
        self.view.set_origin('https://allowed.example.org', allowed=False)
        current_origins.remove('https://allowed.example.org')
        assert_consistent(self.view.snapshot())
        self.view.set_origin('https://feed.example.org', allowed=False)
        current_origins.remove('https://feed.example.org')
        assert_consistent(self.view.snapshot())
        self.view.set_origin('https://allowed.example.org', allowed=True)
        current_origins.append('https://allowed.example.org')
        assert_consistent(self.view.snapshot())
        self.view.set_origin('https://feed.example.org', allowed=True)
        current_origins.append('https://feed.example.org')
        assert_consistent(self.view.snapshot())


class ConcurrentOriginTest(unittest.TestCase):
    def test_concurrent_changes_to_different_origins_all_take_effect(self):
        origin_count = 16
        links = ''.join(
            '<entry><id>urn:o:%d</id>'
            '<link href="https://origin-%02d.example/post" rel="alternate" type="text/html"/>'
            '</entry>' % (i, i)
            for i in range(origin_count)
        ).encode('utf-8')
        document = (
            b'<feed xmlns="http://www.w3.org/2005/Atom">'
            b'<title>concurrent</title>'
            b'<link href="https://base.example/feed" rel="alternate"/>'
            + links
            + b'</feed>'
        )
        view = feedparser.prepare_link_view(
            document,
            base='https://base.example/feed.xml',
            origins=['https://base.example'],
        )
        # Initially only the base link is allowed.
        initial = view.snapshot()
        self.assertEqual(initial['feed']['link'], 'https://base.example/feed')
        self.assertEqual(len(initial['entries']), origin_count)
        self.assertTrue(all('link' not in entry for entry in initial['entries']))

        def enable(i):
            view.set_origin('https://origin-%02d.example' % i, allowed=True)

        threads = [threading.Thread(target=enable, args=(i,)) for i in range(origin_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        snapshot = view.snapshot()
        preferred = sorted(entry['link'] for entry in snapshot['entries'])
        self.assertEqual(
            preferred,
            sorted('https://origin-%02d.example/post' % i for i in range(origin_count)),
        )
        # Every enabled origin's link list entry is present in order.
        all_hrefs = [
            link['href']
            for entry in snapshot['entries']
            for link in entry['links']
        ]
        self.assertEqual(
            sorted(all_hrefs),
            sorted('https://origin-%02d.example/post' % i for i in range(origin_count)),
        )

        def disable(i):
            view.set_origin('https://origin-%02d.example' % i, allowed=False)

        threads = [threading.Thread(target=disable, args=(i,)) for i in range(origin_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        final = view.snapshot()
        self.assertTrue(all('link' not in entry for entry in final['entries']))
        self.assertTrue(all(entry['links'] == [] for entry in final['entries']))

    def test_concurrent_readers_never_see_a_partial_version(self):
        document = (
            b'<feed xmlns="http://www.w3.org/2005/Atom">'
            + b''.join(
                b'<entry><id>urn:%d</id><link href="https://o%d.example/p" '
                b'rel="alternate"/></entry>' % (i, i)
                for i in range(8)
            )
            + b'</feed>'
        )
        view = feedparser.prepare_link_view(
            document, base='https://base.example/', origins=['https://base.example']
        )
        errors = []

        def reader():
            try:
                for _ in range(100):
                    snap = view.snapshot()
                    for entry in snap['entries']:
                        links = entry['links']
                        if entry.get('link') is not None:
                            self_in_links = any(
                                link['href'] == entry['link'] for link in links
                            )
                            if not self_in_links:
                                errors.append('preferred link not in same version links')
            except Exception as error:  # pragma: no cover - failure reporting
                errors.append(repr(error))

        def writer():
            for i in range(8):
                view.set_origin('https://o%d.example' % i, allowed=True)
            for i in range(8):
                view.set_origin('https://o%d.example' % i, allowed=False)

        readers = [threading.Thread(target=reader) for _ in range(4)]
        writer_thread = threading.Thread(target=writer)
        for thread in readers:
            thread.start()
        writer_thread.start()
        for thread in readers:
            thread.join()
        writer_thread.join()
        self.assertEqual(errors, [])


class NoReparseTest(unittest.TestCase):
    def test_snapshots_and_updates_do_not_reparse_xml(self):
        view = branching_view()
        real_parse = linkview_module._parse
        calls = []

        def counting_parse(*args, **kwargs):
            calls.append(1)
            return real_parse(*args, **kwargs)

        linkview_module._parse = counting_parse
        try:
            for _ in range(5):
                view.snapshot()
            view.set_origin('https://allowed.example.org', allowed=False)
            view.snapshot()
            view.set_origin('https://allowed.example.org', allowed=True)
            view.snapshot()
        finally:
            linkview_module._parse = real_parse
        self.assertEqual(calls, [])


class RepositoryFixtureTest(unittest.TestCase):
    def test_repo_xml_base_content_fixture_is_filtered_by_origin(self):
        data = read_fixture('tests/wellformed/base/entry_content_xml_base.xml')
        view = feedparser.prepare_link_view(
            data,
            base='http://example.com/feed.xml',
            origins=['http://example.com'],
        )
        entry = view.snapshot()['entries'][0]
        value = entry['content'][0]['value']
        self.assertIn('href="http://example.com/test/test.html"', value)

        view.set_origin('http://example.com', allowed=False)
        entry = view.snapshot()['entries'][0]
        value = entry['content'][0]['value']
        self.assertNotIn('href', value)
        self.assertIn('test</a>', value)

    def test_repo_relative_xml_base_fixture(self):
        data = read_fixture('tests/wellformed/base/relative_xml_base.xml')
        view = feedparser.prepare_link_view(
            data,
            base='http://example.com/feed.xml',
            origins=['http://example.com'],
        )
        entry = view.snapshot()['entries'][0]
        self.assertIn(
            'href="http://example.com/test/test.html"',
            entry['title'],
        )

    def test_repo_feed_title_xml_base_fixture(self):
        data = read_fixture('tests/wellformed/base/feed_title_xml_base.xml')
        view = feedparser.prepare_link_view(
            data,
            base='http://example.com/feed.xml',
            origins=['http://example.com'],
        )
        feed = view.snapshot()['feed']
        self.assertIn('href="http://example.com/test/test.html"', feed['title'])
        self.assertEqual(feed['title_detail']['value'], feed['title'])

    def test_repo_atom_multiple_links_keep_order_and_preferred_rule(self):
        data = read_fixture('tests/wellformed/atom10/entry_link_multiple.xml')
        view = feedparser.prepare_link_view(
            data,
            base='http://www.example.com/feed',
            origins=['http://www.example.com'],
        )
        entry = view.snapshot()['entries'][0]
        self.assertEqual(
            [link['href'] for link in entry['links']],
            ['http://www.example.com/', 'http://www.example.com/post'],
        )
        # Only the XHTML alternate is eligible as the preferred link.
        self.assertEqual(entry['link'], 'http://www.example.com/')

        # Revoking the origin removes both links and omits link.
        view.set_origin('http://www.example.com', allowed=False)
        entry = view.snapshot()['entries'][0]
        self.assertEqual(entry['links'], [])
        self.assertNotIn('link', entry)

    def test_repo_rss_guid_fixtures(self):
        permalink = read_fixture('tests/wellformed/rss/item_guid_guidislink.xml')
        view = feedparser.prepare_link_view(
            permalink,
            base='http://guid.example.com/feed.xml',
            origins=['http://guid.example.com'],
        )
        entry = view.snapshot()['entries'][0]
        self.assertEqual(entry['id'], 'http://guid.example.com/')
        self.assertEqual(entry['link'], 'http://guid.example.com/')

        not_permalink = read_fixture('tests/wellformed/rss/item_guid_not_permalink.xml')
        view = feedparser.prepare_link_view(
            not_permalink,
            base='http://guid.example.com/feed.xml',
            origins=['http://guid.example.com'],
        )
        entry = view.snapshot()['entries'][0]
        self.assertEqual(entry['id'], 'http://guid.example.com/')
        self.assertNotIn('link', entry)

    def test_normal_parse_remains_unfiltered(self):
        data = read_fixture(BRANCHING)
        result = feedparser.parse(data)
        # Ordinary parse keeps every link and its feedparser-selected link.
        self.assertEqual(len(result['entries']), 6)
        self.assertEqual(
            [link['href'] for link in result['feed']['links']],
            [
                'https://feed.example.org/feed/feed-alt',
                'https://allowed.example.org/feed-top',
                'https://denied.example.org/feed-denied',
                'https://feed.example.org/feed-self',
            ],
        )


class IllformedFallbackTest(unittest.TestCase):
    def test_view_uses_loose_parser_data(self):
        data = read_fixture(ILLFORMED)
        # The strict parser rejects the bare ampersand; feedparser falls
        # back to the loose parser. The view still exposes its data.
        parsed = feedparser.parse(data)
        self.assertTrue(parsed.bozo)

        view = feedparser.prepare_link_view(
            data,
            base=RSS_BASE,
            origins=[
                'https://reader.example.org',
                'https://link.example.org',
                'https://guid.example.org',
            ],
        )
        snapshot = view.snapshot()
        self.assertEqual(len(snapshot['entries']), 1)
        feed = snapshot['feed']
        self.assertEqual(feed['link'], 'https://reader.example.org/feed.xml')
        entry = snapshot['entries'][0]
        self.assertEqual(entry['title'], 'Broken item & friends')
        self.assertEqual(entry['link'], 'https://link.example.org/broken')
        self.assertEqual(entry['id'], 'https://guid.example.org/broken')
        self.assertIn(
            '<a href="https://link.example.org/anchor">anchor</a>',
            entry['summary'],
        )

        # Revoking the link origin removes the link and strips the anchor;
        # the allowed GUID then supplies the preferred link.
        view.set_origin('https://link.example.org', allowed=False)
        entry = view.snapshot()['entries'][0]
        self.assertEqual(entry['links'], [])
        self.assertEqual(entry['link'], 'https://guid.example.org/broken')
        self.assertIn('<a>anchor</a>', entry['summary'])


if __name__ == '__main__':
    unittest.main()
