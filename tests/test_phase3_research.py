"""Phase 3 stage 1: Research Intelligence Engine (offline, deterministic, local fixtures only)."""
import contextlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mycyberai.phase3 import research_db, research_evidence as ev, research_ingest as ri
from mycyberai.phase3.common import sha256_hex
from mycyberai.phase3.research_service import IngestRefused, ResearchFull, ResearchService

REPO = Path(__file__).resolve().parent.parent
SAMPLES = REPO / 'research_samples'


def write_manifest(folder, docs):
    Path(folder, 'manifest.json').write_text(json.dumps({'schema': 1, 'documents': docs}), encoding='utf-8')


def entry(doc_id, name, text, title='T'):
    return {'doc_id': doc_id, 'file': name, 'sha256': sha256_hex(text.replace('\r\n', '\n')), 'title': title}


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def sandbox(self, docs):
        """A throw-away samples folder: docs is {file name: text}."""
        folder = self.root / 'samples'
        folder.mkdir(exist_ok=True)
        entries = []
        for i, (name, text) in enumerate(docs.items()):
            (folder / name).write_bytes(text.encode('utf-8'))
            entries.append(entry('doc-%d' % i, name, text))
        write_manifest(folder, entries)
        return folder


class ManifestTests(TempCase):
    def test_shipped_manifest_matches_the_files(self):
        manifest = ri.load_manifest(SAMPLES)
        self.assertGreaterEqual(len(manifest), 5)
        for e in manifest.values():
            self.assertEqual(sha256_hex(ri.read_approved(SAMPLES, e)), e['sha256'])

    def test_every_sample_file_is_in_the_manifest(self):
        listed = {e['file'] for e in ri.load_manifest(SAMPLES).values()}
        on_disk = {p.name for p in SAMPLES.iterdir() if p.name != 'manifest.json'}
        self.assertEqual(listed, on_disk)

    def test_identifier_must_not_look_like_a_path(self):
        manifest = ri.load_manifest(SAMPLES)
        for bad in ('../x', '..\\x', 'C:\\Windows\\win.ini', '/etc/passwd', 'a/b.md', 'tcp-handshake.md\x00', '.hidden.md', ' tcp-handshake', '', 'x' * 200,
                    'research_samples/tcp-handshake.md', '..', '%2e%2e', str(SAMPLES / 'tcp-handshake.md'), 'D:tcp-handshake.md'):
            with self.subTest(bad=bad), self.assertRaises(IngestRefused):
                ri.entry_for(manifest, bad)
        with self.assertRaises(IngestRefused) as caught:
            ri.entry_for(manifest, 'not-in-manifest')
        self.assertEqual(caught.exception.code, 'not_approved')
        self.assertEqual(ri.entry_for(manifest, 'tcp-handshake.md')['doc_id'], 'tcp-handshake')
        with self.assertRaises(IngestRefused):
            ri.entry_for(manifest, 123)

    def test_unlisted_file_in_folder_is_not_readable(self):
        folder = self.sandbox({'a.md': '# A\nhello world text here.\n'})
        (folder / 'secret.md').write_text('# s\nnot approved\n')
        with self.assertRaises(IngestRefused) as caught:
            ri.entry_for(ri.load_manifest(folder), 'secret.md')
        self.assertEqual(caught.exception.code, 'not_approved')

    def test_manifest_validation(self):
        folder = self.root / 'm'
        folder.mkdir()
        good = {'doc_id': 'a', 'file': 'a.md', 'sha256': '0' * 64, 'title': 'A'}
        cases = {
            'wrong schema': {'schema': 2, 'documents': []},
            'not a list': {'schema': 1, 'documents': {}},
            'extra field': {'schema': 1, 'documents': [{**good, 'path': '/etc/passwd'}]},
            'missing field': {'schema': 1, 'documents': [{'doc_id': 'a'}]},
            'bad id': {'schema': 1, 'documents': [{**good, 'doc_id': '../a'}]},
            'path in file': {'schema': 1, 'documents': [{**good, 'file': '../a.md'}]},
            'subfolder file': {'schema': 1, 'documents': [{**good, 'file': 'sub/a.md'}]},
            'bad extension': {'schema': 1, 'documents': [{**good, 'file': 'a.exe'}]},
            'bad hash': {'schema': 1, 'documents': [{**good, 'sha256': 'xyz'}]},
            'dup id': {'schema': 1, 'documents': [good, {**good, 'file': 'b.md'}]},
            'dup file': {'schema': 1, 'documents': [good, {**good, 'doc_id': 'b'}]},
            'too many': {'schema': 1, 'documents': [{**good, 'doc_id': 'd%d' % i, 'file': 'f%d.md' % i} for i in range(ri.MAX_MANIFEST_DOCS + 1)]},
            'non text title': {'schema': 1, 'documents': [{**good, 'title': 5}]},
        }
        for label, data in cases.items():
            (folder / 'manifest.json').write_text(json.dumps(data), encoding='utf-8')
            with self.subTest(label), self.assertRaises(IngestRefused) as caught:
                ri.load_manifest(folder)
            self.assertEqual(caught.exception.code, 'manifest_invalid')
        (folder / 'manifest.json').write_bytes(b'\xff\xfe not json')
        with self.assertRaises(IngestRefused):
            ri.load_manifest(folder)
        (folder / 'manifest.json').write_bytes(b' ' * (ri.MAX_MANIFEST_BYTES + 1))
        with self.assertRaises(IngestRefused):
            ri.load_manifest(folder)
        (folder / 'manifest.json').unlink()
        with self.assertRaises(IngestRefused) as caught:
            ri.load_manifest(folder)
        self.assertEqual(caught.exception.code, 'manifest_missing')
        with self.assertRaises(IngestRefused) as caught:
            ri.load_manifest(self.root / 'does-not-exist')
        self.assertEqual(caught.exception.code, 'samples_missing')


class SafeReadTests(TempCase):
    def read(self, folder, name='a.md'):
        return ri.read_approved(folder, ri.load_manifest(folder)[next(k for k, v in ri.load_manifest(folder).items() if v['file'] == name)])

    def test_hash_mismatch_is_refused(self):
        folder = self.sandbox({'a.md': '# A\nsome text about ports.\n'})
        (folder / 'a.md').write_text('# A\nsome text about ports changed.\n')
        with self.assertRaises(IngestRefused) as caught:
            self.read(folder)
        self.assertEqual(caught.exception.code, 'hash_mismatch')

    def test_crlf_checkout_hashes_the_same(self):
        folder = self.sandbox({'a.md': '# A\nline one here.\nline two here.\n'})
        (folder / 'a.md').write_bytes(b'# A\r\nline one here.\r\nline two here.\r\n')
        self.assertIn('line two here.', self.read(folder))
        self.assertNotIn('\r', self.read(folder))

    def test_oversize_binary_and_control_characters_are_refused(self):
        big = '# Big\n' + ('word ' * 20 + '\n') * 900
        self.assertGreater(len(big), ri.MAX_DOC_BYTES)
        folder = self.sandbox({'big.md': big})
        with self.assertRaises(IngestRefused) as caught:
            self.read(folder, 'big.md')
        self.assertEqual(caught.exception.code, 'too_large')
        for label, raw in (('nul', b'# A\nhello\x00world\n'), ('latin1', b'# A\ncaf\xe9\n'), ('esc', b'# A\nhello \x1b[31m red\n')):
            folder = self.root / ('bin-' + label)
            folder.mkdir()
            (folder / 'a.md').write_bytes(raw)
            write_manifest(folder, [{'doc_id': 'a', 'file': 'a.md', 'sha256': sha256_hex(raw.decode('latin-1')), 'title': 'A'}])
            with self.subTest(label), self.assertRaises(IngestRefused) as caught:
                self.read(folder)
            self.assertEqual(caught.exception.code, 'bad_text')

    def test_too_many_or_too_long_lines_are_refused(self):
        for label, text in (('lines', '# A\n' + 'x\n' * (ri.MAX_LINES + 5)), ('long line', '# A\n' + 'y' * (ri.MAX_LINE_CHARS + 1) + '\n')):
            folder = self.root / label.replace(' ', '-')
            folder.mkdir()
            (folder / 'a.md').write_text(text)
            write_manifest(folder, [entry('a', 'a.md', text)])
            with self.subTest(label), self.assertRaises(IngestRefused) as caught:
                self.read(folder)
            self.assertEqual(caught.exception.code, 'too_long')

    def test_missing_file_is_refused(self):
        folder = self.sandbox({'a.md': '# A\nhello there world.\n'})
        (folder / 'a.md').unlink()
        with self.assertRaises(IngestRefused) as caught:
            self.read(folder)
        self.assertEqual(caught.exception.code, 'missing')

    def test_directory_named_like_a_file_is_refused(self):
        folder = self.root / 'd'
        folder.mkdir()
        (folder / 'a.md').mkdir()
        write_manifest(folder, [{'doc_id': 'a', 'file': 'a.md', 'sha256': '0' * 64, 'title': 'A'}])
        with self.assertRaises(IngestRefused) as caught:
            self.read(folder)
        self.assertIn(caught.exception.code, ('not_regular', 'outside_samples', 'missing'))

    def test_real_symlink_is_refused_when_the_platform_allows_one(self):
        folder = self.sandbox({'a.md': '# A\nhello there world.\n'})
        outside = self.root / 'outside.md'
        outside.write_text('# A\nhello there world.\n')
        (folder / 'a.md').unlink()
        try:
            os.symlink(outside, folder / 'a.md')
        except (OSError, NotImplementedError):
            self.skipTest('symbolic links are not permitted for this account')
        with self.assertRaises(IngestRefused) as caught:
            self.read(folder)
        self.assertEqual(caught.exception.code, 'symlink')

    def test_symlink_refusal_without_creating_one(self):
        folder = self.sandbox({'a.md': '# A\nhello there world.\n'})
        with mock.patch.object(Path, 'is_symlink', lambda self: self.name == 'a.md'):
            with self.assertRaises(IngestRefused) as caught:
                self.read(folder)
        self.assertEqual(caught.exception.code, 'symlink')
        with mock.patch.object(Path, 'is_symlink', lambda self: self.name == 'manifest.json'):
            with self.assertRaises(IngestRefused) as caught:
                ri.load_manifest(folder)
        self.assertEqual(caught.exception.code, 'symlink')

    def test_resolving_outside_the_folder_is_refused(self):
        folder = self.sandbox({'a.md': '# A\nhello there world.\n'})
        real = Path.resolve
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()

        def fake(self, strict=False):
            return elsewhere / self.name if self.name == 'a.md' else real(self, strict=strict)
        with mock.patch.object(Path, 'resolve', fake):
            with self.assertRaises(IngestRefused) as caught:
                self.read(folder)
        self.assertEqual(caught.exception.code, 'outside_samples')

    def test_a_listed_name_that_is_a_path_is_refused_even_if_manifest_were_edited_in_memory(self):
        folder = self.sandbox({'a.md': '# A\nhello there world.\n'})
        with self.assertRaises(IngestRefused) as caught:
            ri.read_approved(folder, {'doc_id': 'a', 'file': '../a.md', 'sha256': '0' * 64, 'title': 'A'})
        self.assertEqual(caught.exception.code, 'path_not_allowed')


class ChunkTests(unittest.TestCase):
    TEXT = '# Title\n\nIntro line one.\nIntro line two.\n\n## Part A\nAlpha sentence.\n\n## Part B\n- item one\n- item two\n'

    def test_chunks_carry_exact_line_spans_and_sections(self):
        chunks = ri.chunk_document('d', self.TEXT)
        lines = self.TEXT.split('\n')
        self.assertEqual([c['chunk_id'] for c in chunks], ['d:000', 'd:001', 'd:002'])
        for c in chunks:
            self.assertEqual('\n'.join(lines[c['line_start'] - 1:c['line_end']]), c['text'])
            self.assertEqual(c['chunk_sha256'], sha256_hex(c['text']))
        self.assertEqual([(c['section'], c['line_start'], c['line_end']) for c in chunks], [('Title', 3, 4), ('Part A', 7, 7), ('Part B', 10, 11)])

    def test_long_paragraphs_split_on_line_boundaries_and_long_lines_keep_their_line_number(self):
        para = '\n'.join(('word%d ' % i) * 30 for i in range(20))
        chunks = ri.chunk_document('d', '# T\n' + para)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(len(c['text']) <= ri.MAX_CHUNK_CHARS + 200 for c in chunks))
        self.assertEqual(chunks[0]['line_start'], 2)
        self.assertEqual(chunks[-1]['line_end'], 21)
        long_line = 'z' * (ri.MAX_CHUNK_CHARS * 2 + 5)
        parts = ri.chunk_document('d', '# T\n' + long_line)
        self.assertEqual(len(parts), 3)
        self.assertEqual({(c['line_start'], c['line_end']) for c in parts}, {(2, 2)})

    def test_chunking_is_deterministic_and_empty_text_has_no_chunks(self):
        self.assertEqual(ri.chunk_document('d', self.TEXT), ri.chunk_document('d', self.TEXT))
        self.assertEqual(ri.chunk_document('d', '\n\n  \n'), [])


class DedupAndTopicTests(unittest.TestCase):
    def test_shingles_and_jaccard(self):
        a = ri.shingles('The quick brown fox jumps over the lazy dog today')
        self.assertEqual(ri.jaccard(a, a), 1.0)
        self.assertEqual(ri.jaccard(a, ri.shingles('Completely different words appear in this sentence here')), 0.0)
        self.assertEqual(ri.jaccard(set(), set()), 1.0)
        self.assertEqual(ri.shingles('two words'), {'two words'})
        self.assertEqual(ri.shingles(''), set())
        self.assertEqual(ri.shingles('Case, PUNCTUATION and   spacing!'), ri.shingles('case punctuation and spacing'))

    def test_every_sample_gets_its_expected_topic(self):
        expected = {'tcp-handshake': 'network_scanning', 'port-scan-detection': 'detection_engineering', 'yara-rules-basics': 'malware_pattern_matching',
                    'binary-strings-analysis': 'binary_analysis', 'hash-integrity': 'hashing_integrity'}
        manifest = ri.load_manifest(SAMPLES)
        for doc_id, topic in expected.items():
            result = ri.classify_topic(ri.read_approved(SAMPLES, manifest[doc_id]))
            with self.subTest(doc_id):
                self.assertEqual(result['topic'], topic)
                self.assertEqual(result['label'], 'HEURISTIC')
                self.assertIn('HEURISTIC', result['method'])
                self.assertGreaterEqual(result['score'], ri.MIN_TOPIC_HITS)

    def test_unclassified_below_threshold_and_deterministic(self):
        for text in ('', 'Nothing relevant to the taxonomy here at all.', 'one port only'):
            self.assertEqual(ri.classify_topic(text)['topic'], 'unclassified')
        sample = 'TCP handshake packets, SYN and ACK, plus a port scan.'
        self.assertEqual(ri.classify_topic(sample), ri.classify_topic(sample))
        self.assertEqual(ri.topic_lessons('network_scanning'), ['nmap'])
        self.assertEqual(ri.topic_lessons('nope'), [])

    def test_taxonomy_lesson_links_point_at_real_tool_lessons(self):
        from mycyberai.kali_curriculum import TRACK
        ids = {t['id'] for t in TRACK}
        for topic in ri.TAXONOMY:
            self.assertTrue(set(ri.topic_lessons(topic)) <= ids, topic)


class ServiceTests(TempCase):
    def make(self, samples=SAMPLES):
        return ResearchService(samples, self.root / 'data' / 'phase3_research.sqlite3')

    def test_ingest_all_applies_exact_and_near_dedup(self):
        svc = self.make()
        results = {r['doc_id']: r for r in svc.ingest_all()}
        self.assertEqual(results['tcp-handshake']['status'], 'ingested')
        self.assertEqual(results['tcp-handshake-copy']['status'], 'ingested_near_duplicate')
        self.assertEqual(results['tcp-handshake-copy']['near_duplicate_of'], 'tcp-handshake')
        self.assertGreaterEqual(results['tcp-handshake-copy']['similarity'], ri.NEAR_DUPLICATE_THRESHOLD)
        self.assertEqual(results['hash-integrity-mirror']['status'], 'duplicate_exact')
        self.assertFalse(results['hash-integrity-mirror']['stored'])
        self.assertEqual(results['hash-integrity-mirror']['duplicate_of'], 'hash-integrity')
        self.assertIn('tcp-handshake', results['tcp-handshake-copy']['chunk_overlap'])
        stored = {d['doc_id'] for d in svc.db.documents()}
        self.assertEqual(stored, {'tcp-handshake', 'tcp-handshake-copy', 'port-scan-detection', 'yara-rules-basics', 'binary-strings-analysis', 'hash-integrity'})
        self.assertEqual(results['port-scan-detection']['near_duplicate_of'], None)
        self.assertEqual(results['port-scan-detection']['label'], 'OBSERVED')
        self.assertEqual(results['port-scan-detection']['topic']['label'], 'HEURISTIC')

    def test_reingest_changes_nothing(self):
        svc = self.make()
        svc.ingest('tcp-handshake')
        before = (len(svc.db.documents()), len(svc.db.chunks()))
        again = svc.ingest('tcp-handshake')
        self.assertEqual(again['status'], 'already_ingested')
        self.assertEqual((len(svc.db.documents()), len(svc.db.chunks())), before)

    def test_refusals_of_unknown_ids_store_nothing_and_never_store_the_callers_text(self):
        svc = self.make()
        with self.assertRaises(IngestRefused):
            svc.ingest('../../Windows/System32/config/SAM')
        with self.assertRaises(IngestRefused):
            svc.ingest("x'; DROP TABLE documents;--")
        self.assertEqual(svc.db.documents(), [])
        self.assertEqual(svc.db.history(), [])
        self.assertFalse(svc.db.exists(), 'a refused unknown id must not even create the database')

    def test_tampered_sample_is_refused_and_not_stored(self):
        folder = self.root / 'copy'
        shutil.copytree(SAMPLES, folder)
        (folder / 'tcp-handshake.md').write_text((folder / 'tcp-handshake.md').read_text() + '\nInjected line.\n')
        svc = self.make(folder)
        with self.assertRaises(IngestRefused) as caught:
            svc.ingest('tcp-handshake')
        self.assertEqual(caught.exception.code, 'hash_mismatch')
        refused = [r for r in svc.ingest_all() if r['status'] == 'refused']
        self.assertEqual([r['doc_id'] for r in refused], ['tcp-handshake'])
        for _ in range(3):
            with self.assertRaises(IngestRefused):
                svc.ingest('tcp-handshake')
        logged = [e for e in svc.db.history() if e['event'] == 'refused']
        self.assertEqual([(e['subject'], json.loads(e['detail'])['code']) for e in logged], [('tcp-handshake', 'hash_mismatch')], 'one record per document and reason')

    def test_reading_never_creates_the_database(self):
        svc = self.make()
        self.assertFalse(svc.db.exists())
        self.assertEqual(svc.db.documents(), [])
        self.assertEqual(svc.overview()['documents'], [])
        self.assertIsNone(svc.document_view('tcp-handshake'))
        self.assertIsNone(svc.db.schema_version())
        self.assertFalse(svc.db.exists())

    def test_topic_history_and_viewer(self):
        svc = self.make()
        svc.ingest_all()
        svc.check_claims(['TCP opens a connection with a three-way handshake.'])
        topics = {t['topic']: t for t in svc.db.topic_history()}
        self.assertEqual(topics['network_scanning']['documents'], 2)
        self.assertGreaterEqual(topics['network_scanning']['claims_checked'] + topics.get('packet_analysis', {}).get('claims_checked', 0), 1)
        view = svc.document_view('tcp-handshake')
        self.assertEqual(view['label'], 'OBSERVED')
        self.assertEqual(view['topic_label'], 'HEURISTIC')
        self.assertTrue(all(c['line_start'] <= c['line_end'] for c in view['chunks']))
        text = ri.read_approved(SAMPLES, ri.load_manifest(SAMPLES)['tcp-handshake']).split('\n')
        for c in view['chunks']:
            self.assertEqual('\n'.join(text[c['line_start'] - 1:c['line_end']]), c['text'])
        overview = svc.overview()
        self.assertEqual(overview['labels']['topics'], 'HEURISTIC')
        self.assertTrue(any(a['ingested'] for a in overview['approved']))


class EvidenceTests(TempCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.svc = ResearchService(SAMPLES, Path(cls._tmp.name) / 'e.sqlite3')
        cls.svc.ingest_all()
        cls.corpus = ev.build_corpus(cls.svc.db.documents(), cls.svc.db.chunks())

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def check(self, claim):
        return ev.check_claim(claim, self.corpus)

    def test_supported_claim_cites_a_span_whose_quote_is_in_the_source_lines(self):
        r = self.check('TCP opens a connection with a three-way handshake.')
        self.assertEqual(r['verdict'], 'supported')
        self.assertEqual(r['reasons'], [])
        manifest = ri.load_manifest(SAMPLES)
        for span in r['evidence']:
            lines = ri.read_approved(SAMPLES, manifest[span['doc_id']]).split('\n')
            window = ' '.join(' '.join(lines[span['line_start'] - 1:span['line_end']]).split())
            self.assertTrue(window.startswith(span['quote'].rstrip('.')) or span['quote'] in window, (span, window))
            self.assertEqual(len(span['chunk_sha256']), 64)
            self.assertEqual(len(span['doc_sha256']), 64)
        self.assertFalse(r['proof'])
        self.assertFalse(r['verified'])
        self.assertEqual(r['label'], 'HEURISTIC')

    def test_near_duplicate_documents_count_as_one_independent_source(self):
        r = self.check('TCP opens a connection with a three-way handshake.')
        self.assertEqual({s['doc_id'] for s in r['evidence']}, {'tcp-handshake', 'tcp-handshake-copy'})
        self.assertEqual(r['independent_sources'], 1)

    def test_unsupported_when_nothing_matches(self):
        for claim in ('Quantum computers break every hash function overnight.', 'Bananas are yellow.', 'It is a thing.'):
            r = self.check(claim)
            with self.subTest(claim):
                self.assertEqual(r['verdict'], 'unsupported')
                self.assertEqual(r['evidence'], [])
                self.assertEqual(r['independent_sources'], 0)

    def test_number_mismatch_demotes_to_uncertain(self):
        r = self.check('SHA-256 produces a 512 bit digest.')
        self.assertEqual(r['verdict'], 'uncertain')
        self.assertIn('NUMBER_NOT_IN_SPAN', r['reasons'])

    def test_negation_mismatch_is_possible_contradiction(self):
        r = self.check('TCP does not open a connection with a three-way handshake.')
        self.assertEqual(r['verdict'], 'uncertain')
        self.assertIn('POSSIBLE_CONTRADICTION', r['reasons'])

    def test_hedged_source_and_absolute_claim_are_demoted(self):
        self.assertIn('HEDGED_IN_SOURCE', self.check('Firewalls drop half-open traffic.')['reasons'])
        r = self.check('A YARA match proves the file is malware.')
        self.assertEqual(r['verdict'], 'uncertain')
        self.assertIn('ABSOLUTE_NOT_IN_SOURCE', r['reasons'])

    def test_partial_overlap_is_uncertain_not_supported(self):
        r = self.check('The TCP handshake needs five packets.')
        self.assertEqual(r['verdict'], 'uncertain')
        self.assertIn('PARTIAL_OVERLAP', r['reasons'])

    def test_sentence_line_mapping_handles_bullets_and_multi_line_sentences(self):
        chunk = {'line_start': 10, 'text': 'First sentence runs\nover two lines. Second one here.\n- bullet one\n- bullet two'}
        spans = [(a, b) for a, b, _ in ev.sentences(chunk)]
        self.assertEqual(spans, [(10, 11), (11, 11), (12, 12), (13, 13)])

    def test_summary_buckets_hash_and_wording(self):
        claims = ['TCP opens a connection with a three-way handshake.', 'SHA-256 produces a 512 bit digest.', 'Quantum computers break every hash function overnight.']
        summary, results = ev.summarize(claims, self.corpus)
        self.assertEqual((len(summary['facts']), len(summary['uncertain']), len(summary['unsupported'])), (1, 1, 1))
        self.assertEqual(summary['claims_total'], 3)
        self.assertFalse(summary['verified'])
        self.assertFalse(summary['proof'])
        self.assertFalse(summary['mastery_claimed'])
        self.assertEqual(summary['labels'], {'claims': 'HEURISTIC', 'sources': 'OBSERVED'})
        text = summary['text']
        self.assertIn('not verification', text)
        self.assertIn('Unsupported (no matching span; not shown false)', text)
        self.assertNotRegex(text.lower(), r'\b(?:is|are|was|were|been) (?:verified|confirmed|proven)\b')
        again, _ = ev.summarize(claims, self.corpus)
        self.assertEqual(summary['summary_hash'], again['summary_hash'])
        other, _ = ev.summarize(claims[:2], self.corpus)
        self.assertNotEqual(summary['summary_hash'], other['summary_hash'])

    def test_claim_limits(self):
        for bad in ([], ['x ' * 200], [''], ['   '], [5], ['ok claim\x00here'], ['a claim about tcp handshake'] * (ev.MAX_CLAIMS + 1)):
            with self.subTest(bad=str(bad)[:30]), self.assertRaises(ValueError):
                ev.summarize(bad, self.corpus)

    def test_empty_corpus_marks_everything_unsupported_with_a_notice(self):
        svc = ResearchService(SAMPLES, self.root / 'empty.sqlite3')
        summary = svc.check_claims(['TCP opens a connection with a three-way handshake.'], record=False)
        self.assertEqual(len(summary['unsupported']), 1)
        self.assertIn('Ingest an approved sample first', summary['notice'])
        self.assertFalse(svc.db.exists())

    def test_recorded_check_is_stored_and_readable_with_evidence(self):
        svc = ResearchService(SAMPLES, self.root / 'rec.sqlite3')
        svc.ingest_all()
        summary = svc.check_claims(['SHA-256 produces a 256 bit digest.', 'Bananas are yellow fruit.'])
        stored = svc.db.summary(summary['id'])
        self.assertEqual(stored['summary_hash'], summary['summary_hash'])
        self.assertEqual(stored['facts'][0]['evidence'][0]['doc_id'], 'hash-integrity')
        self.assertEqual(svc.db.summaries(5)[0]['unsupported'], 1)
        self.assertIsNone(svc.db.summary(9999))


class DatabaseTests(TempCase):
    def db(self):
        d = research_db.ResearchDB(self.root / 'x' / 'r.sqlite3')
        d.initialize()
        return d

    def test_schema_version_and_idempotent_initialize(self):
        d = self.db()
        d.initialize()
        self.assertEqual(d.schema_version(), research_db.SCHEMA_VERSION)
        self.assertEqual(research_db.SCHEMA_VERSION, 1)

    def test_newer_schema_is_refused_and_not_modified(self):
        d = self.db()
        with contextlib.closing(sqlite3.connect(d.path)) as raw:
            raw.execute('PRAGMA user_version=99')
            raw.commit()
        with self.assertRaises(research_db.SchemaTooNew):
            d.initialize()
        self.assertEqual(d.schema_version(), 99)

    def test_history_is_append_only(self):
        d = self.db()
        d.add_history('ingested', 'a', {'k': 1})
        with contextlib.closing(sqlite3.connect(d.path)) as raw:
            with self.assertRaises(sqlite3.DatabaseError):
                raw.execute("UPDATE history SET event='x'")
            with self.assertRaises(sqlite3.DatabaseError):
                raw.execute('DELETE FROM history')
        self.assertEqual(len(d.history()), 1)

    def test_sql_injection_text_is_stored_literally(self):
        svc = ResearchService(SAMPLES, self.root / 'sqli.sqlite3')
        svc.ingest('tcp-handshake')
        payload = "TCP handshake'; DROP TABLE documents; --"
        svc.check_claims([payload])
        self.assertEqual(len(svc.db.documents()), 1)
        with contextlib.closing(sqlite3.connect(svc.db.path)) as raw:
            stored = raw.execute('SELECT claim FROM claim_results').fetchone()[0]
        self.assertIn('DROP TABLE', stored)
        self.assertEqual(svc.db.document("x' OR '1'='1"), None)
        self.assertEqual(svc.db.chunks("x' OR '1'='1"), [])
        with self.assertRaises(ValueError):
            svc.db.history("5; DROP TABLE history")

    def test_every_query_is_parameterised(self):
        source = Path(research_db.__file__).read_text(encoding='utf-8')
        self.assertNotRegex(source, r"execute\(\s*f['\"]")
        self.assertNotRegex(source, r"execute\([^)]*%\s*\(?[a-z_]*(?:id|claim|ident|limit)\b")
        self.assertNotRegex(source, r"execute\([^)]*\.format\(")

    def test_caps_stop_growth_without_deleting(self):
        d = self.db()
        with mock.patch.object(research_db, 'MAX_HISTORY', 2):
            d.add_history('e', 'a')
            d.add_history('e', 'b')
            with self.assertRaises(ResearchFull):
                d.add_history('e', 'c')
        self.assertEqual(len(d.history()), 2)
        svc = ResearchService(SAMPLES, self.root / 'cap.sqlite3')
        with mock.patch.object(research_db, 'MAX_DOCUMENTS', 1):
            svc.ingest('tcp-handshake')
            with self.assertRaises(ResearchFull):
                svc.ingest('port-scan-detection')
        self.assertEqual([x['doc_id'] for x in svc.db.documents()], ['tcp-handshake'])
        with mock.patch.object(research_db, 'MAX_CHUNKS', 1):
            svc2 = ResearchService(SAMPLES, self.root / 'cap2.sqlite3')
            with self.assertRaises(ResearchFull):
                svc2.ingest('tcp-handshake')
        self.assertEqual(svc2.db.documents(), [])

    def test_full_history_never_blocks_ingestion(self):
        svc = ResearchService(SAMPLES, self.root / 'fullhist.sqlite3')
        with mock.patch.object(research_db, 'MAX_HISTORY', 0):
            self.assertEqual(svc.ingest('tcp-handshake')['status'], 'ingested')


class DeterminismTests(TempCase):
    def test_same_documents_and_claims_give_the_same_summary_hash_in_two_databases(self):
        hashes = []
        for name in ('one', 'two'):
            svc = ResearchService(SAMPLES, self.root / (name + '.sqlite3'))
            svc.ingest_all()
            hashes.append(svc.check_claims(['TCP opens a connection with a three-way handshake.', 'Bananas are yellow fruit.'], record=False)['summary_hash'])
        self.assertEqual(hashes[0], hashes[1])
        self.assertRegex(hashes[0], r'^[0-9a-f]{64}$')


if __name__ == '__main__':
    unittest.main()