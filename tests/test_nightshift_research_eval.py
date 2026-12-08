"""Phase 3 Nightshift research evaluation suite (t82u).

Deterministic, offline research evaluation tests against synthetic corpus fixtures.
Asserts hash pinning, taxonomy classification, duplicate detection, claim checking,
refusal of tampered files, and documents that advisory staleness is not detected.
"""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from mycyberai.phase3 import research_evidence as ev, research_ingest as ri
from mycyberai.phase3.common import sha256_hex
from mycyberai.phase3.research_service import IngestRefused, ResearchService

FIXTURES_DIR = Path(__file__).resolve().parent / 'fixtures' / 'research_eval'
SAMPLES_DIR = FIXTURES_DIR / 'samples'


def get_active_samples(temp_dir: Path) -> Path:
    """A throw-away copy of the pinned eval corpus, so no test can ever write into the repository fixtures."""
    target = temp_dir / 'samples'
    shutil.copytree(SAMPLES_DIR, target)
    return target


class NightshiftResearchEvalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.samples = get_active_samples(self.root)
        self.db_path = self.root / 'research_eval.sqlite3'
        self.svc = ResearchService(self.samples, self.db_path)
        self.gaps_path = FIXTURES_DIR / 'known_gaps.json'
        self.expect_path = FIXTURES_DIR / 'expect.json'
        self.claims_path = FIXTURES_DIR / 'claims.json'

    def tearDown(self):
        self.tmp.cleanup()

    def test_shipped_eval_manifest_is_pinned_and_matches_the_files(self):
        """The committed manifest carries real sha256 pins (no TODO placeholders) and every pin matches its file."""
        manifest = ri.load_manifest(SAMPLES_DIR)
        for entry in manifest.values():
            with self.subTest(doc=entry['doc_id']):
                self.assertNotEqual(entry['sha256'], 'TODO')
                self.assertEqual(sha256_hex(ri.read_approved(SAMPLES_DIR, entry)), entry['sha256'])
        on_disk = {p.name for p in SAMPLES_DIR.iterdir() if p.name != 'manifest.json'}
        self.assertEqual({e['file'] for e in manifest.values()}, on_disk)

    def test_manifest_schema_and_file_conventions(self):
        """Ensure manifest schema complies with MAX_DOCS, regex, and bounds."""
        manifest_data = json.loads((SAMPLES_DIR / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest_data.get('schema'), 1)
        docs = manifest_data.get('documents', [])
        self.assertGreaterEqual(len(docs), 10)
        self.assertLessEqual(len(docs), ri.MAX_MANIFEST_DOCS)

        for d in docs:
            self.assertTrue(ri.SAFE_ID.match(d['doc_id']), f"Invalid doc_id: {d['doc_id']}")
            self.assertTrue(ri.FILE_RE.match(d['file']), f"Invalid file name: {d['file']}")
            self.assertTrue(1 <= len(d['title']) <= 120, f"Invalid title length: {d['title']}")
            doc_path = SAMPLES_DIR / d['file']
            self.assertTrue(doc_path.is_file(), f"Document missing on disk: {d['file']}")
            size = doc_path.stat().st_size
            self.assertLessEqual(size, ri.MAX_DOC_BYTES)

    def test_topic_classification_matches_expected_taxonomy(self):
        """Verify keyword taxonomy classification across all nine topics plus unclassified."""
        expect = json.loads(self.expect_path.read_text(encoding='utf-8'))
        expected_topics = expect['expected_topics']
        manifest = ri.load_manifest(self.samples)

        for doc_id, expected_topic in expected_topics.items():
            self.assertIn(doc_id, manifest, f"Doc {doc_id} in expect.json not in manifest")
            text = ri.read_approved(self.samples, manifest[doc_id])
            res = ri.classify_topic(text)
            with self.subTest(doc_id=doc_id):
                self.assertEqual(
                    res['topic'],
                    expected_topic,
                    f"Topic mismatch for {doc_id}: expected {expected_topic}, got {res['topic']}"
                )
                self.assertEqual(res['label'], 'HEURISTIC')

    def test_duplicate_and_near_duplicate_detection(self):
        """Verify exact and near duplicate document grouping."""
        expect = json.loads(self.expect_path.read_text(encoding='utf-8'))
        expected_dups = expect['expected_duplicates']

        results = {r['doc_id']: r for r in self.svc.ingest_all()}

        for doc_id, expected_meta in expected_dups.items():
            with self.subTest(doc_id=doc_id):
                self.assertIn(doc_id, results)
                r = results[doc_id]
                self.assertEqual(r['status'], expected_meta['status'])
                if 'duplicate_of' in expected_meta:
                    self.assertEqual(r.get('duplicate_of'), expected_meta['duplicate_of'])
                if 'near_duplicate_of' in expected_meta:
                    self.assertEqual(r.get('near_duplicate_of'), expected_meta['near_duplicate_of'])

    def test_tampered_document_is_refused_by_hash(self):
        """A single byte change in an approved document must cause hash_mismatch refusal."""
        tamper_dir = self.root / 'tampered_samples'
        shutil.copytree(self.samples, tamper_dir)
        target = tamper_dir / 'net-scan-timeout-a.md'
        target.write_bytes(target.read_bytes() + b'\nTAMPER_BYTE\n')

        svc = ResearchService(tamper_dir, self.root / 'tamper.sqlite3')
        with self.assertRaises(IngestRefused) as caught:
            svc.ingest('net-scan-timeout-a')
        self.assertEqual(caught.exception.code, 'hash_mismatch')

    def test_unlisted_document_is_refused(self):
        """An unapproved file placed in samples directory cannot be ingested."""
        (self.samples / 'unlisted.md').write_text('# Unlisted\nSome text.\n', encoding='utf-8')
        with self.assertRaises(IngestRefused) as caught:
            self.svc.ingest('unlisted')
        self.assertEqual(caught.exception.code, 'not_approved')

    def test_claims_verification_against_corpus_and_known_gaps(self):
        """Assert claim verdicts match claims.json, tracking failures via known_gaps.json."""
        self.svc.ingest_all()
        corpus = ev.build_corpus(self.svc.db.documents(), self.svc.db.chunks())

        claims = json.loads(self.claims_path.read_text(encoding='utf-8'))
        self.assertGreaterEqual(len(claims), 30)

        known_gaps = {}
        if self.gaps_path.is_file():
            known_gaps = json.loads(self.gaps_path.read_text(encoding='utf-8'))

        actual_failures = {}
        for c in claims:
            cid = c['id']
            res = ev.check_claim(c['claim'], corpus)
            failures = []

            if res['verdict'] != c['expect_status']:
                failures.append(f"status expected {c['expect_status']!r}, got {res['verdict']!r}")

            cited = {sp['doc_id'] for sp in res.get('evidence', [])}
            missing = set(c.get('expect_cited_docs', [])) - cited
            if missing:
                failures.append(f"expected citations missing: {sorted(missing)} (cited {sorted(cited)})")
            if not c.get('expect_cited_docs') and res['verdict'] == 'unsupported' and res.get('evidence'):
                failures.append("unsupported claim must not cite evidence")
            absent = set(c.get('expect_reasons_include', [])) - set(res.get('reasons', []))
            if absent:
                failures.append(f"expected reasons missing: {sorted(absent)} (got {res.get('reasons')})")

            # Never allow claims to claim certainty or live proof
            if res.get('verified') or res.get('proof'):
                failures.append("claim improperly marked verified or proof")
            if res.get('label') != 'HEURISTIC':
                failures.append(f"claim label must be HEURISTIC, got {res.get('label')}")

            if failures:
                actual_failures[cid] = failures

        failing_ids = set(actual_failures.keys())
        expected_gaps = set(known_gaps.keys())

        new_failures = failing_ids - expected_gaps
        resolved_gaps = expected_gaps - failing_ids

        msg = []
        if new_failures:
            msg.append("NEW UNEXPECTED CLAIM FAILURES:")
            for cid in sorted(new_failures):
                msg.append(f"  [{cid}]: {actual_failures[cid]}")
        if resolved_gaps:
            msg.append("RESOLVED RESEARCH GAPS:")
            for cid in sorted(resolved_gaps):
                msg.append(f"  [{cid}]")

        self.assertEqual(failing_ids, expected_gaps, "\n".join(msg))

    def test_summary_buckets_and_no_verification_labels(self):
        """Summaries must keep facts, uncertain, and unsupported strictly separated without claiming proof."""
        self.svc.ingest_all()
        corpus = ev.build_corpus(self.svc.db.documents(), self.svc.db.chunks())
        claims = [
            "TCP opens a connection with a three-way handshake using SYN, SYN-ACK, and ACK packets.",
            "The default probe timeout for network scanning is 90 seconds.",
            "Quantum computers break every hash function overnight.",
        ]
        summary, _ = ev.summarize(claims, corpus)

        self.assertEqual(len(summary['facts']), 1)
        self.assertEqual(len(summary['uncertain']), 1)
        self.assertEqual(len(summary['unsupported']), 1)

        self.assertFalse(summary['verified'])
        self.assertFalse(summary['proof'])
        self.assertEqual(summary['labels']['claims'], 'HEURISTIC')
        self.assertEqual(summary['labels']['sources'], 'OBSERVED')

        text = summary['text']
        self.assertIn("HEURISTIC lexical overlap, not verification", text)
        self.assertNotIn("verified", text.lower())
        self.assertNotIn("mastered", text.lower())

    def test_staleness_is_not_detected_documented_limitation(self):
        """Documented limitation: the engine does not evaluate dates or supersession."""
        self.svc.ingest_all()
        corpus = ev.build_corpus(self.svc.db.documents(), self.svc.db.chunks())

        # Claim from outdated 2019 advisory that was superseded in 2024
        outdated_claim = (
            "ExampleGate 2.x contains an unvalidated header handling defect that triggers an alert in detection rules."
        )
        res = ev.check_claim(outdated_claim, corpus)

        # Lexical overlap finds the 2019 sentence and marks it supported
        self.assertEqual(res['verdict'], 'supported')
        cited_docs = {s['doc_id'] for s in res['evidence']}
        self.assertIn('advisory-examplegate-2019', cited_docs)

        # The engine lacks temporal/staleness detection; it does NOT flag that the 2024 advisory withdrew it
        self.assertNotIn('STALE', res.get('reasons', []))
        self.assertNotIn('SUPERSEDED', res.get('reasons', []))


if __name__ == '__main__':
    unittest.main()
