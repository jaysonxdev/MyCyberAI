"""Nightshift t82u regression tests for defects found by the teaching/research evaluation datasets.

1. is_followup() treated every short "why ..." and "what is the ..." question as a follow-up, so a conversation whose FIRST message was
   such a question had no teaching root and x.x could not return to it.
2. check_claim() judged only the single best span, so conflicting approved notes were hidden and the verdict depended on document order.
Offline: fakes only, temp folders, no sockets."""
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.phase3 import research_evidence as ev
from mycyberai.phase3.research_service import ResearchService
from mycyberai.phase3.common import sha256_hex
from mycyberai.question_intent import classify, is_followup, topic_root
from test_app import FakeModel


class FollowupRegression(unittest.TestCase):
    STANDALONE = (
        'Why does hashing not decrypt?',
        'why is my TCP connection refused on port 80?',
        'Why does a stateful firewall inspect connection tables?',
        'What is the difference between static and dynamic malware analysis?',
        'What is phishing and how do email headers reveal it?',
    )
    FOLLOWUPS = (
        'why?', 'Why', 'why not?', 'why does that happen?', 'why is it so?', 'what does that flag do?', 'what is that?',
        'what does the flag do?', 'what is the default length?', 'what is the connection state table?', 'what does the recursive resolver do?',
        'give another example', 'explain it', 'how does it work?', 'what about the previous step?',
    )

    def test_standalone_questions_are_not_followups(self):
        for message in self.STANDALONE:
            with self.subTest(message=message):
                self.assertFalse(is_followup(message))
                self.assertFalse(classify(message)['followup'])

    def test_real_followups_stay_followups(self):
        for message in self.FOLLOWUPS:
            with self.subTest(message=message):
                self.assertTrue(is_followup(message))

    def test_first_message_why_question_is_the_root(self):
        for message in self.STANDALONE:
            with self.subTest(message=message):
                self.assertEqual(topic_root([message]), message)
                self.assertEqual(topic_root([message, 'give another example', 'what does that mean?', 'x.x']), message)

    def test_followup_only_conversation_still_has_no_root(self):
        self.assertEqual(topic_root(['why?', 'x.x']), '')
        self.assertEqual(topic_root(['give another example', 'what is that?']), '')

    def test_explicit_new_topic_still_starts_a_new_root(self):
        self.assertEqual(topic_root(['Why does hashing not decrypt?', 'new topic: What is DNS?', 'x.x']), 'What is DNS?')


class PlainChatReteachRegression(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=str(Path(self.temp.name) / 'c.sqlite3')), self.model))
        self.client.__enter__()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(lambda: self.client.__exit__(None, None, None))

    def test_xx_after_why_question_and_followups_reteaches_the_original_question(self):
        ident = self.client.post('/api/conversations', json={}).json()['id']
        for message in ('Why does hashing not decrypt?', 'give another example', 'what does that mean?'):
            self.client.post('/api/conversations/%s/messages' % ident, json={'message': message})
        self.model.received = None
        response = self.client.post('/api/conversations/%s/messages' % ident, json={'message': 'x.x'})
        self.assertEqual(response.status_code, 200)
        prompt = self.model.received[0]['content']
        self.assertIn('Reteach from the beginning', prompt)
        self.assertIn('Why does hashing not decrypt?', prompt)
        self.assertNotIn('There is no earlier question in this conversation', prompt)


def _sandbox(root, docs):
    folder = Path(root) / 'samples'
    folder.mkdir(exist_ok=True)
    entries = []
    for i, (name, text) in enumerate(docs.items()):
        (folder / name).write_bytes(text.encode('utf-8'))
        entries.append({'doc_id': 'doc-%d' % i, 'file': name, 'sha256': sha256_hex(text.replace('\r\n', '\n')), 'title': 'T%d' % i})
    (folder / 'manifest.json').write_text(json.dumps({'schema': 1, 'documents': entries}), encoding='utf-8')
    return folder


LINE_30 = 'The default probe timeout for network scanning is 30 seconds.\nProbe packets detect listening services on open ports.\n'
LINE_60 = 'The default probe timeout for network scanning is 60 seconds.\nProbe packets detect listening services on open ports.\n'
CLAIM_30 = 'The default probe timeout for network scanning is 30 seconds.'
CLAIM_60 = 'The default probe timeout for network scanning is 60 seconds.'


class ConflictingEvidenceRegression(unittest.TestCase):
    def corpus(self, docs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        service = ResearchService(_sandbox(tmp.name, docs), Path(tmp.name) / 'r.sqlite3')
        service.ingest_all()
        return ev.build_corpus(service.db.documents(), service.db.chunks())

    def test_disagreeing_notes_make_both_claims_uncertain_and_cite_both(self):
        corpus = self.corpus({'a.md': '# A\n\n' + LINE_30, 'b.md': '# B\n\n' + LINE_60})
        for claim in (CLAIM_30, CLAIM_60):
            with self.subTest(claim=claim):
                result = ev.check_claim(claim, corpus)
                self.assertEqual(result['verdict'], 'uncertain')
                self.assertIn('CONFLICTING_EVIDENCE', result['reasons'])
                self.assertEqual({s['doc_id'] for s in result['evidence']}, {'doc-0', 'doc-1'})
                self.assertFalse(result['verified'])
                self.assertFalse(result['proof'])

    def test_verdict_does_not_depend_on_document_order(self):
        one = self.corpus({'a.md': '# A\n\n' + LINE_30, 'b.md': '# B\n\n' + LINE_60})
        two = self.corpus({'a.md': '# A\n\n' + LINE_60, 'b.md': '# B\n\n' + LINE_30})
        for claim in (CLAIM_30, CLAIM_60):
            self.assertEqual(ev.check_claim(claim, one)['verdict'], ev.check_claim(claim, two)['verdict'])

    def test_agreeing_notes_and_single_notes_are_not_flagged_as_conflicts(self):
        single = self.corpus({'a.md': '# A\n\n' + LINE_30})
        agree = self.corpus({'a.md': '# A\n\n' + LINE_30, 'b.md': '# B\n\nProbe timing templates balance speed and load.\n\n' + LINE_30.replace('The default', 'The default')})
        for corpus in (single, agree):
            result = ev.check_claim(CLAIM_30, corpus)
            self.assertNotIn('CONFLICTING_EVIDENCE', result['reasons'])
            self.assertEqual(result['verdict'], 'supported')

    def test_hedged_versus_flat_statement_is_a_conflict(self):
        flat = 'A scanner always retries unanswered probes before marking a port closed.\nRetries use a fixed delay between probes.\n'
        soft = 'A scanner usually retries unanswered probes before marking a port closed.\nRetries use a fixed delay between probes.\n'
        corpus = self.corpus({'a.md': '# A\n\n' + flat, 'b.md': '# B\n\n' + soft})
        result = ev.check_claim('A scanner retries unanswered probes before marking a port closed.', corpus)
        self.assertEqual(result['verdict'], 'uncertain')
        self.assertIn('CONFLICTING_EVIDENCE', result['reasons'])

    def test_the_change_never_upgrades_a_verdict(self):
        corpus = self.corpus({'a.md': '# A\n\n' + LINE_30, 'b.md': '# B\n\n' + LINE_60})
        result = ev.check_claim('Quantum computers break every hash function overnight.', corpus)
        self.assertEqual(result['verdict'], 'unsupported')
        self.assertNotIn('CONFLICTING_EVIDENCE', result['reasons'])


if __name__ == '__main__':
    unittest.main()
