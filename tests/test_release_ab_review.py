"""t77u independent-review regressions for the unified A+B release candidate (offline; fake model, in-process TestClient, no socket)."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import RETEACH_RULE
from mycyberai.question_intent import topic_root
from test_app import FakeModel


class FlagDrilldownKeepsTheRootTests(unittest.TestCase):
    """Review finding R-1: 'what does -sV do?' (no tool named) used to become the new root, so x.x reteached the flag, not nmap."""

    def test_flag_question_without_the_tool_name_stays_inside_the_tool_lesson(self):
        self.assertEqual(topic_root(['What is nmap?', 'what does -sV do?', 'x.x']), 'What is nmap?')
        self.assertEqual(topic_root(['What is nmap?', 'what does --script do?', 'how is -p different?', 'x.x']), 'What is nmap?')
        self.assertEqual(topic_root(['Explain wireshark', 'what is the -r option?', 'simplify']), 'Explain wireshark')

    def test_a_flag_question_that_names_another_tool_is_still_a_new_concept(self):
        self.assertEqual(topic_root(['What is nmap?', 'what does strings -a do?']), 'what does strings -a do?')

    def test_without_a_tool_root_a_flag_question_behaves_as_before(self):
        self.assertEqual(topic_root(['What is a hash?', 'what does -a do?']), 'What is a hash?')   # t83u decision 4: tool-less side question keeps the root
        self.assertEqual(topic_root(['what does -a do?']), 'what does -a do?')

    def test_a_hyphenated_word_is_not_a_flag(self):
        from mycyberai.question_intent import _FLAG
        self.assertIsNone(_FLAG.search('What is a well-known port?'))   # the original property: a hyphen inside a word is never a flag
        self.assertIsNone(_FLAG.search('What is e-mail spoofing?'))
        # t83u decision 4: a tool-less side question keeps the root whether or not it holds a hyphenated word.
        self.assertEqual(topic_root(['What is nmap?', 'What is a well-known port?']), 'What is nmap?')
        self.assertEqual(topic_root(['What is nmap?', 'What is e-mail spoofing?']), 'What is nmap?')

    def test_explicit_new_topic_still_wins_after_a_flag_question(self):
        self.assertEqual(topic_root(['What is nmap?', 'what does -sV do?', 'new topic: what is DNS?']), 'what is DNS?')


class _Chat(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / 'r.sqlite3')
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=self.path), self.model))
        self.client.__enter__()
        self.ident = self.client.post('/api/conversations', json={'teaching_level': 'intermediate'}).json()['id']

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def send(self, message):
        response = self.client.post('/api/conversations/' + self.ident + '/messages', json={'message': message})
        self.assertEqual(response.status_code, 200)
        return self.model.received[0]['content']


class FlagDrilldownInPlainChat(_Chat):
    def test_xx_after_a_flag_question_reteaches_the_original_tool_question(self):
        self.send('What is nmap?')
        self.send('what does -sV do?')
        prompt = self.send('x.x')
        self.assertIn(RETEACH_RULE, prompt)
        line = [x for x in prompt.splitlines() if x.startswith('Original question to reteach')][0]
        self.assertIn('"What is nmap?"', line)
        self.assertNotIn('-sV', line)


class ConversationDeleteSurvivesAccuracyCleanupFailure(_Chat):
    """Review finding R-2: the accuracy tidy-up ran after the conversation was already deleted and could turn a successful delete into a 500."""

    def test_delete_succeeds_even_if_the_accuracy_cleanup_fails(self):
        self.send('What is nmap?')
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM message_accuracy WHERE conversation_id=?', (self.ident,)).fetchone()[0], 1)
            db.execute("CREATE TRIGGER block_cleanup BEFORE DELETE ON message_accuracy BEGIN SELECT RAISE(ABORT,'blocked'); END")
            db.commit()
        finally:
            db.close()
        response = self.client.delete('/api/conversations/' + self.ident)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {'deleted': True, 'id': self.ident})
        self.assertEqual(self.client.get('/api/conversations/' + self.ident).status_code, 404)

    def test_normal_delete_still_removes_the_accuracy_rows(self):
        self.send('What is nmap?')
        self.assertEqual(self.client.delete('/api/conversations/' + self.ident).status_code, 200)
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM message_accuracy').fetchone()[0], 0)
        finally:
            db.close()


if __name__ == '__main__':
    unittest.main()