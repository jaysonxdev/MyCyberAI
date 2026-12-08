"""The 14 intermediate practice questions are grounded in each tool's intermediate lesson text.

Offline and data only. For every question the test checks that what it quotes is in the lesson, and that the
fact its right answer rests on is in both the lesson and the question's own text.
"""
import re
import unittest

from mycyberai import learning_workflow as workflow
from mycyberai import lesson_quiz

TOOLS = ('strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap')

# question id -> phrases that must occur in the lesson text and in the question (prompt, right choice or why-right).
GROUNDING = {
    'strings-observation-vs-guess': ('appear as one readable line',),
    'strings-better-answer': ('characters config.txt are visible',),
    'yara-observation-vs-guess': ('which this lesson defines as a match',),
    'yara-edit-the-rule': ('editing the rule during this lesson and expecting the app to run it', 'a fictional rule file'),
    'binwalk-header-line': ('a decimal offset and a description',),
    'binwalk-better-answer': ('possible means the bytes resembled a pattern', 'a resemblance is not a valid image'),
    'ghidra-observation-vs-guess': ('is true when a length is greater than eight',),
    'ghidra-function-name': ('gives one invented function the name check_length',),
    'volatility-value-row': ('fictional lab snapshot', 'the detected system is windows'),
    'volatility-one-field': ('basic system information', 'treating one info field as a full investigation'),
    'wireshark-arrow-direction': ('the arrow shows who sends that fictional packet',),
    'wireshark-reply-not-safety': ('was not observed on a real network',),
    'nmap-header-row': ('four columns',),
    'nmap-open-is-not-vulnerable': ('an open port in this invented table is not a confirmed vulnerability', 'confirmed vulnerability'),
}


def norm(text):
    return re.sub(r'\s+', ' ', str(text).casefold()).strip()


def strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings_in(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings_in(item)


class IntermediateQuizTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lessons = workflow.verified_lessons()
        cls.text = {tool: norm(' '.join(strings_in([cls.lessons[tool]['card'], cls.lessons[tool]['teaching']['levels']['intermediate']])))
                    for tool in TOOLS}
        cls.questions = {tool: [q for q in lesson_quiz.QUESTIONS[tool] if q['level'] == 'intermediate'] for tool in TOOLS}

    def test_fourteen_questions_two_per_tool_and_the_grounding_table_covers_exactly_them(self):
        ids = [q['id'] for tool in TOOLS for q in self.questions[tool]]
        self.assertEqual(len(ids), 14)
        self.assertEqual(set(ids), set(GROUNDING))
        for tool in TOOLS:
            self.assertEqual(len(self.questions[tool]), 2, tool)

    def test_every_phrase_is_in_the_lesson_and_in_the_question(self):
        for tool in TOOLS:
            for q in self.questions[tool]:
                own = norm(' '.join([q['prompt'], q['choices'][q['correct']], q['why_right']]))
                for phrase in GROUNDING[q['id']]:
                    self.assertIn(phrase, self.text[tool], (q['id'], 'not in the lesson'))
                    self.assertIn(phrase, own, (q['id'], 'not in the question'))

    def test_everything_a_prompt_quotes_is_in_the_lesson(self):
        seen = 0
        for tool in TOOLS:
            for q in self.questions[tool]:
                for quoted in re.findall(r'"([^"]+)"', q['prompt']):
                    seen += 1
                    self.assertIn(norm(quoted), self.text[tool], (q['id'], quoted))
        self.assertEqual(seen, 14)

    def test_every_question_asks_about_the_one_fixed_example_it_names(self):
        for tool in TOOLS:
            card = self.lessons[tool]['card']
            lines = [norm(row['line']) for row in card['simulated_output']['lines']]
            for q in self.questions[tool]:
                quoted = [norm(item) for item in re.findall(r'"([^"]+)"', q['prompt'])]
                known = lines + [norm(card['practice'])] + [norm(item) for item in card['mistakes']]
                known += [norm(card['command_preview']['text'])]
                self.assertTrue(quoted, q['id'])
                for item in quoted:
                    self.assertTrue(any(item in other for other in known), (q['id'], item))

    def test_only_documentation_addresses_and_no_command_or_target_to_use(self):
        for tool in TOOLS:
            for q in self.questions[tool]:
                parts = [q['prompt'], q['why_right'], *q['choices'].values(), *q['why_wrong'].values()]
                for part in parts:
                    for address in re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', part):
                        self.assertTrue(address.startswith('192.0.2.'), (q['id'], address))
                    self.assertIsNone(re.search(r'\b(sudo|chmod|curl|wget|ssh -|rm -rf)\b', part), (q['id'], part))
                    self.assertNotIn('http', part.lower(), q['id'])

    def test_a_wrong_choice_never_states_the_fixed_example_as_something_to_run(self):
        for tool in TOOLS:
            command = self.lessons[tool]['card']['command_preview']['text']
            for q in self.questions[tool]:
                for text in (*q['choices'].values(), *q['why_wrong'].values(), q['why_right']):
                    self.assertFalse(re.search(r'\b(you should|please|now) run\b', text.lower()), (q['id'], text))
                    self.assertNotIn('run ' + command.lower(), text.lower())

    def test_each_intermediate_question_links_to_a_study_point_that_exists_in_the_lesson(self):
        from mycyberai.curriculum_explanations import STUDY_POINT_ORDER
        order = {point_id for point_id, _title in STUDY_POINT_ORDER}
        for tool in TOOLS:
            for q in self.questions[tool]:
                self.assertIn(q['study_point'], order, q['id'])

    def test_intermediate_and_beginner_ids_and_prompts_do_not_repeat(self):
        for tool in TOOLS:
            beginner = [q for q in lesson_quiz.QUESTIONS[tool] if q['level'] == 'beginner']
            self.assertFalse({q['id'] for q in beginner} & {q['id'] for q in self.questions[tool]})
            self.assertFalse({q['prompt'] for q in beginner} & {q['prompt'] for q in self.questions[tool]})

    def test_the_questions_teach_the_intermediate_skill(self):
        # Observation against guess, header against result, or the better answer: the three ways the intermediate text is built.
        words = ('observation', 'guess', 'shows', 'show', 'better answer', 'mistake', 'describe', 'tell you', 'tell which', 'goes beyond', 'stays within')
        for tool in TOOLS:
            for q in self.questions[tool]:
                self.assertTrue(any(word in q['prompt'].lower() for word in words), q['id'])

    def test_every_answer_checks_out_through_the_public_function(self):
        for tool in TOOLS:
            for q in self.questions[tool]:
                self.assertEqual(lesson_quiz.check_answer(tool, q['id'], q['correct'])['outcome'], 'correct', q['id'])
                for key in set('abc') - {q['correct']}:
                    self.assertEqual(lesson_quiz.check_answer(tool, q['id'], key)['outcome'], 'incorrect', (q['id'], key))


if __name__ == '__main__':
    unittest.main()