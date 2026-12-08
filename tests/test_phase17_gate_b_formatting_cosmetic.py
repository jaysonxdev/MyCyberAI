"""Final cosmetic card contract plus the unchanged existing formatting suite."""
import unittest
from test_telegram_foundation import TestTelegramFormatting
from mycyberai.telegram.formatting import format_learning_progress_card

class LearningCardCosmetic(unittest.TestCase):
 def test_ascii_prefixes_preserve_markdown_and_message_contents(self):
  for metrics,cycles,overlap in [({},'Unavailable','Not checked'),({'simulated_cycles_completed':3,'contamination_detected':False},'3','No duplicate detected in fixture data'),({'simulated_cycles_completed':0,'contamination_detected':True},'0','Duplicate detected')]:
   with self.subTest(metrics=metrics):
    lines=format_learning_progress_card(metrics).splitlines()
    self.assertEqual(lines,[
     '*Fixture Evaluation Status*',
     r'\- Model accuracy and learning progress: `Not evaluated`',
     rf'\- Fixture cycles recorded: `{cycles}`',
     rf'\- Fixture overlap check: `{overlap}`',
     r'\- Real model evaluation / training: `NOT PERFORMED`',
     r'\- Model promotion: `DISABLED`',
    ])
