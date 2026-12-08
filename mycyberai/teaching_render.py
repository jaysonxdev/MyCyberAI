"""Render authored depth choices without inference, execution or verification claims."""
def render_intro(curriculum,level,depth='deep',technical_depth=None):
 from .teaching_simplifications import SIMPLE_LESSONS
 meaning=getattr(curriculum,level+'_explanation')
 title=f"### New Lesson: {curriculum.title} ({level.title()} Level)"
 if depth=='quick':
  example=SIMPLE_LESSONS.get(curriculum.topic_id,('',curriculum.default_example))[1]
  text=title+'\n\n'+meaning+'\n\n'+example
 else:
  text=(title+'\n\n#### 1. Everyday Analogy\n'+curriculum.analogy+'\n\n#### 2. Clear Concept Explanation\n'+meaning+'\n\n#### 3. Focused Example\n'+curriculum.default_example)
  if depth=='mastery':
   text+='\n\n## Worked expansion\n'
   for sub in list(curriculum.sub_concepts.values())[:3]:
    text+='\n### '+sub.title+'\n'+sub.explanation+'\n\n'+sub.example_code+'\n'
   if not curriculum.sub_concepts:
    text+=curriculum.secondary_analogy+'\n\n'+curriculum.secondary_example+'\n\n'+curriculum.tertiary_example
   text+='\n\nExplain each step, compare the examples, and identify which assumptions would change the result. This is study material, not evidence of mastery.'
 if technical_depth=='expert':
  text+='\n\n## Implementation review\n'+curriculum.advanced_explanation+'\n\nContrast this alternative: '+curriculum.tertiary_example+'\n\nIdentify a boundary case, the preconditions for the example, and a failure mode. Distinguish an implementation detail from a guarantee.'
 elif technical_depth=='research-grade':
  text+='\n\n## Research plan ? not findings\nHypothesis to examine: '+curriculum.beginner_explanation+'\n\nUse a minimal reproducible case for '+curriculum.title+'. Compare an expected case with a boundary case. Specify the input, expected observation, and an outcome that would falsify the hypothesis before collecting data. Record versions, controls and measurement uncertainty. Primary-source verification is still required for version-specific claims. No experiment or retrieval has occurred.'
 if depth!='quick':text+='\n\n## Optional knowledge check\n'+curriculum.comprehension_question+'\nReply with your answer, or x.x for a simpler explanation.'
 return text+'\n\n*Authored text only. Examples have not been executed; no source verification is claimed.*'
