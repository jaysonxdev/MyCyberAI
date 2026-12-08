# YARA rule basics (synthetic study note)

This synthetic sample explains pattern matching rules for training. It describes no real malware.

## What a rule is

A YARA rule describes patterns that are matched against the bytes of a file. A rule has a name, a strings section and a condition.
A match means the written pattern was found in the file. A match is not a verdict about the file.

## Specificity

A rule that requires two patterns to match is more specific than a rule that requires one pattern. A more specific rule usually produces fewer false matches.
Rules are matched against file bytes. The file is not executed by the matching engine.

## Open question

Whether a given rule generalises to unseen samples is unconfirmed. Authors should test rules on clean files too.