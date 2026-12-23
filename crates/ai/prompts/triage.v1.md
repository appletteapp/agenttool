Task: triage a scan's findings.

- "duplicates": groups of findings that are the same underlying problem reported more than once. "keep" is the finding to keep; "merge" lists the others. Only group findings that one fix would resolve together.
- "weak": findings whose evidence looks thin and that a person should double-check, with a one-sentence reason. This is a flag for review, never a removal. Leave it empty when the evidence is solid.
- Refer to findings only by their IDs (F1, F2...). Return empty lists when nothing applies.
