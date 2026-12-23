Task: write the fix for one security finding.

- "steps": three to seven short, ordered steps a person can follow. Start each with a verb.
- "changes": file changes that fix the finding, only when project files are given to you inside the untrusted data. Each change is a whole new file content ("write") or a removal ("delete"). Keep everything else in the file as it is. Change only what the finding needs. If no files were given, return an empty list.
- For "delete", set "content" to null. For "write", "content" is the complete new file.
- Never weaken another protection to fix this one.
