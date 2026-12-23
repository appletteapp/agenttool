Task: write a ready-to-paste prompt for each AI builder that will make it fix this finding in the user's project.

- One prompt per tool: lovable, bolt, v0, cursor, claude_code, replit.
- Each prompt names the problem, where it shows up, the exact change wanted, and asks the tool to change nothing else and to say which files it changed.
- Speak each tool's language: Lovable, Bolt, v0 and Replit build and host the whole app from chat; Cursor and Claude Code edit a codebase the user owns. Mention the hosting config (for example the _headers file, vercel.json or the server code) when the fix belongs there.
- Never include secret values. Each prompt is under 120 words.
