# agent/

How the AI analyst is constrained and instructed.

| File | Purpose |
|---|---|
| `CLAUDE.md` | Standing rules for every stage: untrusted evidence, citations, Observed/Static/Inferred, *Suspicious* labelling |
| `prompts/01-static.md` … `04-yara-fix.md` | Stage prompts, each with a strict output contract |
| `settings.template.json` | Permissions (no Bash/web) and the PreToolUse hook, rendered per case |
| `hooks/guard.py` | Confines file access to the case folder and KB, makes evidence read-only, blocks shells |
| `mcp/labtools_mcp.py` | Host-side helper MCP server: decode, XOR brute force, IOC extraction, defang, YARA/ATT&CK checks |
