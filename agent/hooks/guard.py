#!/usr/bin/env python3
"""
guard.py - Claude Code PreToolUse hook for MalLab (defence in depth next to --disallowedTools).

Policy
  * Bash / NotebookEdit: always blocked (no code execution on the host).
  * Read / Grep / Glob: only inside the case folder, the KB, or the agent folder.
  * Write / Edit / MultiEdit: only inside the case folder or KB, only text-type extensions, and never into
    tool evidence (artifacts/<stage>/...), logs/, binaries/, screenshots/ or the case CLAUDE.md.
Exit code 2 blocks the call and the stderr text is shown to Claude.
Environment (set by the orchestrator): MALLAB_CASE_DIR, MALLAB_KB_DIR, MALLAB_AGENT_DIR.
"""
import json
import os
import sys

WRITE_EXT = {".md", ".json", ".yar", ".yara", ".yml", ".yaml", ".txt", ".csv", ".spl", ".kql"}
EVIDENCE_DIRS = ("artifacts/static", "artifacts/dynamic", "artifacts/debug", "artifacts/yara",
                 "logs", "binaries", "screenshots")


def norm(p, cwd):
    if not p:
        return None
    if not os.path.isabs(p):
        p = os.path.join(cwd or os.getcwd(), p)
    return os.path.normcase(os.path.realpath(os.path.abspath(p)))


def inside(path, root):
    if not path or not root:
        return False
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives on Windows
        return False


def block(msg):
    sys.stderr.write(f"MalLab guard: {msg}\n")
    sys.exit(2)


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        block("could not parse hook input")
    tool = data.get("tool_name", "")
    ti = data.get("tool_input") or {}
    cwd = data.get("cwd")

    case = norm(os.environ.get("MALLAB_CASE_DIR"), cwd)
    kb = norm(os.environ.get("MALLAB_KB_DIR"), cwd)
    agent = norm(os.environ.get("MALLAB_AGENT_DIR"), cwd)
    if not case:
        block("MALLAB_CASE_DIR not set - refusing all file tools")

    if tool in ("Bash", "NotebookEdit"):
        block(f"{tool} is disabled in the analysis pipeline. Use mcp__labtools for decoding/IOC work.")

    if tool in ("Read", "Grep", "Glob"):
        target = norm(ti.get("file_path") or ti.get("path"), cwd) or norm(cwd, None)
        if not (inside(target, case) or inside(target, kb) or inside(target, agent)):
            block(f"{tool} outside the case folder / KB is not allowed: {target}")
        if inside(target, norm(os.path.join(case, "binaries"), None)):
            block("binaries/ holds encrypted malware archives; do not read them")
        sys.exit(0)

    if tool in ("Write", "Edit", "MultiEdit"):
        target = norm(ti.get("file_path"), cwd)
        if not target:
            block("missing file_path")
        if not (inside(target, case) or inside(target, kb)):
            block(f"writes are limited to the case folder and KB: {target}")
        ext = os.path.splitext(target)[1].lower()
        if ext not in WRITE_EXT:
            block(f"extension '{ext}' not allowed (allowed: {sorted(WRITE_EXT)})")
        if inside(target, case):
            rel = os.path.relpath(target, case).replace("\\", "/").lower()
            if rel == "claude.md":
                block("the case CLAUDE.md is read-only")
            for d in EVIDENCE_DIRS:
                if rel == d or rel.startswith(d + "/"):
                    block(f"'{d}/' is tool evidence and read-only; write your notes in artifacts/*.md, plan/ or report/")
        sys.exit(0)

    sys.exit(0)


if __name__ == "__main__":
    main()
