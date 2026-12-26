"""PreToolUse guard hook: the agent must stay inside the case folder / KB and never get a shell."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, "agent", "hooks", "guard.py")


@pytest.fixture()
def env(tmp_path):
    case, kb, agent = tmp_path / "case", tmp_path / "kb", tmp_path / "agent"
    for d in (case / "artifacts" / "static", case / "report", kb, agent):
        d.mkdir(parents=True)
    e = dict(os.environ, MALLAB_CASE_DIR=str(case), MALLAB_KB_DIR=str(kb), MALLAB_AGENT_DIR=str(agent))
    return case, kb, e


def run(e, tool, tool_input, cwd):
    payload = json.dumps({"tool_name": tool, "tool_input": tool_input, "cwd": str(cwd)})
    return subprocess.run([sys.executable, GUARD], input=payload, text=True, capture_output=True, env=e).returncode


def test_bash_always_blocked(env):
    case, _, e = env
    assert run(e, "Bash", {"command": "ls"}, case) == 2


def test_read_outside_blocked(env):
    case, _, e = env
    assert run(e, "Read", {"file_path": "/etc/passwd"}, case) == 2


def test_read_inside_allowed(env):
    case, _, e = env
    assert run(e, "Read", {"file_path": "artifacts/static/pe.json"}, case) == 0


def test_write_report_allowed(env):
    case, _, e = env
    assert run(e, "Write", {"file_path": str(case / "report" / "report.md")}, case) == 0


def test_write_binary_extension_blocked(env):
    case, _, e = env
    assert run(e, "Write", {"file_path": str(case / "report" / "x.exe")}, case) == 2


def test_evidence_is_read_only(env):
    case, _, e = env
    assert run(e, "Edit", {"file_path": str(case / "artifacts" / "static" / "pe.json")}, case) == 2


def test_case_claude_md_read_only(env):
    case, _, e = env
    assert run(e, "Write", {"file_path": str(case / "CLAUDE.md")}, case) == 2


def test_path_traversal_blocked(env):
    case, _, e = env
    assert run(e, "Write", {"file_path": str(case / ".." / "elsewhere" / "x.md")}, case) == 2


def test_kb_append_allowed(env):
    case, kb, e = env
    assert run(e, "Edit", {"file_path": str(kb / "lessons.md")}, case) == 0
