# Bootstrap with Claude Code

Claude Code can do roughly 85-90% of the build. The runbooks split the work into phases with acceptance checks and
**GATEs** where it stops for you. Progress is kept in `BOOTSTRAP_STATE.md` (git-ignored), so a new session continues
where the last one stopped.

| Host | Runbook | Starting point |
|---|---|---|
| Debian 12 | [`runbooks/BOOTSTRAP-LINUX.md`](../runbooks/BOOTSTRAP-LINUX.md) | Existing Windows 10/11 VM, `initialize-host-linux.sh` already run |
| Windows 11 | [`runbooks/BOOTSTRAP-WINDOWS.md`](../runbooks/BOOTSTRAP-WINDOWS.md) | Nothing but VMware, Claude Code and a Windows ISO |

## What stays manual (by design)

- Installing VMware Workstation and signing in to Claude Code
- Turning off **Tamper Protection** in the guest (cannot be scripted - that is its purpose)
- Saying "go" before the guest loses internet access
- Supplying real samples (the agent never downloads malware)

## Prompt (Debian host)

Start in the repo (`cd ~/MalLab && claude`), choose a model (`/model opus`), then paste:

```text
You are finishing the MalLab automated malware-analysis lab on this Debian 12 host.
First read runbooks/BOOTSTRAP-LINUX.md, README.md, and BOOTSTRAP_STATE.md if it exists.
Then execute runbooks/BOOTSTRAP-LINUX.md phase by phase, starting at the first phase not marked done.

Rules:
- Follow the Ground rules strictly. Stop at every GATE and wait for my reply.
- Before each phase: show a 3-5 line plan. After each phase: show the acceptance results and update BOOTSTRAP_STATE.md.
- If the same step fails twice the same way, stop and show me the error and your diagnosis.

Context:
- The VM is at <PATH_TO_VMX>. FLARE-VM is not installed yet.
- My current admin account in that VM is <WINDOWS_USER>. I will give you its password when you ask.

Final goal: the last phase complete. That means a canary PASS, and one real sample analysed with report.md,
iocs.json, an ATT&CK layer, validated YARA, and review.md.
```

## Prompt (Windows host)

Same structure; replace the runbook path with `runbooks/BOOTSTRAP-WINDOWS.md` and give the Windows ISO path,
the VM folder and the host-only VMnet in *Context*.

## Optional skills

MalLab's `agent/CLAUDE.md` and stage prompts already act as the analysis skill. Third-party skills can add methodology;
review their `SKILL.md` and pin a commit before installing, because a skill runs with your agent's permissions.

| Skill | Why |
|---|---|
| [EncidXVII/claude-reverse-engineering-skill](https://github.com/EncidXVII/claude-reverse-engineering-skill) | Malware-analysis playbook (triage, strings, config extraction, IOCs, YARA); treats binary text as data; Apache-2.0 |
| [YARA HQ skills](https://yarahq.github.io/) | YARA rule generation and quality checks |
| [mitsuhiko/agent-stuff `ghidra`](https://github.com/mitsuhiko/agent-stuff) | Headless Ghidra fallback if `pyghidra-mcp` is unavailable |

In MalLab's headless stages the agent has no shell, so skill scripts do not run; only their methodology applies.
