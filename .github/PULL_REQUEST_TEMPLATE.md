## What and why

## How it was tested
- [ ] `make check` passes (ruff, pytest, PowerShell parse, shellcheck)
- [ ] Canary re-run if a prompt, collector or the guard hook changed (attach the `canary_score.md` table)

## Safety checklist
- [ ] No live malware, real environment IOCs or credentials in this PR
- [ ] Agent still has no shell/web access; host still receives text evidence only
- [ ] Indicators remain labelled *Suspicious* until confirmed
- [ ] `CHANGELOG.md` updated under *Unreleased*
