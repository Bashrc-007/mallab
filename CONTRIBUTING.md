# Contributing

Thanks for considering a contribution. MalLab favours small, well-evidenced changes.

## Ground rules

- **No live malware in issues, PRs or tests.** Use the benign canary (`tools/canary/`) or synthetic telemetry.
- Keep the security model intact: the agent gets no shell/web, the host only ever receives text evidence, and
  binaries leave the guest encrypted. A PR that relaxes any of these needs a clear justification.
- Indicators in examples and prompts are **Suspicious** until confirmed; keep that wording.

## Development setup

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
make check          # ruff + pytest + PowerShell parse + shellcheck
```

PowerShell 7 (`pwsh`) and `shellcheck` are needed for the full `make check`.

## Pull requests

1. One topic per PR; describe the problem, the change and how you tested it.
2. Run `make check` and include the output summary.
3. If you change a stage prompt or the guard hook, re-run the canary end-to-end
   (`runbooks/` phase "Canary validation") and attach the `canary_score.md` table.
4. Update `CHANGELOG.md` under *Unreleased*.

## Good first contributions

- Support for another MCP server (radare2, Frida, dnSpyEx) following the pyghidra-mcp / x64dbg-mcp pattern
- New labtools decoders (AES-CBC/ECB, custom base64 alphabets)
- Sysmon/Procmon summariser improvements with synthetic tests
