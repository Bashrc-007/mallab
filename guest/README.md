# guest/

Copied into the Windows/FLARE-VM guest. `Setup-Guest.ps1` runs once (phases `Online` then `Isolate`);
everything in `lab/` lands in `C:\lab\scripts` and is triggered by the host through the `LabRunner` scheduled task.

| File | Stage |
|---|---|
| `lab/Invoke-StaticTriage.ps1`, `lab/pe_triage.py` | 1 - extract archive, capa, FLOSS, DIE, sigcheck, ExifTool, YARA, ilspycmd |
| `lab/Start-GhidraMcp.ps1` | 1/3 - headless Ghidra over MCP |
| `lab/Invoke-DynamicRun.ps1`, `lab/summarize_dynamic.py` | 2 - FakeNet-NG, Procmon, Sysmon, pe-sieve, autoruns diff, summary |
| `lab/Start-X64dbgMcp.ps1`, `lab/Invoke-DebugCollect.ps1` | 3 - x64dbg over MCP, post-session dumps |
| `lab/Invoke-YaraValidate.ps1` | 5 - rules vs sample and goodware |
| `lab/Export-Artifacts.ps1` | text-only export + AES-encrypted binaries |
| `lab/Invoke-LabRunner.ps1`, `lab/Common.ps1` | elevated runner and shared helpers |
