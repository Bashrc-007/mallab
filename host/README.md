# host/

Runs on the analysis host (Debian 12 or Windows 11) under PowerShell 7.

| File | Purpose |
|---|---|
| `Invoke-LabCase.ps1` | Analyse one sample archive end-to-end (5 stages, revert between stages) |
| `Watch-Inbox.ps1` | Drop-folder queue: every archive in `inbox/` becomes a case |
| `LabVM.psm1` | `vmrun` wrappers, LabRunner protocol, artifact export, Claude Code stage runner |
| `Test-LabHealth.ps1` | Malware-free end-to-end check (revert, runner, Ghidra MCP, Claude ↔ MCP, x64dbg port, firewall) |
| `initialize-host-linux.sh` | Linux host setup (apt/dnf/zypper/pacman): pwsh, Claude Code, venv, nftables isolation, `config/lab.json` |
| `initialize-host-macos.sh` | Intel Mac + VMware Fusion: Homebrew deps, pwsh, Claude Code, venv, pf isolation, `config/lab.json` (`HostType: fusion`) |
| `Initialize-Host.ps1` | Windows host setup: Python deps, Windows Firewall isolation, VMX hardening |
