# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Multi-distro Linux installer (apt, dnf, zypper, pacman; PowerShell 7.4 LTS tarball) and an Intel-macOS
  installer for VMware Fusion (`VMware.HostType = fusion`, pf isolation anchor).
- Case study: njRAT 0.7d "Lime" (`case-studies/njrat-0.7d-lime-08d404f0/`) with YARA, Sigma, Suricata, IOCs CSV,
  ATT&CK Navigator layer and generic Splunk / KQL hunt plays.

## [0.1.0] - 2026-12-20

### Added
- Five-stage agentic pipeline: static (FLARE-VM tools + headless Ghidra over MCP), dynamic (FakeNet-NG, Procmon,
  Sysmon, pe-sieve, autoruns diff), debugger (x64dbg over MCP), report (IOCs, ATT&CK Navigator layer, YARA, Sigma,
  SPL), YARA validation against sample + goodware.
- Claude Code headless orchestration (`host/LabVM.psm1`, `host/Invoke-LabCase.ps1`) with strict MCP config,
  no shell/web for the agent, and a PreToolUse guard hook.
- Host-side `labtools` MCP server (decode chains, XOR brute force, IOC extraction, defang, YARA compile check,
  ATT&CK layer check).
- Cross-case knowledge base (`kb/`) read at every stage and updated by the report stage.
- Debian 12 host support (`host/initialize-host-linux.sh`, nftables isolation unit) and Windows host support.
- Claude Code bootstrap runbooks for Linux and Windows hosts.
- Benign ground-truth canary sample with scoring file.
- Tests (pytest) and CI (ruff, pytest, PowerShell parse, shellcheck, canary build, secret scan).
