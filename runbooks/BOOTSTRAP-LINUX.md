# MalLab BOOTSTRAP runbook - Debian 12 host + existing Windows 10 LTSC VM (for Claude Code)

You (Claude Code) are finishing the MalLab automated malware-analysis lab on this Debian 12 host. VMware Workstation
and a Windows 10 LTSC VM already exist; FLARE-VM is not installed yet. `host/initialize-host-linux.sh` has already been
run by the human (it installed pwsh, Claude Code, the Python venv, `config/lab.json` and the `mallab-nft` firewall unit).
Work phase by phase; stop at every **GATE**. Keep `BOOTSTRAP_STATE.md` updated after each phase (status, decisions,
paths, open issues) and read it first if it exists, so the work can resume after a restart.

## Ground rules
1. Never download, extract or execute malware on the host. Real samples stay in password-protected archives and are
   handled only by `host/Invoke-LabCase.ps1` / `host/Watch-Inbox.ps1`. Never open `cases/*/binaries/*.7z`.
2. Do not weaken the host: do not touch the `mallab-nft` rules except to fix them, do not add inbound rules, do not
   change physical NICs. Ask before any `sudo` command, deleting snapshots/VMs, or editing the `.vmx`.
3. Write every non-trivial step as a script in `bootstrap/` (bash for host-side, PowerShell 5.1 for guest-side) and
   run it from there, so the build is reproducible. Host-side lab scripts are PowerShell 7: run them with `pwsh -File`.
4. Guest commands go through `vmrun -T ws -gu <user> -gp <pw> ...` (copy a script in with `CopyFileFromHostToGuest`,
   run it with `runProgramInGuest`, write its output to a file, copy that back with `CopyFileFromGuestToHost`).
   Watch the guest with `captureScreen` and Read the PNG.
5. Secrets live only in `config/lab.json` (mode 600). Do not print them in chat or logs.
6. If the same step fails twice the same way, stop and show the error, log excerpt and your diagnosis.

## Phase 0 - Preflight (read-only)
Report in a table: Debian version/kernel, `vmware --version`, `vmrun` path, `vmrun list`, the VMX from `config/lab.json`
and its current hardware (vCPU, memsize, disk size, NIC type/connection), host-only interface + subnet (`ip -4 addr show
vmnet1`), `systemctl is-active mallab-nft` + `sudo nft list table inet mallab` (ask before sudo), `pwsh --version`,
`claude --version`, venv check (`.venv/bin/python -c "import mcp, yara"`), free RAM (>= 16 GB, 32 GB recommended) and
disk (>= 120 GB free where the VM lives). Recommend VM resources: 4+ vCPU, 8-12 GB RAM, >= 100 GB disk.
**GATE 0** - show the table and any VM hardware changes you propose.

## Phase 1 - Prepare the existing VM
- With the VM powered off and after my approval: apply the hardware changes (edit `.vmx`; grow the disk with
  `vmware-vdiskmanager -x <size> <vmdk>` only if I agree, then extend C: inside the guest later). NIC stays **NAT** for now.
- Boot it. Check VMware Tools: `vmrun checkToolsState`. If not `running` → **GATE 1a**: ask me to install VMware Tools
  (VM menu → Install VMware Tools, run setup in the guest, reboot).
- Guest account: the lab uses the user/password in `config/lab.json` (default user `analyst`, generated password).
  If that account does not exist, ask me for the current admin credentials once, then create `analyst` as a local
  administrator with the config password via a guest script, and configure autologon for it. From then on use only
  the config credentials.
- Record the Windows build (`[Environment]::OSVersion`, `winver` equivalent). LTSC 2021 = build 19044 is the target;
  if it is LTSC 2019 (17763) warn me that FLARE-VM is mainly tested on newer builds.
Acceptance: Tools running, desktop of `analyst` visible in a screenshot. Take snapshot `baseline` (`vmrun snapshot`).

## Phase 2 - Defender off (one manual click)
- **GATE 2a** - ask me to turn OFF *Tamper Protection* in the VM console (Windows Security → Virus & threat protection
  → Manage settings). Wait for my confirmation.
- Guest script: disable real-time/cloud/sample submission and Defender via policy keys, disable Windows Update, reboot.
Acceptance: guest output shows `RealTimeProtectionEnabled = False`, `IsTamperProtected = False`. Snapshot `pre-flare`.

## Phase 3 - FLARE-VM (1-3 h, several reboots)
- Guest script downloads `https://raw.githubusercontent.com/mandiant/flare-vm/main/install.ps1` and runs
  `.\install.ps1 -password '<config pw>' -noWait -noGui` in an interactive elevated session (one-shot scheduled task,
  RunLevel Highest, interactive logon) - not in session 0.
- Monitor every ~5 min: screenshot + tail of the FLARE/Boxstarter log copied back; after reboots wait for Tools again.
Acceptance: guest check script resolves capa, floss, pe-sieve64, fakenet, x64dbg, Ghidra (under C:\Tools), Procmon64,
autorunsc64, tshark, 7z, python, yara64. Report found/missing. Snapshot `flare-installed`.

## Phase 4 - MalLab guest stack (still online)
Zip `guest/`, copy it in, expand to `C:\MalLab-guest`, run `Setup-Guest.ps1 -Phase Online` elevated (same scheduled-task
trick). Acceptance: `pyghidra-mcp` and `x64dbg-mcp` resolvable, `x64dbg-mcp doctor` passes, Sysmon64 running,
`GHIDRA_INSTALL_DIR` set.

## Phase 5 - Isolation
- **GATE 5** - tell me you are about to cut the guest's internet; wait for "go".
- Power off cleanly; set `ethernet0.connectionType = "hostonly"` (if the host-only net is not vmnet1:
  `"custom"` + `ethernet0.vnet = "<vmnetN>"`); optionally `host/initialize-host-linux.sh --harden-vmx --no-claude`.
- Boot, run `Setup-Guest.ps1 -Phase Isolate -User <user> -Password <pw> -GuestIP <Guest.IP> -HostIP <HostOnlyHostIP>
  -PrefixLength <prefix>` elevated, reboot.
- Acceptance: from the guest, `Test-NetConnection 1.1.1.1 -Port 443` and `Resolve-DnsName example.com` fail; from the
  host, `sudo nft list table inet mallab` shows the drop counters (ask before sudo).
- Wait ~2 min after autologon, then `vmrun snapshot <vmx> clean-ready` **while running**.

## Phase 6 - Health check
`pwsh -File host/Test-LabHealth.ps1` - every check must be True. Fix with docs/troubleshooting.md, re-run, record versions.

## Phase 7 - Canary validation
`pwsh -File tools/New-CanarySample.ps1` (compiles with mono `mcs`), then
`pwsh -File host/Invoke-LabCase.ps1 -Archive /tmp/mallab-canary/MalLabCanary.zip -DebugMode never`.
Score against `tools/canary/expected.json` → `cases/<case>/canary_score.md` (item, found, where) + PASS/FAIL.
On FAIL fix the pipeline root cause and re-run (max 3 iterations). **GATE 7** - show the score and your changes.

## Phase 8 - Real sample
**GATE 8** - ask me to put a password-protected sample archive (password `infected`) into `inbox/` and name it. Never
fetch malware yourself. Run `pwsh -File host/Invoke-LabCase.ps1 -Archive inbox/<name>`. Review like a senior analyst
(evidence per claim, indicators labelled *Suspicious*, FakeNet answers excluded, YARA validated) → `cases/<case>/review.md`
with concrete improvements; apply only small clearly-beneficial fixes. Final message: case path, verdict line,
Claude cost from `case.json`, open issues.
