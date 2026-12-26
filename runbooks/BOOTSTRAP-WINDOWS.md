# MalLab BOOTSTRAP runbook (for Claude Code, interactive, on the Windows host)

You (Claude Code) are building the MalLab automated malware-analysis lab on this Windows host from zero, then
proving it works on a benign canary and on one real sample. Work phase by phase. Each phase has a goal, the
steps (you write any glue scripts you need), acceptance checks and sometimes a **GATE** where you stop and wait for
the human. Keep `BOOTSTRAP_STATE.md` updated after every phase (phase, status, decisions, paths, open issues) so the
session can resume after a restart or context compaction: read it first if it exists.

## Ground rules (apply to every phase)

1. **Never** download, extract or execute malware on the host. Real samples stay in password-protected archives and
   are only handled by `host\Invoke-LabCase.ps1` / `host\Watch-Inbox.ps1`. Do not open `cases\*\binaries\*.7z`.
2. Do not weaken the host: no disabling host Defender/firewall, no changes to physical NICs, no new inbound rules.
   The only host network change allowed is configuring VMware host-only networking.
3. Ask before anything destructive or hard to undo (deleting VMs/snapshots, editing an existing .vmx, installing
   software with winget). Read-only checks need no permission.
4. Use `pwsh` (PowerShell 7) for Windows work: write scripts to `C:\MalLab\bootstrap\*.ps1` and run them with
   `pwsh -NoProfile -File ...` so every step is reproducible and reviewable.
5. Prefer the repo's existing scripts (`host\`, `guest\`, `tools\`). If you must change one, keep the change small,
   explain why in `BOOTSTRAP_STATE.md`, and re-run its checks.
6. Watch the guest with `vmrun captureScreen` (needs VMware Tools) and Read the PNG; before Tools exist, ask the
   human to look at the VM console.
7. Secrets (guest password, archive password) live only in `config\lab.json`. Do not echo them into logs or chat.

## Phase 0 - Preflight (read-only)
Goal: know what exists. Check and report in a table:
VMware Workstation 17.5+ (`vmrun.exe`, `vmware-vdiskmanager.exe`, the VMware Tools `windows.iso` in the install dir),
`pwsh` 7, Python 3.11+, 7-Zip, Git for Windows, Claude Code version, free disk (>= 150 GB on the VM drive),
RAM (>= 32 GB recommended), CPU virtualization enabled, existing VMnet adapters and the host-only subnet
(read VMware's network config, do not change it yet), and the path of the Windows 11 ISO
(ask me for it if you cannot find one).
Missing software: propose the exact `winget install` commands.
**GATE 0** - show the table and the proposed installs; wait for "go".

## Phase 1 - Host preparation
- Ensure the repo lives at `C:\MalLab`. Create `config\lab.json` from `config\lab.example.json`:
  VMX path `<VMdrive>\VMs\FLARE-W11\FLARE-W11.vmx`, guest user `analyst`, a generated strong guest password,
  guest IP `.20` and host IP `.1` of the host-only subnet you found (use VMnet1 unless I say otherwise).
- Run `host\Initialize-Host.ps1` (elevated). Acceptance: firewall rule `MalLab block inbound...` exists,
  `pip show mcp yara-python` ok, `claude --version` ok.
- Verify headless Claude works: `claude -p "reply OK" --output-format json` returns JSON with `"is_error": false`.

## Phase 2 - Create the Windows 11 VM (unattended)
Goal: a Windows 11 Pro VM that installs itself, logs in as `analyst` and has VMware Tools running.
- Disk: `vmware-vdiskmanager -c -s 120GB -a nvme -t 0 <dir>\FLARE-W11.vmdk`.
- Write the `.vmx`: `guestOS = "windows11-64"`, `firmware = "efi"`, 4 vCPU, 12288 MB, NVMe disk, NIC `e1000e` on
  **NAT** (internet is needed until Phase 6), CD-ROM 1 = Windows ISO, CD-ROM 2 = answer-file ISO, USB/sound off.
  No vTPM (so no VM encryption and `VMware.VmEncryptionPassword` stays empty).
- `autounattend.xml` (validate it is well-formed XML; follow Microsoft's unattend schema):
  - windowsPE: UEFI/GPT disk layout (EFI 300 MB, MSR 16 MB, Windows rest), select the **Windows 11 Pro** image,
    accept EULA, `RunSynchronous` commands that add `HKLM\SYSTEM\Setup\LabConfig` DWORDs `BypassTPMCheck`,
    `BypassSecureBootCheck`, `BypassRAMCheck` = 1.
  - oobeSystem: hide EULA / online-account / wireless pages, `ProtectYourPC` = 3, local admin `analyst` with the
    config password, `AutoLogon` (enabled, large logon count), time zone `SE Asia Standard Time`.
  - FirstLogonCommands: silent VMware Tools install from the answer-file ISO
    (`setup64.exe /S /v "/qn REBOOT=R"`), then reboot.
  - Build the answer-file ISO with the Windows IMAPI2FS COM API (no extra tools), containing `autounattend.xml`
    and the extracted VMware Tools installer files from `windows.iso`.
- Start the VM with GUI, ask me to press a key at "Press any key to boot from CD" if it appears.
- Poll `vmrun checkToolsState` until `running`, then `listProcessesInGuest` until `explorer.exe`.
Acceptance: Tools running, desktop up as `analyst`, screenshot looks like a normal desktop.
Take snapshot `baseline` (`vmrun snapshot`). **GATE 2** - show me the screenshot.

## Phase 3 - Defender off (needs one manual click)
- **GATE 3a** - ask me to open the VM console and turn OFF *Tamper Protection* (Windows Security → Virus &
  threat protection → Manage settings). Wait until I confirm.
- Then, via `vmrun runProgramInGuest` (copy a script in first), disable real-time, cloud, sample submission and
  Defender via policy registry keys, disable Windows Update (as in the reference lab), reboot, wait for Tools.
Acceptance: guest script output shows `RealTimeProtectionEnabled = False` and `IsTamperProtected = False`.
Snapshot `pre-flare`.

## Phase 4 - FLARE-VM install (long-running, about 1-3 h)
- Copy a script into the guest that downloads `https://raw.githubusercontent.com/mandiant/flare-vm/main/install.ps1`
  and runs `.\install.ps1 -password '<guest pw>' -noWait -noGui` in an **interactive** elevated session
  (`vmrun runProgramInGuest -interactive -noWait`, or a one-shot scheduled task with RunLevel Highest).
- Monitor: screenshots every ~5 min, copy the FLARE/Boxstarter log back and read its tail, re-wait for Tools after
  each reboot. Do not interrupt reboots. If an error repeats, stop and report the log excerpt.
Acceptance (via a guest check script): `capa`, `floss`, `pe-sieve64`, `fakenet`, `x64dbg`, Ghidra under `C:\Tools`,
Sysinternals (`Procmon64`, `autorunsc64`), `tshark`, `7z`, `python`, `yara64` all resolvable.
Snapshot `flare-installed`. Report the list of tools found / missing.

## Phase 5 - MalLab guest stack (still online)
- Zip `guest\`, copy into the guest, expand to `C:\MalLab-guest`, run `Setup-Guest.ps1 -Phase Online` elevated.
Acceptance: `pyghidra-mcp`, `x64dbg-mcp` resolvable; `x64dbg-mcp doctor` passes; Sysmon64 service running;
`GHIDRA_INSTALL_DIR` set. Fix and re-run if not.

## Phase 6 - Isolation (point of no return for internet)
- **GATE 6** - tell me you are about to cut the guest's internet; wait for "go".
- Power the VM off cleanly, change `ethernet0.connectionType` to `"hostonly"` (and the matching vnet if not VMnet1),
  optionally run `host\Initialize-Host.ps1 -HardenVmx`, power on, run
  `Setup-Guest.ps1 -Phase Isolate -User analyst -Password <pw> -GuestIP <ip> -HostIP <ip>` elevated, reboot.
Acceptance (guest check script): no route to the internet (`Test-NetConnection 1.1.1.1 -Port 443` fails,
`Resolve-DnsName example.com` fails); host can reach nothing on the guest except ports 8000/3000 once started.
- Wait ~2 min after autologon for startup noise to settle, then `vmrun snapshot <vmx> clean-ready` **while running**.

## Phase 7 - Health check
Run `host\Test-LabHealth.ps1`. Every check must be `True`. Diagnose failures using docs/troubleshooting.md, fix, re-run.
Record final versions of key tools in `BOOTSTRAP_STATE.md`.

## Phase 8 - Canary validation (benign ground truth)
- `pwsh -File tools\New-CanarySample.ps1` → then `pwsh -File host\Invoke-LabCase.ps1 -Archive <zip> -DebugMode never`.
- Score the case against `tools\canary\expected.json`: for each `must` item, is it present (with evidence) in
  `report\report.md` / `report\iocs.json` / `report\attack_layer.json`? Any `must_not` claim present?
- Write `cases\<case>\canary_score.md` (table: item, found yes/no, where, comment) and a verdict PASS/FAIL against
  `pass_threshold`.
- If FAIL: find the root cause in the pipeline (collector gap, summarizer filter, prompt ambiguity, timeout),
  fix it in the repo, re-run. Max 3 iterations, then stop and report.
**GATE 8** - show me the score table and any pipeline changes you made.

## Phase 9 - Real sample
- **GATE 9** - ask me to place a real sample archive (password `infected`, e.g. from MalwareBazaar) in
  `C:\MalLab\inbox\` and to tell you its name. Do not fetch malware yourself.
- Run `host\Invoke-LabCase.ps1 -Archive C:\MalLab\inbox\<name>` (Debug mode from config, i.e. auto).
- Review the result like a senior analyst: does every claim cite evidence? are indicators labelled *Suspicious*?
  are FakeNet answers excluded from IOCs? did YARA validate? Write `cases\<case>\review.md` with strengths,
  weaknesses and concrete prompt/pipeline improvements; apply only small, clearly beneficial fixes, and list the rest.
- Final message: case folder path, verdict line from the report, Claude cost from `case.json`, open issues.
