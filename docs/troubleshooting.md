# Troubleshooting

| Symptom | Fix |
|---|---|
| `Guest did not become ready` | Autologon not working, or VMware Tools not running. Open the console, fix it, retake `clean-ready`. |
| Headless start hangs (Linux) | VMware is waiting on a "moved or copied?" dialog. Add `uuid.action = "keep"` to the unencrypted `.vmx`, or answer once in the GUI. |
| `vmrun` asks for a password / fails on an encrypted VM | Remove encryption (see [setup-linux.md](setup-linux.md)) or set `VMware.VmEncryptionPassword`. |
| Runner step times out | In the guest run `schtasks /run /tn LabRunner` and read `C:\lab\out\runner.log`. "Access denied": re-run `Setup-Guest.ps1 -Phase Isolate` (it sets the task ACL). |
| Ghidra MCP port never opens | Check `GHIDRA_INSTALL_DIR` (machine env) and Ghidra's Java version. In the guest run `pyghidra-mcp -t streamable-http -o 0.0.0.0 C:\Windows\System32\notepad.exe` and read the error. Big packed samples may need more `Timeouts.GhidraReadySec`. |
| Ghidra/x64dbg server dies when the runner task ends | Your Task Scheduler build kills child processes. Start the servers from a separate task, or test manually without `-WindowStyle Hidden`. |
| x64dbg-mcp unreachable | `x64dbg-mcp doctor` in the guest; check the guest firewall allows the host IP; check FakeNet `BlackListPortsTCP` includes 3000/8000. |
| Host cannot reach guest MCP ports (Linux) | `sudo nft list table inet mallab` - only guest-*initiated* traffic is dropped; confirm the guest IP/subnet in `config/lab.json` matches `ip addr show vmnet1`. |
| Empty process tree | The sample exited early (see screenshots, `run_meta.json`), needs an export or arguments (fix `plan/run_plan.json` and rerun), or Sysmon filtered it. |
| `claude` returns non-JSON | Run `claude -p "hi" --output-format json` on the host; sign in again or set `ANTHROPIC_API_KEY`. |
| Extend Volume greyed out in Windows | Recovery partition right after C:. See the diskpart procedure in [setup-linux.md](setup-linux.md#3-give-the-guest-enough-disk-recommended-120-gb). |
| A tool flag changed upstream | Flags live in one place each: `Invoke-StaticTriage.ps1` (capa, FLOSS, DIE), `Common.ps1` (pe-sieve), `Invoke-DynamicRun.ps1` (Procmon, FakeNet, tshark), `LabVM.psm1` (claude). |
