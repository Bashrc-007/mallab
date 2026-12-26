# Setup - Debian 12 host

Tested target: Debian 12 (bookworm), kernel 6.1, VMware Workstation for Linux, Windows 10 LTSC guest.
The host scripts are PowerShell 7, which runs natively on Debian; Linux-specific pieces are the installer,
nftables isolation and the Python venv.

## 0. Before you start

| Check | Command | Expect |
|---|---|---|
| VMware | `vmware --version` | Workstation 17.5+ |
| VM list | `vmrun list` | no error |
| Host-only network | `ip -4 addr show vmnet1` | an IPv4 address, e.g. `172.16.255.1/24` |
| VM file | `find ~/vmware -name '*.vmx'` | your Windows VM |

If `vmrun` prints `[AppLoader] ... libaio`, it is harmless; the installer adds `libaio1` to silence it.

## 1. Run as a normal user, not root

Claude Code will execute commands on the host. As root, a single mistake or a prompt injection that slips through
has full system rights, so the installer refuses to run as root. If your VM lives under `/root`, move it:

```bash
# as root
adduser monarch && usermod -aG sudo monarch                 # any username
mkdir -p /home/monarch/vmware
mv /root/vmware/<VM> /home/monarch/vmware/
chown -R monarch:monarch /home/monarch/vmware
```

## 2. Remove VM encryption (if any)

```bash
grep -E '^(encryption\.|managedVM)' ~/vmware/<VM>/<VM>.vmx
```

Output means the VM is encrypted (usually because of a vTPM). Windows 10 does not need a vTPM, and encryption only
adds a password to store and slower I/O. In the VMware GUI (as your user):

1. Inside Windows, confirm BitLocker is off: `manage-bde -status C:` → *Protection Off*. Shut down.
2. **VM → Settings → Hardware → Trusted Platform Module → Remove → Save.**
3. **VM → Settings → Options → Encryption → Remove Encryption...** (enabled only after the TPM is gone).
4. Then add the "moved, keep UUID" answer so headless starts never block on a dialog:
   ```bash
   grep -c '^encryption\.' ~/vmware/<VM>/<VM>.vmx          # 0
   echo 'uuid.action = "keep"' >> ~/vmware/<VM>/<VM>.vmx
   ```

Keeping encryption also works: set `VMware.VmEncryptionPassword` in `config/lab.json`, and do **not** append
plaintext lines to the encrypted `.vmx`.

## 3. Give the guest enough disk (recommended 120 GB)

**VM → Settings → Hardware → Hard Disk → Expand** (no snapshots allowed). Windows' Recovery Partition usually sits
right after C: and blocks *Extend Volume*. Take a snapshot, then in an elevated prompt inside the guest:

```text
reagentc /disable
diskpart
  list disk
  select disk 0
  list partition                 (find the Recovery partition right after C:)
  select partition <N>
  delete partition override
  list volume
  select volume <C>
  extend
  exit
reagentc /enable
```

## 4. Install the host side

```bash
git clone https://github.com/Bashrc-007/mallab.git ~/MalLab && cd ~/MalLab
./host/initialize-host-linux.sh --vmx ~/vmware/<VM>/<VM>.vmx
```

The installer:

- installs apt packages (7z, jq, nftables, python3-venv, mono-mcs, libaio1),
- installs PowerShell 7 from Microsoft's Debian 12 repository,
- installs Claude Code with the official native installer,
- creates `.venv` with `mcp` and `yara-python`,
- writes `config/lab.json` (mode 600) with the detected host-only subnet, guest IP `.20` and a generated guest password,
- installs the `mallab-nft` systemd unit: its own nftables table drops every connection the guest initiates to the
  host and any forwarding to or from the guest, without flushing other rules (Docker/libvirt are untouched),
- optionally (`--harden-vmx`, VM off) disables clipboard, drag-and-drop and shared folders.

Verify:

```bash
pwsh --version
.venv/bin/python -c "import mcp, yara; print('ok')"
jq '.VMware.Vmx, .Guest.IP, .Network' config/lab.json
systemctl is-active mallab-nft
```

## 5. Sign in to Claude Code

```bash
source ~/.bashrc
claude                                        # sign in once, then /exit
claude -p "reply OK" --output-format json     # expect "is_error": false
```

## 6. Let Claude Code build the guest

Continue with [bootstrap-with-claude-code.md](bootstrap-with-claude-code.md). The Linux runbook is
[`runbooks/BOOTSTRAP-LINUX.md`](../runbooks/BOOTSTRAP-LINUX.md): VMware Tools, `analyst` account and autologon,
Defender off, FLARE-VM, MalLab guest stack, isolation, health check, canary, first real sample.
