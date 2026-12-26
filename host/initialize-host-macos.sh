#!/usr/bin/env bash
# MalLab host preparation for macOS on Intel with VMware Fusion Pro. Run as your normal user; uses sudo.
#
#   ./host/initialize-host-macos.sh --vmx "$HOME/Virtual Machines.localized/<VM>.vmwarevm/<VM>.vmx" [--harden-vmx] [--no-claude]
#
# Apple Silicon is refused: the guest must be x86-64 Windows + FLARE-VM, which Fusion cannot run on Arm Macs.
# Does: Homebrew packages, PowerShell 7, Claude Code, Python venv, config/lab.json (Fusion host-only subnet detected),
#       pf isolation (anchor com.apple/250.mallab + LaunchDaemon so it survives reboots), optional VMX hardening.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VMX=""; HARDEN=0; INSTALL_CLAUDE=1
FUSION_APP="/Applications/VMware Fusion.app"
VMRUN="$FUSION_APP/Contents/Library/vmrun"
NETCFG="/Library/Preferences/VMware Fusion/networking"
ANCHOR="com.apple/250.mallab"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmx) VMX="$2"; shift 2 ;;
    --harden-vmx) HARDEN=1; shift ;;
    --no-claude) INSTALL_CLAUDE=0; shift ;;
    *) echo "unknown arg $1"; exit 1 ;;
  esac
done
step() { printf '\n\033[36m=== %s ===\033[0m\n' "$*"; }
warn() { printf '\033[33mWARNING: %s\033[0m\n' "$*"; }

[[ "$(uname -s)" == "Darwin" ]] || { echo "This script is for macOS."; exit 1; }
[[ $EUID -eq 0 ]] && { echo "Run as your normal user (not root); the script calls sudo where needed."; exit 1; }
if [[ "$(uname -m)" != "x86_64" ]] || [[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" == "1" ]]; then
  cat <<'EOF'
Apple Silicon detected. MalLab's guest must be x86-64 Windows + FLARE-VM, which VMware Fusion cannot run on Arm Macs
(and malware detonated under x86 emulation behaves differently). Options:
  - run MalLab on an x86-64 Linux or Windows machine and reach it over SSH, or
  - use an Intel Mac.
EOF
  exit 1
fi

# ------------------------------------------------------------------ Homebrew packages
step "Homebrew packages"
command -v brew >/dev/null || { echo "Install Homebrew first: https://brew.sh  (then re-run this script)"; exit 1; }
brew install jq git python@3.12 sevenzip
brew install --cask powershell
brew install mono || warn "mono not installed - only needed to build the canary sample (tools/New-CanarySample.ps1)"
PY=$(brew --prefix python@3.12)/bin/python3.12
SEVENZIP=$(command -v 7zz || command -v 7z || true)
[[ -n "$SEVENZIP" ]] || { echo "7-Zip (7zz) not found after install"; exit 1; }
pwsh -NoProfile -c '$PSVersionTable.PSVersion.ToString()'

# ------------------------------------------------------------------ Claude Code
step "Claude Code"
if ! command -v claude >/dev/null && [[ $INSTALL_CLAUDE -eq 1 ]]; then
  curl -fsSL https://claude.ai/install.sh | bash
  export PATH="$HOME/.local/bin:$PATH"
  # shellcheck disable=SC2016
  grep -q '.local/bin' "$HOME/.zshrc" 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.zshrc"
fi
if command -v claude >/dev/null; then claude --version; else echo "Claude Code not on PATH yet (open a new terminal)."; fi

# ------------------------------------------------------------------ venv
step "Python venv for labtools MCP + guard hook"
"$PY" -m venv "$LAB_ROOT/.venv"
"$LAB_ROOT/.venv/bin/pip" install -q --upgrade pip mcp yara-python
"$LAB_ROOT/.venv/bin/python" -c "import mcp, yara; print('mcp + yara-python OK')"

# ------------------------------------------------------------------ Fusion + network
step "VMware Fusion checks"
[[ -x "$VMRUN" ]] || { echo "vmrun not found at $VMRUN - install VMware Fusion Pro."; exit 1; }
if [[ -z "$VMX" ]]; then
  VMX=$(find "$HOME/Virtual Machines.localized" "$HOME/Virtual Machines" -maxdepth 2 -name '*.vmx' 2>/dev/null | head -n1 || true)
  echo "No --vmx given, guessed: ${VMX:-<none>}"
fi
[[ -f "$VMX" ]] || { echo "VMX not found; pass --vmx \"/path/to/VM.vmwarevm/VM.vmx\""; exit 1; }
[[ -f "$NETCFG" ]] || { echo "Fusion network config not found ($NETCFG). Open Fusion once, then re-run."; exit 1; }
SUBNET=$(awk '/VNET_1_HOSTONLY_SUBNET/ {print $3}' "$NETCFG")
MASK=$(awk '/VNET_1_HOSTONLY_NETMASK/ {print $3}' "$NETCFG")
[[ -n "$SUBNET" && -n "$MASK" ]] || { echo "No host-only network (vmnet1) in $NETCFG. Fusion > Settings > Network: add/enable a host-only network."; exit 1; }
read -r NET HOST_IP GUEST_IP PREFIX < <("$PY" - "$SUBNET" "$MASK" <<'PYEOF'
import ipaddress, sys
n = ipaddress.ip_network(f"{sys.argv[1]}/{sys.argv[2]}", strict=False)
print(n, n.network_address + 1, n.network_address + 20, n.prefixlen)
PYEOF
)
echo "vmrun=$VMRUN  vmx=$VMX  host-only vmnet1: host=$HOST_IP net=$NET -> guest static IP $GUEST_IP (Setup-Guest -PrefixLength $PREFIX)"

# ------------------------------------------------------------------ config
step "config/lab.json"
mkdir -p "$LAB_ROOT"/{inbox,cases,kb/families}
CFG="$LAB_ROOT/config/lab.json"
if [[ ! -f "$CFG" ]]; then
  GPW=$("$PY" -c "import secrets,string;a=string.ascii_letters+string.digits;print('Ml!'+''.join(secrets.choice(a) for _ in range(16)))")
  jq --arg root "$LAB_ROOT" --arg py "$LAB_ROOT/.venv/bin/python" --arg vmrun "$VMRUN" --arg vmx "$VMX" \
     --arg gip "$GUEST_IP" --arg hip "$HOST_IP" --arg net "$NET" --arg gpw "$GPW" --arg sz "$SEVENZIP" \
     '.LabRoot=$root | .Host.Python=$py | .Host.HostOnlyInterface="vmnet1" | .VMware.Vmrun=$vmrun | .VMware.Vmx=$vmx
      | .VMware.HostType="fusion" | .Guest.IP=$gip | .Guest.Password=$gpw | .Network.HostOnlyHostIP=$hip
      | .Network.HostOnlySubnet=$net | .Samples.HostSevenZip=$sz' "$LAB_ROOT/config/lab.linux.example.json" > "$CFG"
  chmod 600 "$CFG"
  echo "Created $CFG (guest password generated: jq -r .Guest.Password $CFG)"
else
  echo "$CFG exists - left untouched."
fi

# ------------------------------------------------------------------ pf isolation
step "pf isolation (anchor $ANCHOR)"
# macOS' /etc/pf.conf already evaluates anchor "com.apple/*", so a sub-anchor there is active without editing pf.conf.
sudo tee /etc/pf.anchors/mallab >/dev/null <<EOF
# MalLab: the host may open connections to the analysis VM (MCP), the VM may never open connections to the host.
pass out quick proto { tcp, udp, icmp } to $NET keep state
block in quick from $NET to any
EOF
sudo tee /Library/LaunchDaemons/com.mallab.pf.plist >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.mallab.pf</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>-c</string>
    <string>/sbin/pfctl -E; /sbin/pfctl -a $ANCHOR -f /etc/pf.anchors/mallab</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
sudo chown root:wheel /Library/LaunchDaemons/com.mallab.pf.plist
sudo chmod 644 /Library/LaunchDaemons/com.mallab.pf.plist
sudo launchctl bootout system /Library/LaunchDaemons/com.mallab.pf.plist 2>/dev/null || true
sudo launchctl bootstrap system /Library/LaunchDaemons/com.mallab.pf.plist
sleep 1
sudo pfctl -a "$ANCHOR" -s rules

# ------------------------------------------------------------------ VMX hardening
if [[ $HARDEN -eq 1 ]]; then
  step "VMX isolation"
  if "$VMRUN" -T fusion list | grep -qF "$VMX"; then echo "Power the VM off first, then re-run with --harden-vmx"; exit 1; fi
  if grep -q '^encryption\.' "$VMX"; then echo "Encrypted VMX - remove encryption first"; exit 1; fi
  cp "$VMX" "$VMX.bak"
  for kv in 'isolation.tools.copy.disable = "TRUE"' 'isolation.tools.paste.disable = "TRUE"' \
            'isolation.tools.dnd.disable = "TRUE"' 'isolation.tools.setGUIOptions.enable = "FALSE"' 'sharedFolder.maxNum = "0"'; do
    key=${kv%% =*}
    sed -i '' "/^${key//./\\.}[[:space:]]*=/d" "$VMX"
    echo "$kv" >> "$VMX"
  done
  echo "VMX hardened (backup: $VMX.bak)"
fi

step "Done"
echo "Next: sign in once with 'claude', then follow runbooks/BOOTSTRAP-LINUX.md from Phase 0 (the guest steps are identical; vmrun uses -T fusion)."
