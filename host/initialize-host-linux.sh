#!/usr/bin/env bash
# MalLab host preparation for Linux (most distros). Run as your normal user (the one that owns the VM); uses sudo.
#
#   ./host/initialize-host-linux.sh --vmx ~/vmware/<VM>/<VM>.vmx [--iface vmnet1] [--harden-vmx] [--no-claude]
#
# Package managers: apt (Debian, Ubuntu, Mint, Kali), dnf (Fedora, RHEL/Rocky/Alma + EPEL), zypper (openSUSE),
# pacman (Arch, Manjaro). Does: packages, PowerShell 7 (official tarball, same on every distro), Claude Code
# (native installer), Python venv (mcp, yara-python), config/lab.json (host-only subnet detected), nftables isolation
# (systemd unit "mallab-nft": the guest may never initiate traffic to the host or be forwarded anywhere),
# optional VMX isolation settings (VM must be powered off).
set -euo pipefail

PWSH_VERSION="${PWSH_VERSION:-7.4.6}"     # PowerShell 7.4 LTS
LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VMX=""; IFACE="vmnet1"; HARDEN=0; INSTALL_CLAUDE=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmx) VMX="$2"; shift 2 ;;
    --iface) IFACE="$2"; shift 2 ;;
    --harden-vmx) HARDEN=1; shift ;;
    --no-claude) INSTALL_CLAUDE=0; shift ;;
    *) echo "unknown arg $1"; exit 1 ;;
  esac
done
step() { printf '\n\033[36m=== %s ===\033[0m\n' "$*"; }
warn() { printf '\033[33mWARNING: %s\033[0m\n' "$*"; }
[[ $EUID -eq 0 ]] && { echo "Run as your normal user (not root); the script calls sudo where needed."; exit 1; }
# shellcheck disable=SC1091
. /etc/os-release
echo "Detected: ${PRETTY_NAME:-unknown Linux}"

# ------------------------------------------------------------------ packages
if   command -v apt-get >/dev/null; then PM=apt
elif command -v dnf     >/dev/null; then PM=dnf
elif command -v zypper  >/dev/null; then PM=zypper
elif command -v pacman  >/dev/null; then PM=pacman
else echo "No supported package manager (apt, dnf, zypper, pacman). Install manually: curl git jq 7zip python3-venv nftables iproute2"; exit 1
fi

pm_install() {   # pm_install <required|optional> pkg...
  local mode=$1; shift
  for p in "$@"; do
    local rc=0
    case $PM in
      apt)    sudo apt-get install -y -q "$p" >/dev/null || rc=$? ;;
      dnf)    sudo dnf install -y -q "$p" >/dev/null || rc=$? ;;
      zypper) sudo zypper --non-interactive -q install "$p" >/dev/null || rc=$? ;;
      pacman) sudo pacman -S --needed --noconfirm "$p" >/dev/null || rc=$? ;;
    esac
    if [[ $rc -ne 0 ]]; then
      if [[ $mode == required ]]; then echo "Failed to install required package: $p"; exit 1; else warn "optional package not installed: $p"; fi
    fi
  done
}

step "Packages ($PM)"
case $PM in
  apt)
    sudo apt-get update -q
    pm_install required curl wget ca-certificates git jq python3 python3-venv python3-pip nftables iproute2 tar
    pm_install optional p7zip-full 7zip mono-mcs libicu-dev libaio1 libaio1t64 ;;
  dnf)
    if [[ "${ID_LIKE:-} ${ID:-}" == *rhel* ]] && ! rpm -q epel-release >/dev/null 2>&1; then
      warn "RHEL family: 7-Zip and mono come from EPEL. Enabling it."; pm_install optional epel-release
    fi
    pm_install required curl wget ca-certificates git jq python3 python3-pip nftables iproute tar
    pm_install optional 7zip p7zip p7zip-plugins mono-devel libicu libaio ;;
  zypper)
    sudo zypper --non-interactive -q refresh
    pm_install required curl wget ca-certificates git jq python3 python3-pip nftables iproute2 tar
    pm_install optional 7zip p7zip-full mono-devel libicu libaio1 ;;
  pacman)
    sudo pacman -Sy --noconfirm >/dev/null
    pm_install required curl wget ca-certificates git jq python python-pip nftables iproute2 tar
    pm_install optional 7zip p7zip mono icu libaio ;;
esac
SEVENZIP=$(command -v 7z || command -v 7zz || true)
[[ -n "$SEVENZIP" ]] || { echo "No 7-Zip binary (7z / 7zz) after install. Install 7-Zip for your distro and re-run."; exit 1; }
echo "7-Zip: $SEVENZIP"

# ------------------------------------------------------------------ PowerShell 7 (official tarball - same on every distro)
step "PowerShell $PWSH_VERSION"
if ! command -v pwsh >/dev/null; then
  case "$(uname -m)" in x86_64) PARCH=x64 ;; aarch64|arm64) PARCH=arm64 ;; *) echo "Unsupported CPU $(uname -m)"; exit 1 ;; esac
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/pwsh.tgz" "https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_VERSION}/powershell-${PWSH_VERSION}-linux-${PARCH}.tar.gz"
  sudo mkdir -p /opt/microsoft/powershell/7
  sudo tar -xzf "$tmp/pwsh.tgz" -C /opt/microsoft/powershell/7
  sudo chmod +x /opt/microsoft/powershell/7/pwsh
  sudo ln -sf /opt/microsoft/powershell/7/pwsh /usr/local/bin/pwsh
fi
if ! pwsh -NoProfile -c 'exit 0' >/dev/null 2>&1; then
  # Most common cause: no ICU library. Fall back to .NET invariant globalization (fine for MalLab).
  warn "pwsh failed to start (usually missing ICU) - installing a wrapper with invariant globalization"
  real=$(readlink -f "$(command -v pwsh)")
  printf '#!/bin/sh\nDOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 exec %s "$@"\n' "$real" | sudo tee /usr/local/bin/pwsh >/dev/null
  sudo chmod +x /usr/local/bin/pwsh
fi
pwsh -NoProfile -c '$PSVersionTable.PSVersion.ToString()'

# ------------------------------------------------------------------ Claude Code
step "Claude Code"
if ! command -v claude >/dev/null && [[ $INSTALL_CLAUDE -eq 1 ]]; then
  curl -fsSL https://claude.ai/install.sh | bash
  export PATH="$HOME/.local/bin:$PATH"
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    # shellcheck disable=SC2016
    [[ -f "$rc" ]] && ! grep -q '.local/bin' "$rc" && echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$rc"
  done
fi
if command -v claude >/dev/null; then claude --version; else echo "Claude Code not on PATH yet (open a new shell)."; fi

# ------------------------------------------------------------------ Python venv
step "Python venv for labtools MCP + guard hook"
python3 -m venv "$LAB_ROOT/.venv"
"$LAB_ROOT/.venv/bin/pip" install -q --upgrade pip mcp yara-python
"$LAB_ROOT/.venv/bin/python" -c "import mcp, yara; print('mcp + yara-python OK')"

# ------------------------------------------------------------------ VMware + network
step "VMware checks"
VMRUN=$(command -v vmrun || true)
[[ -n "$VMRUN" ]] || { echo "vmrun not found - install VMware Workstation Pro for Linux first."; exit 1; }
if [[ -z "$VMX" ]]; then
  VMX=$(find "$HOME/vmware" -maxdepth 3 -name '*.vmx' 2>/dev/null | head -n1 || true)
  echo "No --vmx given, guessed: ${VMX:-<none>}"
fi
[[ -f "$VMX" ]] || { echo "VMX not found; pass --vmx /path/to/vm.vmx"; exit 1; }
CIDR=$(ip -4 -o addr show "$IFACE" 2>/dev/null | awk '{print $4}' | head -n1)
[[ -n "$CIDR" ]] || { echo "Interface $IFACE has no IPv4. Open the Virtual Network Editor (sudo vmware-netcfg) and enable a host-only vmnet."; exit 1; }
HOST_IP=${CIDR%/*}; PREFIX=${CIDR#*/}
NET=$(python3 -c "import ipaddress;print(ipaddress.ip_interface('$CIDR').network)")
GUEST_IP=$(python3 -c "import ipaddress;n=ipaddress.ip_interface('$CIDR').network;print(n.network_address+20)")
echo "vmrun=$VMRUN  vmx=$VMX  host-only $IFACE: host=$HOST_IP net=$NET (prefix /$PREFIX) -> guest static IP $GUEST_IP (Setup-Guest -PrefixLength $PREFIX)"

# ------------------------------------------------------------------ config
step "config/lab.json"
mkdir -p "$LAB_ROOT"/{inbox,cases,kb/families}
CFG="$LAB_ROOT/config/lab.json"
if [[ ! -f "$CFG" ]]; then
  GPW=$(python3 -c "import secrets,string;a=string.ascii_letters+string.digits;print('Ml!'+''.join(secrets.choice(a) for _ in range(16)))")
  jq --arg root "$LAB_ROOT" --arg py "$LAB_ROOT/.venv/bin/python" --arg iface "$IFACE" --arg vmrun "$VMRUN" \
     --arg vmx "$VMX" --arg gip "$GUEST_IP" --arg hip "$HOST_IP" --arg net "$NET" --arg gpw "$GPW" --arg sz "$SEVENZIP" \
     '.LabRoot=$root | .Host.Python=$py | .Host.HostOnlyInterface=$iface | .VMware.Vmrun=$vmrun | .VMware.Vmx=$vmx
      | .VMware.HostType="ws" | .Guest.IP=$gip | .Guest.Password=$gpw | .Network.HostOnlyHostIP=$hip
      | .Network.HostOnlySubnet=$net | .Samples.HostSevenZip=$sz' "$LAB_ROOT/config/lab.linux.example.json" > "$CFG"
  chmod 600 "$CFG"
  echo "Created $CFG (guest password generated: jq -r .Guest.Password $CFG)"
else
  echo "$CFG exists - left untouched."
fi

# ------------------------------------------------------------------ nftables isolation
step "nftables isolation (unit: mallab-nft)"
NFT=$(command -v nft || ls /usr/sbin/nft /usr/bin/nft /sbin/nft 2>/dev/null | head -n1 || true)
[[ -n "$NFT" ]] || { echo "nft binary not found"; exit 1; }
sudo mkdir -p /etc/mallab
sudo tee /etc/mallab/mallab.nft >/dev/null <<EOF
# MalLab: the analysis VM ($IFACE) may answer the host, never initiate to it, never be routed anywhere.
table inet mallab
delete table inet mallab
table inet mallab {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$IFACE" ct state established,related accept
    iifname "$IFACE" counter drop
  }
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "$IFACE" counter drop
    oifname "$IFACE" counter drop
  }
}
EOF
sudo tee /etc/systemd/system/mallab-nft.service >/dev/null <<EOF
[Unit]
Description=MalLab nftables isolation for the analysis VM network
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$NFT -f /etc/mallab/mallab.nft
ExecStop=$NFT delete table inet mallab

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now mallab-nft
sudo "$NFT" list table inet mallab
if systemctl is-active --quiet firewalld 2>/dev/null; then
  echo "firewalld is active: fine - MalLab uses its own nftables table at a higher priority."
fi

# ------------------------------------------------------------------ VMX hardening
if [[ $HARDEN -eq 1 ]]; then
  step "VMX isolation"
  if vmrun list | grep -qF "$VMX"; then echo "Power the VM off first, then re-run with --harden-vmx"; exit 1; fi
  if grep -q '^encryption\.' "$VMX"; then echo "Encrypted VMX - remove encryption first (docs/setup-linux.md)"; exit 1; fi
  cp "$VMX" "$VMX.bak"
  for kv in 'isolation.tools.copy.disable = "TRUE"' 'isolation.tools.paste.disable = "TRUE"' \
            'isolation.tools.dnd.disable = "TRUE"' 'isolation.tools.setGUIOptions.enable = "FALSE"' 'sharedFolder.maxNum = "0"'; do
    key=${kv%% =*}
    sed -i "/^${key//./\\.}[[:space:]]*=/d" "$VMX"
    echo "$kv" >> "$VMX"
  done
  echo "VMX hardened (backup: $VMX.bak)"
fi

step "Done"
echo "Next: sign in once with 'claude' (interactive), then start Claude Code in this folder with the prompt in docs/bootstrap-with-claude-code.md (runbook: runbooks/BOOTSTRAP-LINUX.md)."
