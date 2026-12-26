<#
.SYNOPSIS
  One-time configuration of the FLARE-VM guest for MalLab automation. Run as Administrator INSIDE the guest.

  Phase Online   - run while the VM still has NAT/internet (right after FLARE-VM finishes):
                   copies lab scripts, installs pyghidra-mcp, x64dbg-mcp, Sysmon + config, optional ilspycmd.
  Phase Isolate  - run AFTER switching the VM NIC to host-only:
                   static IP, guest firewall, FakeNet config, logging, autologon, no sleep/lock/updates,
                   scheduled tasks, autoruns baseline. Then reboot, let it auto-logon, take snapshot "clean-ready".

.EXAMPLE
  # from the folder you copied into the VM (e.g. C:\MalLab-guest)
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\Setup-Guest.ps1 -Phase Online
  # (power off is not needed: switch VM NIC to Host-only in VMware, then)
  .\Setup-Guest.ps1 -Phase Isolate -User analyst -Password 'P@ss' -GuestIP 192.168.56.20 -HostIP 192.168.56.1
#>
param(
    [Parameter(Mandatory)][ValidateSet('Online', 'Isolate')][string]$Phase,
    [string]$User = $env:USERNAME,
    [string]$Password,
    [string]$GuestIP = '192.168.56.20',
    [int]$PrefixLength = 24,
    [string]$HostIP = '192.168.56.1',
    [int]$GhidraMcpPort = 8000,
    [int]$X64dbgMcpPort = 3000,
    [string]$SysmonConfigUrl = 'https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml'
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script as Administrator.' }

$LabDir = 'C:\lab'
function Step($m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }

# ------------------------------------------------------------------ ONLINE
if ($Phase -eq 'Online') {
    Step 'Lab folders + scripts'
    foreach ($d in 'scripts', 'config', 'config\yara', 'in', 'out', 'work', 'bin', 'export') {
        New-Item -ItemType Directory -Force -Path (Join-Path $LabDir $d) | Out-Null
    }
    Copy-Item -Path (Join-Path $PSScriptRoot 'lab\*') -Destination (Join-Path $LabDir 'scripts') -Recurse -Force
    if (Test-Path (Join-Path $PSScriptRoot 'config')) {
        Copy-Item -Path (Join-Path $PSScriptRoot 'config\*') -Destination (Join-Path $LabDir 'config') -Recurse -Force
    }

    Step 'Python packages (pefile, pyghidra-mcp)'
    & python -m pip install --upgrade pip
    & python -m pip install pefile pyghidra-mcp
    $ghidra = Get-ChildItem 'C:\Tools' -Directory -Recurse -Depth 2 -ErrorAction SilentlyContinue |
              Where-Object Name -like 'ghidra_*_PUBLIC' | Sort-Object Name -Descending | Select-Object -First 1
    if ($ghidra) {
        [Environment]::SetEnvironmentVariable('GHIDRA_INSTALL_DIR', $ghidra.FullName, 'Machine')
        Write-Host "GHIDRA_INSTALL_DIR = $($ghidra.FullName)"
    } else { Write-Warning 'Ghidra not found under C:\Tools - set GHIDRA_INSTALL_DIR manually.' }

    Step 'Node.js + x64dbg-mcp'
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        & choco install nodejs-lts -y --no-progress
        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    }
    & npm install -g x64dbg-mcp
    & x64dbg-mcp setup      # deploys the x64dbg/x32dbg bridge plugin + token (auto-detects x64dbg)
    & x64dbg-mcp doctor

    Step 'Sysmon'
    $sysmon = Get-ChildItem 'C:\Tools', 'C:\ProgramData\chocolatey' -Filter 'Sysmon64.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $sysmon) {
        $zip = Join-Path $env:TEMP 'Sysmon.zip'
        Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
        Expand-Archive $zip -DestinationPath (Join-Path $LabDir 'config\sysmon') -Force
        $sysmon = Get-Item (Join-Path $LabDir 'config\sysmon\Sysmon64.exe')
    }
    $cfg = Join-Path $LabDir 'config\sysmonconfig.xml'
    if (-not (Test-Path $cfg)) { Invoke-WebRequest $SysmonConfigUrl -OutFile $cfg -UseBasicParsing }
    & $sysmon.FullName -accepteula -i $cfg
    & wevtutil.exe sl 'Microsoft-Windows-Sysmon/Operational' /ms:536870912

    Step 'Optional: ilspycmd for .NET decompilation (needs .NET SDK)'
    if (Get-Command dotnet -ErrorAction SilentlyContinue) {
        try { & dotnet tool install -g ilspycmd } catch { Write-Warning "ilspycmd install failed: $_" }
    } else { Write-Warning '.NET SDK not present - .NET samples will use Ghidra + FLOSS/capa only.' }

    Write-Host "`nOnline phase done. Now: switch the VM network adapter to Host-only (VMnet), then run -Phase Isolate." -ForegroundColor Green
    return
}

# ------------------------------------------------------------------ ISOLATE
if (-not $Password) { throw '-Password is required for the Isolate phase (autologon + scheduled tasks).' }

Step 'Static IP on the host-only adapter (no gateway; FakeNet-NG supplies a fake one while running)'
$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Sort-Object ifIndex | Select-Object -First 1
if (-not $nic) { throw 'No active network adapter.' }
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $GuestIP -PrefixLength $PrefixLength | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $GuestIP
Disable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue

Step 'Guest firewall: only the host may reach the MCP ports'
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block
Get-NetFirewallRule -DisplayName 'MalLab MCP*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'MalLab MCP from host' -Direction Inbound -Protocol TCP `
    -LocalPort $GhidraMcpPort, $X64dbgMcpPort -RemoteAddress $HostIP -Action Allow -Profile Any | Out-Null

Step 'FakeNet-NG config (keep MCP ports out of the diverter, dump pcap, fix gateway/DNS)'
$fakenet = Get-ChildItem 'C:\Tools' -Filter 'fakenet.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($fakenet) {
    $def = Get-ChildItem (Join-Path $fakenet.DirectoryName 'configs') -Filter 'default.ini' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($def) {
        $ini = Get-Content $def.FullName
        $patched = foreach ($line in $ini) {
            if ($line -match '^\s*BlackListPortsTCP\s*[:=]') {
                $sep = if ($line -match ':') { ':' } else { '=' }
                $vals = ($line -split '[:=]', 2)[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }
                $vals = @($vals) + @("$GhidraMcpPort", "$X64dbgMcpPort") | Select-Object -Unique
                "BlackListPortsTCP$sep $($vals -join ', ')"
            }
            elseif ($line -match '^\s*(DumpPackets|FixGateway|FixDNS)\s*([:=])') { "$($Matches[1])$($Matches[2]) Yes" }
            else { $line }
        }
        $patched | Set-Content (Join-Path $LabDir 'config\fakenet.ini') -Encoding ASCII
        Write-Host "Wrote C:\lab\config\fakenet.ini from $($def.FullName)"
    } else { Write-Warning 'FakeNet default.ini not found - copy one to C:\lab\config\fakenet.ini manually.' }
} else { Write-Warning 'fakenet.exe not found under C:\Tools.' }

Step 'PowerShell script block logging (4104)'
$sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $sbl -Force | Out-Null
Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -Type DWord
& wevtutil.exe sl 'Microsoft-Windows-PowerShell/Operational' /ms:268435456

Step 'No sleep / lock screen / screensaver / Windows Update'
& powercfg /change standby-timeout-ac 0
& powercfg /change monitor-timeout-ac 0
& powercfg /change hibernate-timeout-ac 0
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' -Name NoLockScreen -Value 1 -Type DWord
Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name ScreenSaveActive -Value '0'
foreach ($svc in 'wuauserv', 'UsoSvc') {
    Stop-Service $svc -Force -ErrorAction SilentlyContinue
    Set-Service $svc -StartupType Disabled -ErrorAction SilentlyContinue
}

Step 'Autologon (lab VM only - password stored in the registry in clear text)'
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $wl -Name AutoAdminLogon -Value '1'
Set-ItemProperty $wl -Name DefaultUserName -Value $User
Set-ItemProperty $wl -Name DefaultPassword -Value $Password
Set-ItemProperty $wl -Name DefaultDomainName -Value $env:COMPUTERNAME
$pl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device'
if (Test-Path $pl) { Set-ItemProperty $pl -Name DevicePasswordLessBuildVersion -Value 0 -Type DWord }

Step 'Scheduled tasks: LabRunner (highest) and LabSampleLimited (medium integrity)'
$account = "$env:COMPUTERNAME\$User"
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -MultipleInstances IgnoreNew `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$runnerAction = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
                -Argument '-NoProfile -ExecutionPolicy Bypass -WindowStyle Minimized -File C:\lab\scripts\Invoke-LabRunner.ps1'
Register-ScheduledTask -TaskName 'LabRunner' -Action $runnerAction -Settings $settings -Force `
    -Principal (New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Highest) | Out-Null
$limitedAction = New-ScheduledTaskAction -Execute 'C:\Windows\System32\cmd.exe' -Argument '/c C:\lab\launch.cmd'
Register-ScheduledTask -TaskName 'LabSampleLimited' -Action $limitedAction -Settings $settings -Force `
    -Principal (New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited) | Out-Null

# Let the analyst account start the tasks even from a filtered (non-elevated) token, e.g. via vmrun.
$sid = (New-Object Security.Principal.NTAccount($account)).Translate([Security.Principal.SecurityIdentifier]).Value
$svc = New-Object -ComObject 'Schedule.Service'; $svc.Connect()
foreach ($t in 'LabRunner', 'LabSampleLimited') {
    $svc.GetFolder('\').GetTask($t).SetSecurityDescriptor("D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;GRGX;;;$sid)", 0)
}

Step 'Autoruns baseline (diffed after every detonation)'
$autoruns = Get-ChildItem 'C:\Tools' -Filter 'autorunsc64.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($autoruns) {
    $p = Start-Process -FilePath $autoruns.FullName -ArgumentList '-accepteula -nobanner -a * -c -h' -NoNewWindow -Wait -PassThru `
         -RedirectStandardOutput (Join-Path $LabDir 'config\autoruns_baseline.csv')
    Write-Host "Baseline captured (exit $($p.ExitCode))."
} else { Write-Warning 'autorunsc64.exe not found; persistence diff will be unavailable.' }

Step 'Self-check'
$checks = [ordered]@{
    'pyghidra-mcp'       = [bool](Get-Command pyghidra-mcp -ErrorAction SilentlyContinue)
    'x64dbg-mcp'         = [bool](Get-Command x64dbg-mcp -ErrorAction SilentlyContinue)
    'GHIDRA_INSTALL_DIR' = [bool][Environment]::GetEnvironmentVariable('GHIDRA_INSTALL_DIR', 'Machine')
    'Sysmon service'     = [bool](Get-Service Sysmon64 -ErrorAction SilentlyContinue)
    'fakenet.ini'        = Test-Path (Join-Path $LabDir 'config\fakenet.ini')
    'autoruns baseline'  = Test-Path (Join-Path $LabDir 'config\autoruns_baseline.csv')
    'capa'               = [bool](Get-Command capa -ErrorAction SilentlyContinue)
    'floss'              = [bool](Get-Command floss -ErrorAction SilentlyContinue)
    'Defender realtime ON (must be False)' = $(try { -not (Get-MpPreference).DisableRealtimeMonitoring } catch { 'unknown' })
}
$checks.GetEnumerator() | ForEach-Object { '{0,-38} {1}' -f $_.Key, $_.Value }
Write-Host @"

NEXT:
  1. Reboot. Confirm it auto-logs in as $User and the desktop stays unlocked.
  2. Wait ~2 minutes for startup noise to settle.
  3. In VMware: take a snapshot named exactly 'clean-ready' WHILE THE VM IS RUNNING (fast revert).
  4. On the host: run host\Test-LabHealth.ps1.
"@ -ForegroundColor Green
