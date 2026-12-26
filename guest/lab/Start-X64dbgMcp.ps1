<#
.SYNOPSIS
  Guest-side: prepare the debug stage. Optionally starts FakeNet-NG, then starts the x64dbg MCP server
  (npm package "x64dbg-mcp", Streamable HTTP). The server launches x32dbg/x64dbg itself when Claude calls
  load_executable, so it must live in the interactive session -> started through the LabRunner task.
#>
param(
    [int]$Port = 3000,
    [string]$BindHost = '0.0.0.0',
    [switch]$FakeNet
)
. (Join-Path $PSScriptRoot 'Common.ps1')

$dbgOut = Join-Path $LabOut 'debug'
New-CleanDir $dbgOut
$log = Join-Path $dbgOut 'debug_start.log'
Set-Content -Path (Join-Path $LabDir 'debug_start.txt') -Value (Get-Date).ToString('o')
& wevtutil.exe cl 'Microsoft-Windows-Sysmon/Operational' 2>$null

if ($FakeNet) {
    $fakenet = Find-Tool @('fakenet.exe')
    $fnCfg = Join-Path $LabConfig 'fakenet.ini'
    $netDir = Join-Path $dbgOut 'net'
    New-Item -ItemType Directory -Force -Path $netDir | Out-Null
    Remove-Item (Join-Path $LabDir 'fakenet.stop') -Force -ErrorAction SilentlyContinue
    if ($fakenet -and (Test-Path $fnCfg)) {
        $fp = Start-Process -FilePath $fakenet -ArgumentList "-c `"$fnCfg`" -l `"$netDir\fakenet.log`" -f `"$LabDir\fakenet.stop`"" `
              -WorkingDirectory $netDir -WindowStyle Minimized -PassThru
        Set-Content -Path (Join-Path $LabDir 'fakenet.pid') -Value $fp.Id
        Start-Sleep -Seconds 8
        Write-LabLog "FakeNet-NG PID $($fp.Id)" -LogFile $log
    } else { Write-LabLog 'FakeNet requested but not available' 'WARN' -LogFile $log }
}

$srv = Find-Tool @('x64dbg-mcp.cmd', 'x64dbg-mcp.ps1', 'x64dbg-mcp')
if (-not $srv) { Write-LabLog 'x64dbg-mcp not installed (npm install -g x64dbg-mcp; x64dbg-mcp setup)' 'ERROR' -LogFile $log; exit 1 }
$p = Start-Process -FilePath $srv -ArgumentList "--transport streamable-http --host $BindHost --port $Port" -WindowStyle Minimized -PassThru `
     -RedirectStandardOutput (Join-Path $dbgOut 'x64dbg_mcp_stdout.txt') -RedirectStandardError (Join-Path $dbgOut 'x64dbg_mcp_stderr.txt')
Set-Content -Path (Join-Path $LabDir 'x64dbg_mcp.pid') -Value $p.Id
Write-LabLog "x64dbg-mcp PID $($p.Id) on ${BindHost}:$Port" -LogFile $log
