<#
.SYNOPSIS
  Guest-side: after Claude's debugger session, capture what the debugging changed or revealed:
  pe-sieve dumps of new processes, Sysmon events since debug start, FakeNet log. Then stop FakeNet.
#>
. (Join-Path $PSScriptRoot 'Common.ps1')
$dbgOut = Join-Path $LabOut 'debug'
New-Item -ItemType Directory -Force -Path $dbgOut | Out-Null
$since = [datetime]::Parse((Get-Content (Join-Path $LabDir 'debug_start.txt') -Raw).Trim())

$exclude = @('powershell.exe','conhost.exe','fakenet.exe','python.exe','node.exe','pe-sieve64.exe','pe-sieve.exe',
             'x64dbg.exe','x32dbg.exe','x96dbg.exe','cmd.exe','vmtoolsd.exe','schtasks.exe')
$meta = [ordered]@{}
$meta.pesieve = Invoke-PeSieveOnProcesses -Since $since -ReportDir (Join-Path $dbgOut 'pesieve') -ExcludeNames $exclude
$meta.sysmon_events = Export-SysmonEvents -Since $since -OutFile (Join-Path $dbgOut 'sysmon_debug.json')

$stop = Join-Path $LabDir 'fakenet.stop'
if (Test-Path (Join-Path $LabDir 'fakenet.pid')) {
    Set-Content -Path $stop -Value 'stop'
    Start-Sleep -Seconds 10
    $fpid = [int](Get-Content (Join-Path $LabDir 'fakenet.pid'))
    Stop-Process -Id $fpid -Force -ErrorAction SilentlyContinue
    Get-ChildItem -Path (Join-Path $dbgOut 'net') -Filter '*.pcap' -ErrorAction SilentlyContinue | ForEach-Object {
        New-Item -ItemType Directory -Force -Path (Join-Path $LabBin 'pcap_debug') | Out-Null
        Move-Item $_.FullName (Join-Path $LabBin 'pcap_debug') -Force
    }
}
Save-Json $meta (Join-Path $dbgOut 'debug_collect.json')
