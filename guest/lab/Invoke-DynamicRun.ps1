<#
.SYNOPSIS
  Guest-side detonation. Started by the scheduled task "LabDynamicRun" (interactive session, highest privileges).
  Reads C:\lab\job.json written by the host orchestrator.

  Timeline:
    clear logs -> FakeNet-NG -> Procmon -> launch sample -> wait -> pe-sieve memory scan
    -> stop Procmon/FakeNet -> export Sysmon / PowerShell 4104 -> autoruns diff -> summarize -> DONE marker

.OUTPUTS  C:\lab\out\dynamic\*   and   C:\lab\out\DYNAMIC_DONE
#>
. (Join-Path $PSScriptRoot 'Common.ps1')

$dyn  = Join-Path $LabOut 'dynamic'
$done = Join-Path $LabOut 'DYNAMIC_DONE'
Remove-Item $done -Force -ErrorAction SilentlyContinue
New-CleanDir $dyn
New-Item -ItemType Directory -Force -Path $LabBin | Out-Null
$log = Join-Path $dyn 'run.log'
$meta = [ordered]@{ errors = @() }

$labToolNames = @('powershell.exe','pwsh.exe','conhost.exe','Procmon.exe','Procmon64.exe','fakenet.exe','python.exe',
                  'pe-sieve64.exe','pe-sieve.exe','tshark.exe','autorunsc.exe','autorunsc64.exe','dumpcap.exe',
                  'vmtoolsd.exe','WmiPrvSE.exe','schtasks.exe')

try {
    $job = Read-Json (Join-Path $LabDir 'job.json')
    $sample = $job.sample
    if (-not (Test-Path $sample)) { throw "Sample not found: $sample" }
    $duration = [int]$job.duration_sec
    $meta.job = $job
    Write-LabLog "Job: $($job | ConvertTo-Json -Compress)" -LogFile $log

    # ---------- 1. Clean event logs ----------
    foreach ($ln in @('Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational')) {
        & wevtutil.exe cl $ln 2>$null
    }

    # ---------- 2. FakeNet-NG ----------
    $netDir = Join-Path $dyn 'net'
    New-Item -ItemType Directory -Force -Path $netDir | Out-Null
    $fakenetProc = $null
    $stopFlag = Join-Path $LabDir 'fakenet.stop'
    Remove-Item $stopFlag -Force -ErrorAction SilentlyContinue
    if ($job.fakenet) {
        $fakenet = Find-Tool @('fakenet.exe')
        $fnCfg = Join-Path $LabConfig 'fakenet.ini'
        if ($fakenet -and (Test-Path $fnCfg)) {
            $fakenetProc = Start-Process -FilePath $fakenet -ArgumentList "-c `"$fnCfg`" -l `"$netDir\fakenet.log`" -f `"$stopFlag`"" `
                           -WorkingDirectory $netDir -WindowStyle Minimized -PassThru
            Start-Sleep -Seconds 8   # diverter + listeners need a moment
            Write-LabLog "FakeNet-NG started PID $($fakenetProc.Id)" -LogFile $log
        } else { $meta.errors += 'FakeNet requested but fakenet.exe or C:\lab\config\fakenet.ini missing' }
    }

    # ---------- 3. Procmon ----------
    $procmon = Find-Tool @('Procmon64.exe', 'Procmon.exe')
    $pml = Join-Path $LabDir 'procmon.pml'     # keep the PML out of the export folder (large, binary)
    Remove-Item $pml -Force -ErrorAction SilentlyContinue
    if ($procmon) {
        Start-Process -FilePath $procmon -ArgumentList "/AcceptEula /Quiet /Minimized /BackingFile `"$pml`"" -WindowStyle Minimized
        & $procmon /AcceptEula /WaitForIdle | Out-Null
        Write-LabLog 'Procmon capturing' -LogFile $log
    } else { $meta.errors += 'Procmon not found' }

    # ---------- 4. Launch sample ----------
    $method = $job.method
    $ext = [IO.Path]::GetExtension($sample).ToLower()
    if (-not $method -or $method -eq 'auto') {
        $method = 'exe'
        if ($ext -eq '.dll') { $method = 'rundll32' }
        elseif ($ext -eq '.ps1') { $method = 'powershell' }
        elseif (@('.js','.jse','.vbs','.vbe','.wsf') -contains $ext) { $method = 'wscript' }
        elseif ($ext -eq '.hta') { $method = 'mshta' }
        elseif ($ext -eq '.msi') { $method = 'msiexec' }
        elseif (@('.bat','.cmd') -contains $ext) { $method = 'cmd' }
    }
    $userArgs = if ($job.args) { [string]$job.args } else { '' }
    $export = if ($job.export) { [string]$job.export } else { '#1' }
    switch ($method) {
        'exe'        { $file = $sample;                 $argl = $userArgs }
        'rundll32'   { $file = 'C:\Windows\System32\rundll32.exe'; $argl = "`"$sample`",$export $userArgs" }
        'regsvr32'   { $file = 'C:\Windows\System32\regsvr32.exe'; $argl = "/s `"$sample`"" }
        'powershell' { $file = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; $argl = "-NoProfile -ExecutionPolicy Bypass -File `"$sample`" $userArgs" }
        'wscript'    { $file = 'C:\Windows\System32\wscript.exe'; $argl = "`"$sample`" $userArgs" }
        'mshta'      { $file = 'C:\Windows\System32\mshta.exe';   $argl = "`"$sample`"" }
        'msiexec'    { $file = 'C:\Windows\System32\msiexec.exe'; $argl = "/i `"$sample`" /qn" }
        'cmd'        { $file = 'C:\Windows\System32\cmd.exe';     $argl = "/c `"$sample`" $userArgs" }
        default      { throw "Unknown launch method '$method'" }
    }
    $meta.launch = [ordered]@{ method = $method; file = $file; args = $argl; elevated = [bool]$job.elevated }
    $sampleDir = Split-Path $sample -Parent
    $start = Get-Date
    $meta.start_local = $start.ToString('o')
    if ($job.elevated) {
        $sp = @{ FilePath = $file; WorkingDirectory = $sampleDir; PassThru = $true }
        if ($argl) { $sp.ArgumentList = $argl }   # Start-Process rejects an empty ArgumentList
        $p = Start-Process @sp
        $meta.launch.pid = $p.Id
    } else {
        # Medium-integrity launch through a Limited scheduled task (UAC-realistic)
        $cmdLine = if ($argl) { "`"$file`" $argl" } else { "`"$file`"" }
        Set-Content -Path (Join-Path $LabDir 'launch.cmd') -Value "@echo off`r`ncd /d `"$sampleDir`"`r`nstart `"`" $cmdLine" -Encoding ASCII
        & schtasks.exe /run /tn 'LabSampleLimited' | Out-Null
        $meta.launch.pid = $null
    }
    Write-LabLog "Launched ($method) $file $argl" -LogFile $log

    # ---------- 5. Observe ----------
    Start-Sleep -Seconds $duration
    $meta.observed_sec = $duration

    # ---------- 6. Memory scan of new processes (dumps -> C:\lab\bin\pesieve, encrypted on export) ----------
    $meta.pesieve = Invoke-PeSieveOnProcesses -Since $start -ReportDir (Join-Path $dyn 'pesieve') -ExcludeNames $labToolNames
    $meta.processes_after = @(Get-CimInstance Win32_Process | Where-Object { $_.CreationDate -gt $start } |
        Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine)

    # ---------- 7. Stop capture ----------
    if ($procmon) {
        & $procmon /Terminate | Out-Null
        Start-Sleep -Seconds 3
        $csv = Join-Path $dyn 'procmon.csv'
        $st = Invoke-ToolWithTimeout -FilePath $procmon -ArgumentList "/AcceptEula /Quiet /Minimized /OpenLog `"$pml`" /SaveAs `"$csv`"" `
              -StdOut (Join-Path $dyn 'procmon_convert.txt') -TimeoutSec 600
        $meta.procmon_convert = $st
    }
    if ($fakenetProc) {
        Set-Content -Path $stopFlag -Value 'stop'
        if (-not $fakenetProc.WaitForExit(30000)) { Stop-Process -Id $fakenetProc.Id -Force -ErrorAction SilentlyContinue }
    }

    # ---------- 8. Network text summaries (pcap itself stays binary-side) ----------
    $tshark = Find-Tool @('tshark.exe')
    $pcap = Get-ChildItem -Path $netDir -Filter '*.pcap' -ErrorAction SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 1
    if ($tshark -and $pcap) {
        $r = "-r `"$($pcap.FullName)`""
        $tsharkJobs = [ordered]@{
            'dns.tsv'           = "$r -Y `"dns.flags.response==0`" -T fields -E header=y -e frame.time_epoch -e dns.qry.name -e dns.qry.type"
            'http.tsv'          = "$r -Y http.request -T fields -E header=y -e frame.time_epoch -e http.host -e http.request.method -e http.request.uri -e http.user_agent"
            'tls_sni.tsv'       = "$r -Y `"tls.handshake.type==1`" -T fields -E header=y -e frame.time_epoch -e tcp.dstport -e tls.handshake.extensions_server_name"
            'conversations.txt' = "$r -q -z conv,tcp -z conv,udp"
        }
        foreach ($k in $tsharkJobs.Keys) {
            Invoke-ToolWithTimeout -FilePath $tshark -ArgumentList $tsharkJobs[$k] -StdOut (Join-Path $netDir $k) -TimeoutSec 120 | Out-Null
        }
        New-Item -ItemType Directory -Force -Path (Join-Path $LabBin 'pcap') | Out-Null
        Copy-Item $pcap.FullName (Join-Path $LabBin 'pcap') -Force
        Remove-Item $pcap.FullName -Force
    }
    Get-ChildItem -Path $netDir -Filter '*.pcap' -ErrorAction SilentlyContinue | Move-Item -Destination (Join-Path $LabBin 'pcap') -Force -ErrorAction SilentlyContinue

    # ---------- 9. Event logs ----------
    $meta.sysmon_events = Export-SysmonEvents -Since $start.AddSeconds(-5) -OutFile (Join-Path $dyn 'sysmon.json')
    $meta.ps4104_events = Export-SysmonEvents -Since $start.AddSeconds(-5) -OutFile (Join-Path $dyn 'powershell_4104.json') `
                          -LogName 'Microsoft-Windows-PowerShell/Operational' -Ids 4104

    # ---------- 10. Persistence diff (baseline captured at snapshot time by Setup-Guest.ps1) ----------
    $autoruns = Find-Tool @('autorunsc64.exe', 'autorunsc.exe')
    if ($autoruns) {
        Invoke-ToolWithTimeout -FilePath $autoruns -ArgumentList '-accepteula -nobanner -a * -c -h' `
            -StdOut (Join-Path $dyn 'autoruns_after.csv') -TimeoutSec 600 | Out-Null
    }

    # ---------- 11. Summarize (process tree, file/registry/network rollups, dropped files -> bin) ----------
    $meta.end_local = (Get-Date).ToString('o')
    Save-Json $meta (Join-Path $dyn 'run_meta.json')
    $py = Get-PythonExe
    $sumArgs = "`"$LabScripts\summarize_dynamic.py`" --dyn `"$dyn`" --sample `"$sample`" --bin `"$LabBin`" " +
               "--autoruns-baseline `"$LabConfig\autoruns_baseline.csv`""
    $st = Invoke-ToolWithTimeout -FilePath $py -ArgumentList $sumArgs -StdOut (Join-Path $dyn 'summarize_stdout.txt') -TimeoutSec 900
    Write-LabLog "Summarizer exit=$($st.exit_code) timed_out=$($st.timed_out)" -LogFile $log
}
catch {
    $meta.errors += $_.Exception.Message
    Write-LabLog "DYNAMIC ERROR: $($_.Exception.ToString())" 'ERROR' -LogFile $log
}
finally {
    Save-Json $meta (Join-Path $dyn 'run_meta.json')
    Set-Content -Path $done -Value (Get-Date -Format o)
}
