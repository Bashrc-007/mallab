<#
.SYNOPSIS
  Generic elevated runner. Executed by the scheduled task "LabRunner" (analyst's interactive session, highest privileges).
  The host writes C:\lab\runner.json, then runs:  schtasks /run /tn LabRunner
    { "id": "static-01", "script": "Invoke-StaticTriage.ps1", "params": { "Archive": "C:\\lab\\in\\sample.zip", "Password": "infected" } }
  On completion it writes C:\lab\out\runner_<id>.done (JSON: ok, error, seconds). The host polls that file.
#>
. (Join-Path $PSScriptRoot 'Common.ps1')
New-Item -ItemType Directory -Force -Path $LabOut | Out-Null
$sw = [Diagnostics.Stopwatch]::StartNew()
$result = [ordered]@{ id = $null; script = $null; ok = $false; error = $null; seconds = 0 }
try {
    $r = Read-Json (Join-Path $LabDir 'runner.json')
    $result.id = [string]$r.id
    if ($r.id -notmatch '^[A-Za-z0-9_\-]{1,64}$') { throw "Invalid runner id '$($r.id)'" }
    $name = [IO.Path]::GetFileName([string]$r.script)          # no path traversal: scripts dir only
    $script = Join-Path $LabScripts $name
    if (-not (Test-Path $script) -or $name -notlike '*.ps1') { throw "Script not allowed/found: $name" }
    $result.script = $name

    $splat = @{}
    if ($r.params) {
        foreach ($prop in $r.params.PSObject.Properties) { $splat[$prop.Name] = $prop.Value }
    }
    Write-LabLog "Runner $($r.id): $name $($splat | ConvertTo-Json -Compress)" -LogFile (Join-Path $LabOut 'runner.log')
    & $script @splat
    $result.ok = $true
}
catch {
    $result.error = $_.Exception.Message
    Write-LabLog "Runner error: $($_.Exception.ToString())" 'ERROR' -LogFile (Join-Path $LabOut 'runner.log')
}
finally {
    $result.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $id = if ($result.id) { $result.id } else { 'unknown' }
    Save-Json $result (Join-Path $LabOut "runner_$id.done")
}
