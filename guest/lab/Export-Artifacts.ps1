<#
.SYNOPSIS
  Guest-side: package results for the host.
   - <Stage>_text.zip    : ONLY text evidence (json/csv/tsv/txt/log/md/xml/.cs) from C:\lab\out\<Stage> (+ top-level out files)
   - <Stage>_binaries.7z : dumps, dropped files, pcaps from C:\lab\bin - AES-256, encrypted headers, password-protected.
                           The host stores it unopened (for later manual RE / sharing with IR).
#>
param(
    [Parameter(Mandatory)][ValidateSet('static', 'dynamic', 'debug', 'yara')][string]$Stage,
    [string]$Password = 'infected',
    [switch]$IncludeBinaries
)
. (Join-Path $PSScriptRoot 'Common.ps1')
New-Item -ItemType Directory -Force -Path $LabExport | Out-Null
$allowed = @('.json', '.csv', '.tsv', '.txt', '.log', '.md', '.xml', '.cs', '.il')
$staging = Join-Path $LabExport "stage_$Stage"
New-CleanDir $staging

$src = Join-Path $LabOut $Stage
if (Test-Path $src) {
    Get-ChildItem -Path $src -Recurse -File | Where-Object { $allowed -contains $_.Extension.ToLower() } | ForEach-Object {
        $rel = $_.FullName.Substring($src.Length).TrimStart('\')
        $dest = Join-Path $staging $rel
        New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) | Out-Null
        Copy-Item $_.FullName $dest -Force
    }
}
# top-level files that every stage benefits from
foreach ($f in @('sample_info.json', 'static_triage.log', 'static_error.txt', 'runner.log', 'ghidra_mcp.log', 'ghidra_mcp_stderr.txt')) {
    $p = Join-Path $LabOut $f
    if (Test-Path $p) { Copy-Item $p (Join-Path $staging $f) -Force }
}
# always at least one file, so 7z never produces "no files" for an empty stage
Get-ChildItem $staging -Recurse -File | ForEach-Object { $_.FullName.Substring($staging.Length + 1) } |
    Set-Content (Join-Path $staging 'export_manifest.txt') -Encoding UTF8
$zip = Join-Path $LabExport "${Stage}_text.zip"
Remove-Item $zip -Force -ErrorAction SilentlyContinue
$sevenZip = Find-Tool @('7z.exe')
& $sevenZip a -tzip -y $zip "$staging\*" | Out-Null

if ($IncludeBinaries -and (Test-Path $LabBin) -and (Get-ChildItem $LabBin -Recurse -File -ErrorAction SilentlyContinue)) {
    $bz = Join-Path $LabExport "${Stage}_binaries.7z"
    Remove-Item $bz -Force -ErrorAction SilentlyContinue
    & $sevenZip a -t7z -mhe=on "-p$Password" -y $bz "$LabBin\*" | Out-Null
}
Set-Content -Path (Join-Path $LabExport "${Stage}.ready") -Value (Get-Date -Format o)
