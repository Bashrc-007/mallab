# Fails if any PowerShell file in the repo has a syntax error.
$root = Split-Path $PSScriptRoot -Parent
$bad = 0
$files = Get-ChildItem -Path $root -Recurse -Include *.ps1, *.psm1 -File
foreach ($f in $files) {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors) | Out-Null
    foreach ($e in $errors) { $bad++; Write-Host ("{0}:{1}: {2}" -f $f.FullName, $e.Extent.StartLineNumber, $e.Message) }
}
Write-Host "Parsed $($files.Count) PowerShell files, $bad error(s)."
if ($bad) { exit 1 }
