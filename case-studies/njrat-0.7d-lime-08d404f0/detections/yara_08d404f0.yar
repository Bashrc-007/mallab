/*
  MalLab case 20261220-164949_NjRat
  Sample: 08d404f0363aaf19a59fac7895f28d28bfa6972df00cded3cd6f3fa0d400dd1c (njRAT 0.7d "Lime" stub, VB.NET)
  All strings are .NET user-string-heap literals (UTF-16LE) as reported by FLOSS (floss.json static_strings, first copy
  at file offsets 16928-18288 in .text, second copy at 30688-32048 in the non-standard .dnmd section) and visible in
  ILSpy Program.cs:25-35, :62-114, :472. Revision 2 (2026-12-20): meta source/attack added (ATT&CK v20.1), scope split.
*/

rule MalLab_NjRAT_Lime_juarabet99_config
{
    meta:
        author = "MalLab agent"
        date = "2026-12-20"
        sha256 = "08d404f0363aaf19a59fac7895f28d28bfa6972df00cded3cd6f3fa0d400dd1c"
        description = "Campaign-specific njRAT 0.7d Lime build: plaintext config (host m.juarabet99.co, mutex/registry name s981slcqvpg7) plus pre-C2 WebClient URLs (c2./backdoor. subdomains)"
        scope = "file"
        source = "static"
        attack = "T1071.001, T1095, T1571"
        reference = "Program.cs:25-35 (config fields), Program.cs:62-114 (Main GETs); floss.json UTF-16LE strings"
        note = "Plaintext .NET strings: also matches the process memory of the running stub"
    strings:
        $host     = "m.juarabet99.co" wide
        $mutex    = "s981slcqvpg7" wide
        $url_c2   = "http://c2.m.juarabet99.co" wide
        $url_bd   = "https://backdoor.m.juarabet99.co" wide
        $split    = "|'|'|" wide
        $victim   = "TllBTiBDQVQ=" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and
        $mutex and ($host or 1 of ($url_*)) and ($split or $victim)
}

rule MalLab_NjRAT_Lime_07d_stub_generic
{
    meta:
        author = "MalLab agent"
        date = "2026-12-20"
        sha256 = "08d404f0363aaf19a59fac7895f28d28bfa6972df00cded3cd6f3fa0d400dd1c"
        description = "njRAT 0.7d 'Lime' stub family traits independent of C2/campaign config: |'|'| splitter, choice-style self-delete cmd line, [kl] keylog registry value, 0.7d version, NYAN CAT default victim tag"
        scope = "file"
        source = "static"
        attack = "T1070.004, T1056.001, T1027.011"
        reference = "Program.cs:31-35, Program.cs:472 (Uninstall), Keylogger.cs:32"
        note = "Plaintext .NET strings: also matches the process memory of the running stub"
    strings:
        $split   = "|'|'|" wide
        $selfdel = "cmd.exe /C Y /N /D Y /T 1 & Del \"" wide
        $kl      = "[kl]" wide
        $tap     = "[TAP]" wide
        $ver     = "0.7d" wide
        $nyan    = "TllBTiBDQVQ=" wide
        $ns      = "Lime" ascii fullword
        $cam     = "capGetDriverDescriptionA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 500KB and
        $split and $selfdel and $kl and 2 of ($tap, $ver, $nyan, $ns, $cam)
}
