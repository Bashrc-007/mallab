#!/usr/bin/env python3
"""
pe_triage.py - deterministic static triage for one file -> JSON.
Runs INSIDE the guest. Never executes the sample.

Usage: python pe_triage.py <sample> <out.json>
Works for non-PE files too (hashes, magic, entropy only).
"""
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter

try:
    import pefile  # FLARE-VM ships pefile; pip install pefile otherwise
except ImportError:  # pragma: no cover
    pefile = None

SUSPICIOUS_APIS = {
    "injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
                  "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "NtUnmapViewOfSection",
                  "ZwUnmapViewOfSection", "RtlCreateUserThread", "NtMapViewOfSection"],
    "memory_exec": ["VirtualAlloc", "VirtualProtect", "NtAllocateVirtualMemory", "NtProtectVirtualMemory",
                    "HeapCreate"],
    "dynamic_resolution": ["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
                           "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress"],
    "anti_debug": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                   "OutputDebugStringA", "OutputDebugStringW", "GetTickCount", "QueryPerformanceCounter",
                   "NtSetInformationThread"],
    "network": ["InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetConnectA",
                "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW", "HttpOpenRequestA", "HttpOpenRequestW",
                "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "URLDownloadToFileA", "URLDownloadToFileW",
                "WSAStartup", "connect", "send", "recv", "getaddrinfo", "gethostbyname", "DnsQuery_A", "DnsQuery_W"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW", "CryptImportKey",
               "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey", "CryptStringToBinaryA",
               "CryptUnprotectData"],
    "persistence": ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
                    "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW"],
    "execution": ["CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW",
                  "WinExec", "CreateProcessAsUserW", "CreateProcessWithTokenW"],
    "discovery": ["GetComputerNameA", "GetComputerNameW", "GetUserNameA", "GetUserNameW",
                  "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "EnumProcesses",
                  "GetAdaptersInfo", "NetShareEnum", "GetLogicalDrives"],
    "credential": ["LsaRetrievePrivateData", "MiniDumpWriteDump", "CredEnumerateA", "CredEnumerateW",
                   "SamQueryInformationUser"],
    "file_destruction": ["DeleteFileA", "DeleteFileW", "MoveFileExA", "MoveFileExW", "FindFirstFileW",
                         "FindNextFileW", "SetFileAttributesW"],
    "privilege": ["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA", "LookupPrivilegeValueW",
                  "ImpersonateLoggedOnUser", "DuplicateTokenEx"],
    "keylog_screen": ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
                      "BitBlt", "GetDC"],
}

PACKER_SECTION_HINTS = {
    "UPX": ["UPX0", "UPX1", "UPX2"], "ASPack": [".aspack", ".adata"], "Themida/WinLicense": [".themida", ".winlice"],
    "VMProtect": [".vmp0", ".vmp1", ".vmp2"], "MPRESS": [".MPRESS1", ".MPRESS2"], "PECompact": ["PEC2", "pec1"],
    "Enigma": [".enigma1", ".enigma2"], "Petite": [".petite"], "NsPack": [".nsp0", ".nsp1"],
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 4)


def hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def magic_guess(data: bytes, path: str) -> str:
    sigs = [
        (b"MZ", "PE/MZ executable"), (b"PK\x03\x04", "ZIP/OOXML/JAR/APK"), (b"\xd0\xcf\x11\xe0", "OLE2 (Office 97-2003/MSI)"),
        (b"%PDF", "PDF"), (b"\x7fELF", "ELF"), (b"Rar!", "RAR"), (b"7z\xbc\xaf", "7-Zip"),
        (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows LNK"), (b"{\\rtf", "RTF"), (b"\x1f\x8b", "GZIP"),
        (b"MSCF", "CAB"), (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class"),
    ]
    for sig, name in sigs:
        if data.startswith(sig):
            return name
    ext = os.path.splitext(path)[1].lower()
    script_ext = {".ps1": "PowerShell", ".js": "JScript", ".jse": "JScript (encoded)", ".vbs": "VBScript",
                  ".vbe": "VBScript (encoded)", ".hta": "HTA", ".bat": "Batch", ".cmd": "Batch", ".wsf": "WSF",
                  ".py": "Python", ".iso": "ISO image", ".img": "Disk image"}
    if ext in script_ext:
        return script_ext[ext]
    sample = data[:4096]
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in sample)
    return "Text/script (unknown)" if sample and printable / len(sample) > 0.95 else "Unknown binary"


def ascii_wide_strings(data: bytes, min_len=6, limit=400):
    """Cheap string sample (FLOSS does the heavy lifting). Returns interesting strings only."""
    rx_a = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    rx_w = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    found = [m.group().decode("ascii", "ignore") for m in rx_a.finditer(data)]
    found += [m.group().decode("utf-16le", "ignore") for m in rx_w.finditer(data)]
    interesting = re.compile(
        r"(https?://|ftp://|\\\\|[A-Za-z]:\\|HKEY_|Software\\|\.onion|\.exe|\.dll|\.ps1|cmd\.exe|powershell|"
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b|User-Agent|Mozilla/|schtasks|vssadmin|bcdedit|wmic|rundll32|regsvr32|"
        r"mshta|certutil|bitsadmin|\.bit\b|pastebin|telegram|discord|ngrok|BEGIN PUBLIC KEY|-----BEGIN)",
        re.I)
    out, seen = [], set()
    for s in found:
        if s in seen:
            continue
        seen.add(s)
        if interesting.search(s):
            out.append(s[:300])
        if len(out) >= limit:
            break
    return out


def section_flags(ch: int) -> str:
    f = ""
    f += "R" if ch & 0x40000000 else "-"
    f += "W" if ch & 0x80000000 else "-"
    f += "X" if ch & 0x20000000 else "-"
    return f


def analyze_pe(path: str, data: bytes) -> dict:
    pe = pefile.PE(data=data, fast_load=False)
    res = {}
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    machine = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64", 0x1c4: "arm"}.get(fh.Machine, hex(fh.Machine))
    res["arch"] = machine
    res["is_dll"] = bool(fh.Characteristics & 0x2000)
    res["is_driver"] = oh.Subsystem == 1
    res["subsystem"] = {2: "GUI", 3: "Console", 1: "Native"}.get(oh.Subsystem, str(oh.Subsystem))
    res["compile_timestamp_utc"] = fh.TimeDateStamp
    res["entry_point_rva"] = hex(oh.AddressOfEntryPoint)
    res["image_base"] = hex(oh.ImageBase)
    res["dll_characteristics"] = {
        "aslr": bool(oh.DllCharacteristics & 0x40), "dep": bool(oh.DllCharacteristics & 0x100),
        "cfg": bool(oh.DllCharacteristics & 0x4000),
    }
    try:
        res["imphash"] = pe.get_imphash()
    except Exception:
        res["imphash"] = None

    clr = oh.DATA_DIRECTORY[14] if len(oh.DATA_DIRECTORY) > 14 else None
    res["is_dotnet"] = bool(clr and clr.VirtualAddress and clr.Size)

    secs = []
    ep_section = None
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        start, end = s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= oh.AddressOfEntryPoint < end:
            ep_section = name
        secs.append({
            "name": name, "va": hex(s.VirtualAddress), "vsize": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 3), "flags": section_flags(s.Characteristics),
        })
    res["sections"] = secs
    res["entry_point_section"] = ep_section

    imports, flat = {}, set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("latin-1", "replace")
        funcs = []
        for imp in entry.imports:
            n = imp.name.decode("latin-1", "replace") if imp.name else f"ord_{imp.ordinal}"
            funcs.append(n)
            flat.add(n)
        imports[dll] = funcs
    res["imports"] = imports
    res["import_count"] = len(flat)

    hits = {}
    for cat, apis in SUSPICIOUS_APIS.items():
        h = sorted(a for a in apis if a in flat)
        if h:
            hits[cat] = h
    res["suspicious_api_hits"] = hits

    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            exports.append({"name": e.name.decode("latin-1", "replace") if e.name else None,
                            "ordinal": e.ordinal, "rva": hex(e.address)})
    res["exports"] = exports[:500]

    tls = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        try:
            cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
            if cb_va:
                rva = cb_va - oh.ImageBase
                ptr_size = 8 if machine == "x64" else 4
                for i in range(16):
                    val = pe.get_qword_at_rva(rva + i * 8) if ptr_size == 8 else pe.get_dword_at_rva(rva + i * 4)
                    if not val:
                        break
                    tls.append(hex(val))
        except Exception:
            pass
    res["tls_callbacks"] = tls

    resources = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tname = str(t.name) if t.name else pefile.RESOURCE_TYPE.get(t.struct.Id, str(t.struct.Id))
            if not hasattr(t, "directory"):
                continue
            for n in t.directory.entries:
                if not hasattr(n, "directory"):
                    continue
                for lang in n.directory.entries:
                    if not hasattr(lang, "data"):
                        continue
                    d = lang.data.struct
                    blob = pe.get_data(d.OffsetToData, d.Size)
                    resources.append({
                        "type": tname, "name": str(n.name) if n.name else n.struct.Id, "size": d.Size,
                        "entropy": entropy(blob), "magic": magic_guess(blob[:16], ""),
                    })
    res["resources"] = resources[:200]

    overlay_off = pe.get_overlay_data_start_offset()
    if overlay_off:
        ov = data[overlay_off:]
        res["overlay"] = {"offset": overlay_off, "size": len(ov), "entropy": entropy(ov), "magic": magic_guess(ov[:16], "")}
    else:
        res["overlay"] = None

    version = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi:
            for st in getattr(entry, "StringTable", []) or []:
                for k, v in st.entries.items():
                    version[k.decode("latin-1", "replace")] = v.decode("latin-1", "replace")
    res["version_info"] = version

    pdb = None
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        e = getattr(dbg, "entry", None)
        if e is not None and hasattr(e, "PdbFileName"):
            pdb = e.PdbFileName.rstrip(b"\x00").decode("latin-1", "replace")
    res["pdb_path"] = pdb

    sec_dir = oh.DATA_DIRECTORY[4]
    res["has_authenticode_blob"] = bool(sec_dir.VirtualAddress and sec_dir.Size)

    try:
        rich = pe.parse_rich_header()
        res["rich_header_present"] = bool(rich)
    except Exception:
        res["rich_header_present"] = None

    hints = []
    names = {s["name"] for s in secs}
    for packer, sn in PACKER_SECTION_HINTS.items():
        if names & set(sn):
            hints.append(f"section names suggest {packer}")
    if any(s["entropy"] > 7.2 for s in secs):
        hints.append("high-entropy section(s) > 7.2 (packed/encrypted data likely)")
    if res["import_count"] < 10 and not res["is_dotnet"]:
        hints.append("very small import table (possible packing / dynamic API resolution)")
    if any("W" in s["flags"] and "X" in s["flags"] for s in secs):
        hints.append("writable+executable section present")
    if ep_section and ep_section not in (".text", "CODE", ".code"):
        hints.append(f"entry point in non-standard section '{ep_section}'")
    res["packing_hints"] = hints
    pe.close()
    return res


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    path, out = sys.argv[1], sys.argv[2]
    with open(path, "rb") as fh:
        data = fh.read()
    result = {
        "file_name": os.path.basename(path),
        "size": len(data),
        **hashes(data),
        "entropy": entropy(data),
        "magic": magic_guess(data, path),
        "interesting_strings_sample": ascii_wide_strings(data),
        "pe": None,
        "errors": [],
    }
    if data.startswith(b"MZ"):
        if pefile is None:
            result["errors"].append("pefile not installed")
        else:
            try:
                result["pe"] = analyze_pe(path, data)
            except Exception as exc:  # malformed PE is itself a finding
                result["errors"].append(f"pefile parse error: {exc}")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps({"sha256": result["sha256"], "magic": result["magic"],
                      "is_pe": result["pe"] is not None}))


if __name__ == "__main__":
    main()
