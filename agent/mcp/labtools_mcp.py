#!/usr/bin/env python3
"""
labtools_mcp.py - small, side-effect-free MCP server (stdio) that gives the analysis agent the
"scratchpad" abilities it would otherwise want a shell for: decoding, XOR brute force, IOC extraction,
defanging, YARA compile checks and ATT&CK Navigator layer validation. Runs on the HOST; never executes data.

    pip install mcp yara-python   (SDK 1.x or 2.x)
    python labtools_mcp.py --case C:\\MalLab\\cases\\<case>
"""
import argparse
import base64
import binascii
import gzip
import hashlib
import ipaddress
import json
import os
import re
import zlib

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # SDK 1.x
    from mcp.server.fastmcp import FastMCP as _Server

try:
    import yara  # type: ignore
except Exception:  # pragma: no cover
    yara = None

MAX_IN = 2 * 1024 * 1024
ap = argparse.ArgumentParser()
ap.add_argument("--case", default=os.getcwd())
ARGS, _ = ap.parse_known_args()
CASE = os.path.normcase(os.path.realpath(ARGS.case))

mcp = _Server("labtools")


# ------------------------------------------------------------------ helpers
def _to_bytes(data: str, input_format: str) -> bytes:
    f = input_format.lower()
    if f == "hex":
        return binascii.unhexlify(re.sub(r"[^0-9a-fA-F]", "", data))
    if f in ("base64", "b64"):
        return base64.b64decode(data + "=" * (-len(data) % 4))
    if f == "latin1":
        return data.encode("latin-1", "replace")
    return data.encode("utf-8")


def _preview(b: bytes, n: int = 600) -> str:
    return "".join(chr(c) if 32 <= c < 127 or c in (9, 10, 13) else "." for c in b[:n])


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in b) / len(b)


def _rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for c in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def _apply(b: bytes, t: str) -> bytes:
    name, _, arg = t.partition(":")
    name = name.lower().strip()
    if name == "b64":
        return base64.b64decode(b + b"=" * (-len(b) % 4))
    if name == "b64url":
        return base64.urlsafe_b64decode(b + b"=" * (-len(b) % 4))
    if name == "hex":
        return binascii.unhexlify(re.sub(rb"[^0-9a-fA-F]", b"", b))
    if name == "xor":
        k = binascii.unhexlify(arg)
        return bytes(c ^ k[i % len(k)] for i, c in enumerate(b))
    if name == "rc4":
        return _rc4(binascii.unhexlify(arg), b)
    if name == "add":
        return bytes((c + int(arg, 0)) & 0xFF for c in b)
    if name == "sub":
        return bytes((c - int(arg, 0)) & 0xFF for c in b)
    if name in ("rol", "ror"):
        n = int(arg, 0) % 8
        if name == "ror":
            n = (8 - n) % 8
        return bytes(((c << n) | (c >> (8 - n))) & 0xFF for c in b)
    if name == "not":
        return bytes(~c & 0xFF for c in b)
    if name == "reverse":
        return b[::-1]
    if name == "zlib":
        return zlib.decompress(b)
    if name == "raw_deflate":
        return zlib.decompress(b, -15)
    if name == "gzip":
        return gzip.decompress(b)
    if name == "utf16le":
        return b.decode("utf-16le", "replace").encode("utf-8")
    if name == "rot13":
        return b.decode("latin-1").translate(str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")).encode("latin-1")
    if name == "skip":
        return b[int(arg, 0):]
    if name == "take":
        return b[:int(arg, 0)]
    raise ValueError(f"unknown transform '{t}'")


def _case_path(path: str) -> str:
    p = path if os.path.isabs(path) else os.path.join(CASE, path)
    p = os.path.normcase(os.path.realpath(p))
    if os.path.commonpath([p, CASE]) != CASE:
        raise ValueError("path must be inside the case folder")
    return p


# ------------------------------------------------------------------ tools
@mcp.tool()
def decode(data: str, input_format: str = "hex", transforms: list[str] | None = None) -> dict:
    """Decode/decrypt bytes through a transform chain, left to right.
    input_format: hex | base64 | utf8 | latin1.
    transforms: b64, b64url, hex, xor:<hexkey>, rc4:<hexkey>, add:<n>, sub:<n>, rol:<n>, ror:<n>, not, reverse,
                zlib, raw_deflate, gzip, utf16le, rot13, skip:<n>, take:<n>.
    Returns length, sha256, printable ratio, text preview and (truncated) hex of the result."""
    if len(data) > MAX_IN:
        return {"error": "input too large"}
    try:
        b = _to_bytes(data, input_format)
        for t in transforms or []:
            b = _apply(b, t)
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {"length": len(b), "sha256": hashlib.sha256(b).hexdigest(), "printable_ratio": round(_printable_ratio(b), 3),
            "preview": _preview(b), "hex": b[:2048].hex(), "truncated": len(b) > 2048}


@mcp.tool()
def xor_bruteforce(data: str, input_format: str = "hex", crib: str = "", top: int = 5) -> list[dict]:
    """Try all single-byte XOR keys. Ranks by crib presence (case-insensitive) then printable ratio."""
    try:
        b = _to_bytes(data, input_format)[:65536]
    except Exception as exc:
        return [{"error": str(exc)}]
    res = []
    for k in range(1, 256):
        o = bytes(c ^ k for c in b)
        hit = bool(crib) and crib.lower().encode() in o.lower()
        res.append({"key": f"0x{k:02x}", "crib_hit": hit, "printable_ratio": round(_printable_ratio(o), 3), "preview": _preview(o, 200)})
    res.sort(key=lambda r: (r["crib_hit"], r["printable_ratio"]), reverse=True)
    return res[:max(1, min(top, 20))]


BENIGN_DOMAINS = ("microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "digicert.com", "verisign.com",
                  "symantec.com", "globalsign.com", "sectigo.com", "w3.org", "xmlsoap.org", "openxmlformats.org",
                  "mozilla.org", "google.com", "gstatic.com", "live.com", "office.com", "bing.com", "akamai.net")
RX = {
    "url": re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>\x00]{4,300}", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b"),
    "domain": re.compile(r"\b(?=[a-z0-9-]{1,63}\.)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|onion)\b", re.I),
    "email": re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+\b"),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "registry": re.compile(r"\b(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U))\\[^\r\n\"']{3,260}", re.I),
    "windows_path": re.compile(r"\b[a-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*", re.I),
    "mutex_or_pipe": re.compile(r"\\\\\.\\pipe\\[^\s\"']{2,120}|Global\\[^\s\"']{2,120}|Local\\[^\s\"']{2,120}", re.I),
    "btc_wallet": re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
}
FILE_EXT_TLDS = {"exe", "dll", "sys", "txt", "log", "dat", "tmp", "bin", "ini", "json", "xml", "png", "jpg", "zip",
                 "ps1", "bat", "cmd", "vbs", "js", "lnk", "pdb", "cpp", "cs", "py", "csv", "html", "htm", "md", "yar",
                 "php", "asp", "aspx", "jsp", "cgi", "config", "manifest", "resx", "pl", "jar", "msi", "doc", "docx"}


def refang(t: str) -> str:
    return (t.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("hxxp", "http").replace("hXXp", "http"))


@mcp.tool()
def extract_iocs(text: str = "", case_file: str = "", max_per_type: int = 200) -> dict:
    """Extract candidate IOCs from text or from a text file inside the case folder (case_file, relative path ok).
    Filters RFC1918/loopback IPs and common benign infrastructure domains into a separate 'filtered' list.
    Everything returned is a CANDIDATE - label as Suspicious until confirmed."""
    if case_file:
        try:
            with open(_case_path(case_file), encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_IN * 4)
        except Exception as exc:
            return {"error": str(exc)}
    text = refang(text[: MAX_IN * 4])
    out, filtered = {}, []
    for k, rx in RX.items():
        vals = []
        for m in rx.finditer(text):
            v = m.group(0).strip().rstrip(".,;)")
            if k == "domain":
                tld = v.rsplit(".", 1)[-1].lower()
                if tld in FILE_EXT_TLDS:
                    continue
                if any(v.lower() == d or v.lower().endswith("." + d) for d in BENIGN_DOMAINS):
                    filtered.append(v)
                    continue
            if k == "ipv4":
                try:
                    ip = ipaddress.ip_address(v.split(":")[0])
                    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                        filtered.append(v)
                        continue
                except ValueError:
                    continue
            if v not in vals:
                vals.append(v)
            if len(vals) >= max_per_type:
                break
        if vals:
            out[k] = vals
    out["filtered_out"] = sorted(set(filtered))[:200]
    out["label"] = "Suspicious - candidate indicators, not confirmed by TI/IR"
    return out


@mcp.tool()
def defang(items: list[str]) -> list[str]:
    """Defang URLs/domains/IPs for safe inclusion in reports and tickets (hxxp, [://], [.] in the host part)."""
    res = []
    for s in items:
        s = s.strip()
        m = re.match(r"^([a-z][a-z0-9+.-]*)://([^/?#]+)(.*)$", s, re.I)
        if m:
            scheme = re.sub(r"^http", "hxxp", m.group(1), flags=re.I).replace("ftp", "fxp")
            res.append(f"{scheme}[://]{m.group(2).replace('.', '[.]')}{m.group(3)}")
        else:
            res.append(s.replace(".", "[.]"))
    return res


@mcp.tool()
def yara_check(rule_text: str = "", case_file: str = "") -> dict:
    """Compile-check YARA rules (text or a .yar file in the case) and return rule names + quality warnings."""
    if yara is None:
        return {"ok": False, "error": "yara-python not installed on host"}
    if case_file:
        try:
            with open(_case_path(case_file), encoding="utf-8") as fh:
                rule_text = fh.read()
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
    try:
        compiled = yara.compile(source=rule_text)
    except yara.SyntaxError as exc:
        return {"ok": False, "error": str(exc)}
    names = [r.identifier for r in compiled]
    warnings = []
    for block in re.split(r"\brule\s+", rule_text)[1:]:
        name = block.split()[0].strip("{:")
        cond = block.split("condition:", 1)[-1]
        cond_n = re.sub(r"\s+", "", cond.lower())
        if "uint16(0)==0x5a4d" not in cond_n and "pe." not in cond_n:
            warnings.append(f"{name}: no PE magic/module check - may match non-PE files (fine for scripts)")
        if "filesize" not in cond:
            warnings.append(f"{name}: no filesize bound")
        if re.search(r"\bany of them\b", cond) and block.count("$") < 4:
            warnings.append(f"{name}: 'any of them' with very few strings is FP-prone")
        if "meta:" not in block:
            warnings.append(f"{name}: missing meta section (author/date/hash/description)")
    return {"ok": True, "rules": names, "warnings": warnings}


TECH_RX = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@mcp.tool()
def attack_layer_check(layer_json: str = "", case_file: str = "") -> dict:
    """Validate an ATT&CK Navigator layer (JSON text or case file): structure, technique ID format, comments present."""
    try:
        if case_file:
            with open(_case_path(case_file), encoding="utf-8") as fh:
                layer_json = fh.read()
        layer = json.loads(layer_json)
    except Exception as exc:
        return {"ok": False, "error": f"invalid JSON: {exc}"}
    problems = []
    for k in ("name", "domain", "techniques"):
        if k not in layer:
            problems.append(f"missing '{k}'")
    if layer.get("domain") not in (None, "enterprise-attack"):
        problems.append("domain should be 'enterprise-attack'")
    for t in layer.get("techniques", []):
        tid = t.get("techniqueID", "")
        if not TECH_RX.match(tid):
            problems.append(f"bad techniqueID '{tid}'")
        if not t.get("comment"):
            problems.append(f"{tid}: missing comment (cite the evidence)")
    return {"ok": not problems, "technique_count": len(layer.get("techniques", [])), "problems": problems[:100]}


if __name__ == "__main__":
    mcp.run()  # stdio transport
