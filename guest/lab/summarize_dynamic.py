#!/usr/bin/env python3
"""
summarize_dynamic.py - turn raw detonation telemetry into compact, LLM-friendly evidence.
Runs INSIDE the guest after Invoke-DynamicRun.ps1 has collected data.

Inputs (in --dyn):  sysmon.json, powershell_4104.json, procmon.csv, autoruns_after.csv, run_meta.json, net/*
Outputs (in --dyn): dynamic_summary.json, dynamic_summary.md, process_tree.json, procmon_tree.csv,
                    persistence_diff.json, dropped_files.json
Binary side effects: dropped files copied to <bin>/dropped/<sha256>_<name> (exported only inside an encrypted 7z).
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
from collections import Counter, defaultdict

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
LAB_SCRIPT_DIR = r"c:\lab\scripts"
LAB_INTERNAL_DIRS = (r"c:\lab\out", r"c:\lab\bin", r"c:\lab\scripts", r"c:\lab\config", r"c:\lab\export")
MAX_DROP_BYTES = 50 * 1024 * 1024
NOISY_IMAGES = {"procmon.exe", "procmon64.exe", "fakenet.exe", "pe-sieve64.exe", "pe-sieve.exe", "tshark.exe",
                "dumpcap.exe", "autorunsc.exe", "autorunsc64.exe", "vmtoolsd.exe", "python.exe"}


def load_json(path, default):
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)
    except Exception:
        return default


def read_text_any(path):
    """Read text that may be UTF-16 (Sysinternals console output) or UTF-8."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or raw[1:2] == b"\x00":
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def low(s):
    return (s or "").lower()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- process tree
def build_tree(events, sample_path, launcher_pid):
    sample_l = low(sample_path)
    sample_name = os.path.basename(sample_l)
    creates = [e for e in events if e.get("EventID") == 1]
    by_guid = {e.get("ProcessGuid"): e for e in creates}
    children = defaultdict(list)
    for e in creates:
        children[e.get("ParentProcessGuid")].append(e.get("ProcessGuid"))

    roots = []
    for e in creates:
        img, cmd = low(e.get("Image")), low(e.get("CommandLine"))
        if img == sample_l or sample_name in cmd or (launcher_pid and str(e.get("ProcessId")) == str(launcher_pid)):
            # skip our own collector processes that merely mention the sample
            if "invoke-dynamicrun" in cmd or "summarize_dynamic" in cmd:
                continue
            roots.append(e.get("ProcessGuid"))

    tree, queue = set(), list(roots)
    while queue:
        g = queue.pop()
        if g in tree:
            continue
        tree.add(g)
        queue.extend(children.get(g, []))

    # Injection / tampering targets join the tree (marked)
    injected = {}
    changed = True
    while changed:
        changed = False
        for e in events:
            if e.get("EventID") == 8 and e.get("SourceProcessGuid") in tree and e.get("TargetProcessGuid") not in tree:
                tg = e.get("TargetProcessGuid")
                tree.add(tg)
                injected[tg] = e.get("TargetImage")
                for c in children.get(tg, []):
                    tree.add(c)
                changed = True

    nodes = []
    for g in tree:
        e = by_guid.get(g, {})
        nodes.append({
            "guid": g, "pid": e.get("ProcessId"), "ppid": e.get("ParentProcessId"), "image": e.get("Image") or injected.get(g),
            "cmdline": e.get("CommandLine"), "parent_image": e.get("ParentImage"), "user": e.get("User"),
            "integrity": e.get("IntegrityLevel"), "hashes": e.get("Hashes"), "utc": e.get("UtcTime"),
            "injected_into": g in injected, "is_root": g in roots,
        })
    nodes.sort(key=lambda n: n.get("utc") or "")
    return tree, nodes


# ---------------------------------------------------------------- sysmon rollup
def rollup_sysmon(events, tree):
    r = defaultdict(list)
    for e in events:
        eid = e.get("EventID")
        g = e.get("ProcessGuid") or e.get("SourceProcessGuid")
        in_tree = g in tree
        img = e.get("Image") or e.get("SourceImage")
        if eid == 3 and in_tree:
            r["network_connections"].append({k: e.get(k) for k in ("UtcTime", "Image", "Protocol", "DestinationIp", "DestinationHostname", "DestinationPort")})
        elif eid == 22 and in_tree:
            r["dns_queries"].append({k: e.get(k) for k in ("UtcTime", "Image", "QueryName", "QueryResults")})
        elif eid == 11 and in_tree:
            r["files_created"].append({"time": e.get("UtcTime"), "image": img, "path": e.get("TargetFilename")})
        elif eid in (23, 26) and in_tree:
            r["files_deleted"].append({"time": e.get("UtcTime"), "image": img, "path": e.get("TargetFilename"), "archived": eid == 23})
        elif eid in (12, 13, 14) and in_tree:
            r["registry"].append({"time": e.get("UtcTime"), "type": e.get("EventType"), "image": img,
                                  "key": e.get("TargetObject"), "details": e.get("Details"), "new_name": e.get("NewName")})
        elif eid == 7 and in_tree:
            loaded = low(e.get("ImageLoaded"))
            if e.get("Signed") == "false" or not loaded.startswith(r"c:\windows"):
                r["unusual_image_loads"].append({k: e.get(k) for k in ("Image", "ImageLoaded", "Signed", "Signature", "Hashes")})
        elif eid == 8 and in_tree:
            r["remote_threads"].append({k: e.get(k) for k in ("UtcTime", "SourceImage", "TargetImage", "StartAddress", "StartModule", "StartFunction")})
        elif eid == 10 and e.get("SourceProcessGuid") in tree:
            r["process_access"].append({k: e.get(k) for k in ("UtcTime", "SourceImage", "TargetImage", "GrantedAccess", "CallTrace")})
        elif eid == 15 and in_tree:
            r["alternate_streams"].append({k: e.get(k) for k in ("Image", "TargetFilename", "Hash", "Contents")})
        elif eid in (17, 18) and in_tree:
            r["named_pipes"].append({"event": eid, "image": img, "pipe": e.get("PipeName")})
        elif eid in (19, 20, 21):
            r["wmi_persistence"].append(e)
        elif eid == 6:
            r["drivers_loaded"].append({k: e.get(k) for k in ("ImageLoaded", "Signed", "Signature", "Hashes")})
        elif eid == 25 and in_tree:
            r["process_tampering"].append({k: e.get(k) for k in ("UtcTime", "Image", "Type")})
        elif eid == 5 and in_tree:
            r["process_terminated"].append({"time": e.get("UtcTime"), "image": img})
    # de-duplicate the chatty ones
    for key in ("unusual_image_loads", "dns_queries", "network_connections", "named_pipes"):
        seen, out = set(), []
        for item in r[key]:
            sig = json.dumps(item, sort_keys=True)
            if sig not in seen:
                seen.add(sig)
                out.append(item)
        r[key] = out
    return dict(r)


# ---------------------------------------------------------------- procmon
def rollup_procmon(csv_path, pids, out_csv, max_rows=200000):
    stats = {"rows_total": 0, "rows_tree": 0, "ops": Counter(), "files_written": Counter(),
             "reg_set": Counter(), "proc_create": [], "net": Counter()}
    if not os.path.exists(csv_path):
        return None
    pids = {str(p) for p in pids if p is not None}
    with open(csv_path, encoding="utf-8-sig", errors="replace", newline="") as fh, \
            open(out_csv, "w", encoding="utf-8", newline="") as out:
        rd = csv.DictReader(fh)
        wr = None
        for row in rd:
            stats["rows_total"] += 1
            if row.get("PID") not in pids or low(row.get("Process Name")) in NOISY_IMAGES:
                continue
            stats["rows_tree"] += 1
            if wr is None:
                wr = csv.DictWriter(out, fieldnames=rd.fieldnames)
                wr.writeheader()
            if stats["rows_tree"] <= max_rows:
                wr.writerow(row)
            op, path, res = row.get("Operation", ""), row.get("Path", ""), row.get("Result", "")
            stats["ops"][op] += 1
            if op == "WriteFile" and res == "SUCCESS":
                stats["files_written"][path] += 1
            elif op in ("RegSetValue", "RegCreateKey") and res == "SUCCESS":
                stats["reg_set"][f"{op} {path}"] += 1
            elif op == "Process Create":
                stats["proc_create"].append({"path": path, "detail": row.get("Detail", "")[:400]})
            elif op.startswith(("TCP", "UDP")):
                stats["net"][f"{op} {path}"] += 1
    return {
        "rows_total": stats["rows_total"], "rows_tree": stats["rows_tree"],
        "operation_counts": stats["ops"].most_common(40),
        "files_written": stats["files_written"].most_common(200),
        "registry_writes": stats["reg_set"].most_common(200),
        "process_creates": stats["proc_create"][:200],
        "network_ops": stats["net"].most_common(100),
        "filtered_csv": os.path.basename(out_csv) if stats["rows_tree"] else None,
    }


# ---------------------------------------------------------------- autoruns diff
def parse_autoruns(path):
    if not path or not os.path.exists(path):
        return None
    text = read_text_any(path)
    rows = list(csv.DictReader(text.splitlines()))
    def keyf(r):
        return "|".join(low(r.get(k)) for k in ("Entry Location", "Entry", "Image Path", "Launch String"))
    return {keyf(r): r for r in rows if any(r.values())}


# ---------------------------------------------------------------- dropped files
def collect_dropped(paths, bin_dir, sample_path):
    out, seen = [], set()
    dest = os.path.join(bin_dir, "dropped")
    os.makedirs(dest, exist_ok=True)
    for p in paths:
        if not p or low(p) in seen:
            continue
        seen.add(low(p))
        if low(p) == low(sample_path) or low(p).startswith(LAB_INTERNAL_DIRS):
            continue
        rec = {"path": p, "exists": os.path.isfile(p)}
        if rec["exists"]:
            try:
                size = os.path.getsize(p)
                rec["size"] = size
                with open(p, "rb") as fh:
                    head = fh.read(8)
                rec["magic_hex"] = head.hex()
                rec["is_pe"] = head[:2] == b"MZ"
                if size <= MAX_DROP_BYTES:
                    h = sha256_file(p)
                    rec["sha256"] = h
                    shutil.copy2(p, os.path.join(dest, f"{h}_{os.path.basename(p)}"[:200]))
                else:
                    rec["note"] = "too large to preserve"
            except Exception as exc:
                rec["error"] = str(exc)
        out.append(rec)
    return out


# ---------------------------------------------------------------- network text
def read_tsv(path, limit=2000):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t"))
    return rows[:limit]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dyn", required=True)
    ap.add_argument("--sample", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--autoruns-baseline")
    a = ap.parse_args()

    meta = load_json(os.path.join(a.dyn, "run_meta.json"), {})
    launcher_pid = (meta.get("launch") or {}).get("pid")
    events = load_json(os.path.join(a.dyn, "sysmon.json"), [])
    if isinstance(events, dict):
        events = [events]

    tree, nodes = build_tree(events, a.sample, launcher_pid)
    sysmon = rollup_sysmon(events, tree)
    pids = [n["pid"] for n in nodes]
    procmon = rollup_procmon(os.path.join(a.dyn, "procmon.csv"), pids, os.path.join(a.dyn, "procmon_tree.csv"))

    # PowerShell script blocks not produced by the lab's own scripts
    sb = load_json(os.path.join(a.dyn, "powershell_4104.json"), [])
    if isinstance(sb, dict):
        sb = [sb]
    scriptblocks = [{"time": e.get("TimeCreated"), "path": e.get("Path"), "id": e.get("ScriptBlockId"),
                     "text": (e.get("ScriptBlockText") or "")[:20000]}
                    for e in sb if not low(e.get("Path")).startswith(LAB_SCRIPT_DIR)
                    and "invoke-dynamicrun" not in low(e.get("ScriptBlockText"))
                    and "common.ps1" not in low(e.get("Path"))]

    # Persistence diff
    base = parse_autoruns(a.autoruns_baseline)
    after = parse_autoruns(os.path.join(a.dyn, "autoruns_after.csv"))
    if base is not None and after is not None:
        persistence = [after[k] for k in after if k not in base]
    else:
        persistence = {"error": "autoruns baseline or after-snapshot missing"}

    # Dropped files: Sysmon FileCreate + Procmon WriteFile from the tree
    cand = [f["path"] for f in sysmon.get("files_created", [])]
    if procmon:
        cand += [p for p, _ in procmon["files_written"]]
    dropped = collect_dropped(cand, a.bin, a.sample)

    net_dir = os.path.join(a.dyn, "net")
    fakenet_lines = []
    fn_log = os.path.join(net_dir, "fakenet.log")
    if os.path.exists(fn_log):
        names = {low(os.path.basename(n["image"] or "")) for n in nodes} - {""}
        for line in read_text_any(fn_log).splitlines():
            ll = low(line)
            if any(n in ll for n in names) or "request" in ll or ("listener" in ll and "started" not in ll):
                fakenet_lines.append(line[:500])
    network = {
        "dns_from_pcap": read_tsv(os.path.join(net_dir, "dns.tsv")),
        "http_from_pcap": read_tsv(os.path.join(net_dir, "http.tsv")),
        "tls_sni_from_pcap": read_tsv(os.path.join(net_dir, "tls_sni.tsv")),
        "fakenet_relevant_lines": fakenet_lines[:1500],
    }

    summary = {
        "sample": a.sample,
        "launch": meta.get("launch"),
        "observed_sec": meta.get("observed_sec"),
        "collector_errors": meta.get("errors"),
        "process_tree": nodes,
        "sysmon": sysmon,
        "procmon": procmon,
        "powershell_scriptblocks": scriptblocks[:200],
        "persistence_new_autoruns": persistence,
        "dropped_files": dropped,
        "network": network,
        "counts": {
            "tree_processes": len(nodes), "sysmon_events": len(events),
            "network_connections": len(sysmon.get("network_connections", [])),
            "dns_queries": len(sysmon.get("dns_queries", [])),
            "files_created": len(sysmon.get("files_created", [])),
            "registry_events": len(sysmon.get("registry", [])),
            "dropped_preserved": sum(1 for d in dropped if d.get("sha256")),
            "new_autoruns": len(persistence) if isinstance(persistence, list) else None,
        },
        "notes": ["Process tree seeded from Sysmon EID 1 rows whose Image/CommandLine match the sample; "
                  "CreateRemoteThread targets are added and flagged injected_into=true.",
                  "Empty tree usually means: sample crashed early, anti-VM/anti-sandbox exit, or Sysmon config filtered it."],
    }

    for name, obj in (("dynamic_summary.json", summary), ("process_tree.json", nodes),
                      ("persistence_diff.json", persistence), ("dropped_files.json", dropped)):
        with open(os.path.join(a.dyn, name), "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, default=str)

    md = ["# Dynamic summary", "", f"Sample: `{a.sample}`", f"Launch: `{json.dumps(meta.get('launch'))}`", "",
          "## Counts", ""] + [f"- {k}: {v}" for k, v in summary["counts"].items()] + ["", "## Process tree", ""]
    for n in nodes:
        md.append(f"- [{n.get('utc')}] pid={n.get('pid')} {'(INJECTED) ' if n['injected_into'] else ''}"
                  f"{n.get('image')} :: `{(n.get('cmdline') or '')[:300]}` IL={n.get('integrity')}")
    md += ["", "## DNS (Sysmon 22)", ""] + [f"- {d.get('QueryName')} -> {d.get('QueryResults')}" for d in sysmon.get("dns_queries", [])[:100]]
    md += ["", "## Connections (Sysmon 3)", ""] + [f"- {c.get('Image')} -> {c.get('DestinationIp')}:{c.get('DestinationPort')} ({c.get('DestinationHostname')})" for c in sysmon.get("network_connections", [])[:100]]
    md += ["", "## New autoruns entries", ""]
    if isinstance(persistence, list):
        md += [f"- {p.get('Entry Location')} :: {p.get('Entry')} :: {p.get('Launch String')}" for p in persistence[:100]]
    with open(os.path.join(a.dyn, "dynamic_summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    print(json.dumps(summary["counts"]))


if __name__ == "__main__":
    main()
