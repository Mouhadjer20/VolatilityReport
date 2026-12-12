from config.rules import SUSPICIOUS_NAMES, COMMAND_TOKENS, UNUSUAL_PATHS, ODD_REMOTE_PORTS
from analysis.parse import parse_records, get, pid, name, blob

def analyze(results):
    rows = {plugin: parse_records(r.get("stdout", "")) for plugin, r in results.items()}
    pslist = rows.get("windows.pslist", [])
    psscan = rows.get("windows.psscan", [])
    active = {pid(r) for r in pslist if pid(r) is not None}
    scanned = {pid(r) for r in psscan if pid(r) is not None}
    diff_pids = scanned - active
    process_diff = [r for r in psscan if pid(r) in diff_pids]
    findings, seen = [], set()

    for r in pslist + psscan:
        p, n = pid(r), name(r)
        key = (p, n)
        if key in seen:
            continue
        seen.add(key)
        text = blob(r)
        reasons = []
        if n.lower() in SUSPICIOUS_NAMES:
            reasons.append(f"Name matches configured triage list: {n}")
        if any(path in text for path in UNUSUAL_PATHS):
            reasons.append("Record includes an unusual/user-writable path")
        if reasons:
            findings.append({"category": "process", "pid": p, "name": n,
                            "severity": "High" if n.lower() in SUSPICIOUS_NAMES else "Medium",
                            "reasons": reasons, "evidence": r})

    for r in process_diff:
        findings.append({"category": "psscan-vs-pslist", "pid": pid(r), "name": name(r),
                         "severity": "Medium",
                         "reasons": ["Found by psscan but absent from pslist; could be exited, stale, or unlinked."],
                         "evidence": r})

    for r in rows.get("windows.cmdline", []):
        text = blob(r)
        hits = [x for x in COMMAND_TOKENS if x in text]
        if hits:
            findings.append({"category": "command-line", "pid": pid(r), "name": name(r),
                            "severity": "Medium", "reasons": [f"Matched command token: {x}" for x in hits],
                            "evidence": r})

    for r in rows.get("windows.netscan", []):
        port = get(r, "ForeignPort", "RemotePort", "DstPort")
        try:
            port = int(port)
        except (ValueError, TypeError):
            port = None
        if port in ODD_REMOTE_PORTS:
            findings.append({"category": "network", "pid": pid(r), "name": name(r),
                            "severity": "Low", "reasons": [f"Remote port {port} is on configurable triage list."],
                            "evidence": r})

    return findings, process_diff, {p: len(v) for p, v in rows.items()}
