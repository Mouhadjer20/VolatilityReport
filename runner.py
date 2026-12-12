from pathlib import Path
import zipfile

root = Path("./")
for folder in ["core", "analysis", "config", "reports", "evidence"]:
    (root / folder).mkdir(parents=True, exist_ok=True)

src = {
"main.py": """import argparse
from pathlib import Path
from datetime import datetime
import json

from core.runner import run_plugin
from analysis.rules import analyze
from core.report import make_report
from config.plugins import PLUGINS

def main():
    p = argparse.ArgumentParser(description="Volatility 3 memory forensic report generator")
    p.add_argument("-f", "--file", required=True, help="Memory dump path")
    p.add_argument("--vol", default="vol", help="Volatility command, e.g. vol or 'python3 /path/vol.py'")
    p.add_argument("-o", "--output", default="case_output")
    p.add_argument("--timeout", type=int, default=1800)
    p.add_argument("--skip", nargs="*", default=[])
    args = p.parse_args()

    dump = Path(args.file).expanduser().resolve()
    if not dump.is_file():
        raise SystemExit(f"Dump not found: {dump}")
    out = Path(args.output).resolve()
    ev = out / "evidence"
    rep = out / "reports"
    ev.mkdir(parents=True, exist_ok=True)
    rep.mkdir(parents=True, exist_ok=True)

    results = {}
    print("[1/3] Running Volatility plugins")
    for plugin in PLUGINS:
        if plugin in args.skip:
            print(f"  Skipped {plugin}")
            continue
        print(f"  Running {plugin}")
        results[plugin] = run_plugin(args.vol, dump, plugin, args.timeout)
        name = plugin.replace(".", "_")
        (ev / f"{name}.stdout.txt").write_text(results[plugin]["stdout"], encoding="utf-8", errors="replace")
        (ev / f"{name}.stderr.txt").write_text(results[plugin]["stderr"], encoding="utf-8", errors="replace")

    print("[2/3] Applying transparent triage rules")
    findings, process_diff, counts = analyze(results)
    data = {
        "metadata": {"dump": dump.name, "path": str(dump), "time": datetime.now().isoformat(timespec="seconds")},
        "results": results, "findings": findings, "process_diff": process_diff, "counts": counts
    }
    (ev / "analysis.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    print("[3/3] Writing report")
    report_path = rep / "Memory_Forensics_Report.md"
    make_report(data, report_path)
    print(f"Report: {report_path}")
    print(f"Evidence: {ev}")
    print("Reminder: heuristic hits are leads, not proof of malicious activity.")

if __name__ == "__main__":
    main()
""",
"config/plugins.py": """PLUGINS = [
    "windows.info", "windows.pslist", "windows.psscan",
    "windows.pstree", "windows.cmdline", "windows.netscan",
    "windows.svcscan",
]
""",
"config/rules.py": """# Configurable triage rules; these can produce false positives.
SUSPICIOUS_NAMES = {
    "mimikatz.exe", "lazagne.exe", "procdump.exe", "psexec.exe",
    "paexec.exe", "nc.exe", "ncat.exe", "keylogger.exe",
    "meterpreter.exe",
}
COMMAND_TOKENS = [
    "-encodedcommand", " -enc ", "frombase64string",
    "downloadstring", "invoke-expression", "sekurlsa", "lsass",
]
UNUSUAL_PATHS = [
    r"\\appdata\\local\\temp\\", r"\\windows\\temp\\",
    r"\\users\\public\\", r"\\downloads\\", r"\\recycle.bin\\",
]
ODD_REMOTE_PORTS = {4444, 5555, 6667, 1337, 31337}
""",
"core/runner.py": """import shlex
import subprocess

def run_plugin(vol_command, dump, plugin, timeout):
    command = shlex.split(vol_command) + ["-f", str(dump), "-r", "json", plugin]
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return {"command": command, "stdout": p.stdout, "stderr": p.stderr,
                "returncode": p.returncode, "error": None}
    except FileNotFoundError as e:
        return {"command": command, "stdout": "", "stderr": "", "returncode": 127, "error": str(e)}
    except subprocess.TimeoutExpired:
        return {"command": command, "stdout": "", "stderr": "", "returncode": 124,
                "error": f"Timed out after {timeout} seconds"}
""",
"analysis/parse.py": """import json

def parse_records(output):
    try:
        value = json.loads((output or "").strip())
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            for k in ("rows", "data", "results"):
                if isinstance(value.get(k), list):
                    return value[k]
            return [value]
    except (json.JSONDecodeError, TypeError):
        pass
    return []

def get(record, *keys):
    if not isinstance(record, dict):
        return ""
    low = {str(k).lower(): v for k, v in record.items()}
    for key in keys:
        val = low.get(key.lower())
        if val is not None:
            return str(val)
    return ""

def pid(record):
    try:
        return int(get(record, "PID", "Pid", "ProcessId", "UniqueProcessId"))
    except (ValueError, TypeError):
        return None

def name(record):
    return get(record, "ImageFileName", "Process", "Name", "Image", "ProcessName")

def blob(record):
    return " ".join(f"{k}={v}" for k, v in record.items()).lower() if isinstance(record, dict) else str(record).lower()
""",
"analysis/rules.py": """from config.rules import SUSPICIOUS_NAMES, COMMAND_TOKENS, UNUSUAL_PATHS, ODD_REMOTE_PORTS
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
""",
"core/report.py": """import json
from pathlib import Path

def fence(text):
    return "```text\\n" + str(text).replace("```", "'''") + "\\n```"

def make_report(data, path):
    m, findings, diff, counts = data["metadata"], data["findings"], data["process_diff"], data["counts"]
    lines = [
        "# Windows Memory Forensics Report", "",
        "**Authors:** Bendehina Mohammed Badr; Mouhdajer Aissa",
        f"**Analysis date:** {m['time']}", f"**Memory dump:** `{m['dump']}`",
        "**Tool:** Volatility 3", "",
        "> Detection rules are heuristic. A match is an investigation lead, not proof of malware.", "",
        "## 1. Objective",
        "Examine a Windows memory image for suspicious process artifacts, command-line behavior, process relationships, services, and network activity using Volatility 3.",
        "", "## 2. Plugin Results Summary",
    ]
    for plugin, result in data["results"].items():
        lines += [f"- **{plugin}:** exit code {result['returncode']}; parsed records {counts.get(plugin, 0)}"]
    lines += ["", "## 3. Findings Summary", f"- Rule-based findings: {len(findings)}",
              f"- PIDs seen by psscan but not pslist: {len(diff)}", "", "## 4. Suspicious / Interesting Artifacts", ""]
    if not findings:
        lines.append("No records matched the configured rules. This does not prove the system is clean.")
    for i, f in enumerate(findings, 1):
        lines += [f"### Finding {i}: {f['category']}", f"- **Severity:** {f['severity']}",
                  f"- **PID:** {f['pid']}", f"- **Process:** {f['name']}", "- **Reasons:**"]
        lines += [f"  - {r}" for r in f["reasons"]]
        lines += ["- **Evidence record:**", fence(json.dumps(f["evidence"], indent=2)), ""]
    lines += ["## 5. Process Scan Comparison",
              "The following process structures were found by psscan but not matched in pslist. They may represent exited, stale, unlinked, or otherwise unusual artifacts; interpret with context.",
              fence(json.dumps(diff, indent=2)), "",
              "## 6. Cross-Plugin Correlation Guidance",
              "Review each finding's PID in cmdline, pstree, netscan, and svcscan. PID association supports investigation but does not independently establish maliciousness.",
              "",
              "## 7. Conclusion",
              "The memory image was analyzed using system information, process enumeration and scanning, process hierarchy, command lines, network scanning, and service scanning. The configured rules identified artifacts requiring analyst review.",
              "",
              "**Analyst conclusion (complete after review):** State whether suspicious activity is supported, inconclusive, or not identified. Cite the strongest corroborated evidence and mention limitations.",
              "",
              "## Appendix A: Full Evidence",
              "Raw stdout and stderr for each plugin are saved under the `evidence/` directory. Structured analysis is saved as `evidence/analysis.json`.", ""]
    for plugin, result in data["results"].items():
        lines += [f"### {plugin}", "**Command:**", fence(" ".join(result["command"])),
                  "**stdout:**", fence(result["stdout"]), "**stderr:**", fence(result["stderr"]), ""]
    Path(path).write_text("\\n".join(lines), encoding="utf-8")
"""
}

for name, content in src.items():
    (root / name).write_text(content.strip() + "\n", encoding="utf-8")

zip_path = Path("./VolatilityReport_Project.zip")
with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
    for p in root.rglob("*"):
        if p.is_file():
            z.write(p, p.relative_to(root.parent))

print(f"Created {zip_path} with {len(src)} source files.")
