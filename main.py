import argparse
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
