import json
from pathlib import Path

def fence(text):
    return "```text\n" + str(text).replace("```", "'''") + "\n```"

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
    Path(path).write_text("\n".join(lines), encoding="utf-8")
