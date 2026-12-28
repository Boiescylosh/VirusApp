# python3

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class ClamAVReportParser:
    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.summary: Dict[str, Any] = {
            "engine_version": "N/A",
            "known_viruses": "0",
            "infected_files": 0,
            "data_read": "N/A",
            "data_scanned": "N/A",
            "scan_time": "N/A",
            "start_date": "N/A",
        }
        self.threats: List[Dict[str, str]] = []

    def parse(self) -> "ClamAVReportParser":
        if not self.log_path.exists():
            return self
        lines = self.log_path.read_text(errors="ignore").splitlines()
        for raw in lines:
            line = raw.strip()
            if line.startswith("Engine version:"):
                self.summary["engine_version"] = self._value(line)
            elif line.startswith("Known viruses:"):
                self.summary["known_viruses"] = self._value(line)
            elif line.startswith("Infected files:"):
                self.summary["infected_files"] = self._to_int(self._value(line))
            elif line.startswith("Data read:"):
                self.summary["data_read"] = self._value(line)
            elif line.startswith("Data scanned:"):
                self.summary["data_scanned"] = self._value(line)
            elif line.startswith("Time:"):
                self.summary["scan_time"] = self._value(line)
            elif line.startswith("Start Date:"):
                self.summary["start_date"] = self._value(line)
            elif "FOUND" in line:
                self.threats.append(self._parse_threat(line))
        return self

    @staticmethod
    def _value(line: str) -> str:
        return line.split(":", 1)[1].strip() if ":" in line else ""

    @staticmethod
    def _to_int(value: str) -> int:
        match = re.search(r"\d+", value)
        return int(match.group(0)) if match else 0

    @staticmethod
    def _parse_threat(line: str) -> Dict[str, str]:
        parts = line.split(":", 1)
        location = parts[0].strip()
        threat = parts[1].replace("FOUND", "").strip() if len(parts) > 1 else "Unknown"
        return {"file": location, "threat": threat}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary,
            "threats": self.threats,
            "threat_count": len(self.threats),
        }


def format_markdown(report: Dict[str, Any]) -> str:
    summary = report["summary"]
    out = [
        "# VirusApp Scan Report",
        "",
        "## Summary",
        "",
        f"- Engine Version: `{summary['engine_version']}`",
        f"- Known Signatures: `{summary['known_viruses']}`",
        f"- Infected Files: `{summary['infected_files']}`",
        f"- Data Read: `{summary['data_read']}`",
        f"- Data Scanned: `{summary['data_scanned']}`",
        f"- Scan Duration: `{summary['scan_time']}`",
        f"- Start Date: `{summary['start_date']}`",
    ]
    if report["threats"]:
        out.extend(["", "## Detected Threats", ""])
        for item in report["threats"]:
            out.append(f"- `{item['file']}` → **{item['threat']}**")
    else:
        out.extend(["", "## Detected Threats", "", "None"])
    return "\n".join(out)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: format_report.py <clamscan.log> [--json|--markdown]", file=sys.stderr)
        return 1
    log_path = Path(sys.argv[1])
    mode = sys.argv[2] if len(sys.argv) > 2 else "--json"
    parser = ClamAVReportParser(log_path).parse()
    report = parser.to_dict()
    if mode == "--markdown":
        print(format_markdown(report))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
