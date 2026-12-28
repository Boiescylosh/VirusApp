# python3

import json
import sys
from pathlib import Path

def parse_clamav_log(path: Path) -> dict:
    result = {
        "engine_version": "N/A",
        "known_viruses": "0",
        "infected_files": 0,
        "data_read": "N/A",
        "data_scanned": "N/A",
        "scan_time": "N/A",
        "start_date": "N/A",
        "threats": []
    }
    if not path.exists():
        return result
    for line in path.read_text(errors="ignore").splitlines():
        if line.startswith("Engine version:"):
            result["engine_version"] = line.split(":", 1)[1].strip()
        elif line.startswith("Known viruses:"):
            result["known_viruses"] = line.split(":", 1)[1].strip()
        elif line.startswith("Infected files:"):
            try:
                result["infected_files"] = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("Data read:"):
            result["data_read"] = line.split(":", 1)[1].strip()
        elif line.startswith("Data scanned:"):
            result["data_scanned"] = line.split(":", 1)[1].strip()
        elif line.startswith("Time:"):
            result["scan_time"] = line.split(":", 1)[1].strip()
        elif line.startswith("Start Date:"):
            result["start_date"] = line.split(":", 1)[1].strip()
        elif "FOUND" in line:
            result["threats"].append(line.strip())
    return result

def main():
    if len(sys.argv) < 2:
        print("Usage: format_report.py <clamscan.log>", file=sys.stderr)
        sys.exit(1)
    log_path = Path(sys.argv[1])
    data = parse_clamav_log(log_path)
    print(json.dumps(data, indent=2))

if __name__ == "__main__":
    main()
