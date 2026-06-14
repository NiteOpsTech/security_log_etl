import json
import os
import re


LOG_PATTERN = re.compile(
    r"(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+kernel:\s+\[(?P<action>[^\]]+)\]\s+.*"
    r"SRC=(?P<src_ip>\S+)\s+DST=(?P<dst_ip>\S+)\s+.*DPT=(?P<dest_port>\d+)"
)


def classify_severity(dest_port: str) -> str:
    """Map target ports to lab incident severity labels."""
    if dest_port == "4444":
        return "CRITICAL (Potential Reverse Shell Callout)"
    if dest_port == "22":
        return "HIGH (Lateral Movement SSH Attempt)"
    return "HIGH"


def parse_firewall_line(raw_line: str, line_num: int) -> dict | None:
    """Parse one firewall log line into a structured incident when it is actionable."""
    match = LOG_PATTERN.search(raw_line)
    if not match:
        return None

    log_data = match.groupdict()
    if log_data["action"] != "ALERT_DROP":
        return None

    return {
        "incident_id": f"INC-2026-{line_num:03d}",
        "timestamp": log_data["timestamp"],
        "alert_action": log_data["action"],
        "severity_level": classify_severity(log_data["dest_port"]),
        "indicators": {
            "source_ip": log_data["src_ip"],
            "destination_ip": log_data["dst_ip"],
            "targeted_port": int(log_data["dest_port"]),
        },
    }


def run_security_log_etl(source_log_path):
    """
    Execute a structured ETL pipeline on raw firewall syslog streams.

    Benign baseline rows are filtered out. Actionable ALERT_DROP rows are
    returned as structured incident payloads for later detection and SOAR stages.
    """
    print(f"[EXTRACT]: Ingesting raw network syslog streams from {source_log_path}...")

    if not os.path.exists(source_log_path):
        print(f"[ERROR]: Source target log missing at {source_log_path}")
        return []

    transformed_payloads = []

    try:
        with open(source_log_path, "r", encoding="utf-8") as file:
            for line_num, raw_line in enumerate(file, 1):
                incident = parse_firewall_line(raw_line, line_num)
                if incident:
                    transformed_payloads.append(incident)
                elif "kernel:" not in raw_line:
                    print(f"[ETL Warning]: Skipped unparseable row on line {line_num}")

        print(
            "[TRANSFORM]: Parsing complete. "
            f"Filtered baseline traffic down to {len(transformed_payloads)} high-priority events."
        )
        return transformed_payloads

    except Exception as exc:
        print(f"[ERROR]: Operational failure running Log ETL pipeline: {exc}")
        return []


if __name__ == "__main__":
    target_log = "raw_network_syslog.log"
    clean_data_pool = run_security_log_etl(target_log)

    if clean_data_pool:
        print("\n[LOAD]: Outputting structured JSON security payloads:")
        print(json.dumps(clean_data_pool, indent=2))
