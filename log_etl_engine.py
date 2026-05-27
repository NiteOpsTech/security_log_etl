import re
import json
import os

def run_security_log_etl(source_log_path):
    """
    Executes a structured Extract-Transform-Load (ETL) pipeline on raw firewall syslog streams,
    filtering out benign logs and structuring critical indicators of compromise.
    """
    print(f"📦 [EXTRACT]: Ingesting raw network syslog streams from {source_log_path}...")
    
    if not os.path.exists(source_log_path):
        print(f"❌ Error: Source target log missing at {source_log_path}")
        return []

    transformed_payloads = []

    # Regular expression designed to isolate actions, source, destination, and target port values
    log_pattern = re.compile(
        r"(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+kernel:\s+\[(?P<action>[^\]]+)\]\s+.*"
        r"SRC=(?P<src_ip>\S+)\s+DST=(?P<dst_ip>\S+)\s+.*DPT=(?P<dest_port>\d+)"
    )

    try:
        with open(source_log_path, 'r') as file:
            for line_num, raw_line in enumerate(file, 1):
                match = log_pattern.search(raw_line)
                if match:
                    log_data = match.groupdict()
                    
                    # [TRANSFORM]: Filter out noisy ALLOW logs. Only extract high-priority ALERT_DROP indicators.
                    if log_data['action'] == 'ALERT_DROP':
                        severity = "HIGH"
                        # Enforce specialized tagging based on common threat vectors (e.g., Reverse Shell ports)
                        if log_data['dest_port'] == '4444':
                            severity = "CRITICAL (Potential Reverse Shell Callout)"
                        elif log_data['dest_port'] == '22':
                            severity = "HIGH (Lateral Movement SSH Attempt)"

                        structured_incident = {
                            "incident_id": f"INC-2026-{line_num:03d}",
                            "timestamp": log_data['timestamp'],
                            "alert_action": log_data['action'],
                            "severity_level": severity,
                            "indicators": {
                                "source_ip": log_data['src_ip'],
                                "destination_ip": log_data['dst_ip'],
                                "targeted_port": int(log_data['dest_port'])
                            }
                        }
                        transformed_payloads.append(structured_incident)
                else:
                    print(f"⚠️ [ETL Warning]: Skipped unparseable row on line {line_num}")

        print(f"✨ [TRANSFORM]: Parsing complete. Filtered baseline traffic down to {len(transformed_payloads)} high-priority events.")
        return transformed_payloads

    except Exception as e:
        print(f"❌ Operational Failure running Log ETL pipeline: {str(e)}")
        return []

if __name__ == "__main__":
    target_log = "raw_network_syslog.log"
    clean_data_pool = run_security_log_etl(target_log)
    
    # [LOAD]: Output the clean, fully transformed data model structures
    if clean_data_pool:
        print("\n🚀 [LOAD]: Outputting structured JSON security payloads:")
        print(json.dumps(clean_data_pool, indent=2))