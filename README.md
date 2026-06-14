# Security Log ETL

Security telemetry ETL prototype for the NiteOpsTech / NanoMesh lab chain.

## Purpose

This project ingests raw firewall-style syslog rows and transforms actionable
`ALERT_DROP` entries into structured incident payloads for detection and SOAR
workflows.

It is intentionally lab-scoped and deterministic. The sample data is synthetic.

## Current Detection Focus

- Port `4444`: possible reverse shell / C2 egress
- Port `22`: possible SSH lateral movement
- Other `ALERT_DROP` events: high-severity blocked traffic

## Run

```bash
python log_etl_engine.py
```

Expected result:

```text
[TRANSFORM]: Parsing complete. Filtered baseline traffic down to 2 high-priority events.
```

## Run Tests

```bash
python -m unittest discover
```

## NanoMesh Role

This repo is an early telemetry transformation layer:

```text
raw firewall/syslog events
-> ETL parser
-> structured incident JSON
-> detection/SOAR/autonomous defense matrix
```

## Safety Boundary

This repository only parses static sample logs. It does not scan networks,
modify firewall rules, or execute containment actions.
