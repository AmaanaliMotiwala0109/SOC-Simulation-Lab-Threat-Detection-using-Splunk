# SOC Simulation Lab: Threat Detection and Incident Investigation Using Splunk

**Status: Core Windows failed-logon detection implemented and demonstrated.**  
This repository documents a hands-on SOC home lab using Splunk Enterprise and Windows Security Event Logs. The evidence below shows Event ID **4625** searches, aggregation by source IP, a threshold-based detection, and scheduled alert configuration.

> **Scope and accuracy:** The screenshots are genuine captures supplied for this project. They demonstrate Windows failed-logon telemetry and Splunk alert configuration. They do **not** prove that every optional detection in this repository (Linux SSH, port scanning, or suspicious PowerShell) has been deployed or validated. Those remain extension work unless separately evidenced.

## Project at a glance

| Item | Implemented / demonstrated |
|---|---|
| SIEM | Splunk Enterprise |
| Data source | Windows Security Event Log |
| Detection event | Event ID 4625 — failed logon |
| Detection logic | Group failed logons by source IP; identify repeated attempts |
| Investigation fields | Source IP, targeted account, distinct users, first seen, last seen |
| Alerting | Saved searches/alerts are enabled; one alert is configured to run hourly at 15 minutes past the hour |
| Threshold shown | `count >= 5` |
| Evidence | Five genuine Splunk screenshots in [`assets/screenshots/`](assets/screenshots/) |

## Evidence from the lab

### 1. Windows Event ID 4625 events

The raw event search shows repeated Windows failed-logon events (`EventCode=4625`) with host and workstation context.

![Windows Event ID 4625 results](assets/screenshots/01-windows-4625-events.jpg)

### 2. Threshold-based failed-logon search

The statistics view shows 10 matching failed-logon events in the selected 24-hour search window. The SPL groups events by source IP and applies a threshold of five or more events.

![Failed logon threshold search](assets/screenshots/02-failed-logon-threshold-search.jpg)

### 3. Source IP and targeted-user aggregation

A focused 15-minute search returned 20 matching events in the captured time window. The results include event count, targeted-user values, distinct-user count, first-seen and last-seen timestamps. The source IP is redacted in the public evidence image.

![Source IP and targeted-user aggregation](assets/screenshots/03-source-ip-user-aggregation.jpg)

### 4. Saved alerts

The Splunk alert list shows two enabled saved alerts, including **SOC - Repeated Windows Failed Logons** and **schedule failed login**.

![Enabled saved alerts](assets/screenshots/04-saved-alerts-enabled.jpg)

### 5. Scheduled alert configuration

The `schedule failed login` alert is configured as a scheduled search that runs hourly, 15 minutes past the hour. Its trigger condition is **Number of Results is greater than 0**, with an action to add the result to Triggered Alerts.

**Important:** At the time of this capture, Splunk displayed “There are no fired events for this alert.” The screenshots demonstrate the saved alert configuration, not a confirmed alert notification/firing.

![Scheduled alert configuration](assets/screenshots/05-scheduled-alert-details.jpg)

## Detection logic

The demonstrated search normalizes possible source-IP and account field names, aggregates failed logons by source IP, filters for at least five events, and reports the first and last observed times.

```spl
index=* source="WinEventLog:Security" EventCode=4625 earliest=-15m
| eval src_ip=coalesce(Source_Network_Address, src_ip, IpAddress)
| eval target_user=coalesce(Account_Name, TargetUserName, user)
| stats count values(target_user) as targeted_users
        dc(target_user) as distinct_users
        earliest(_time) as first_seen
        latest(_time) as last_seen
        by src_ip
| where count >= 5
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

Field availability depends on the Windows event input and Splunk field extractions. The query above reflects the search visible in the supplied evidence. Review the extracted fields in your own Splunk environment before reusing it.

### What the detection means

- **4625** records a failed logon attempt.
- A high number of failures associated with one source IP can indicate password guessing or brute-force activity.
- `distinct_users` helps distinguish repeated attempts against one account from attempts against multiple accounts.
- `first_seen` and `last_seen` help establish the observed time window.

**An alert is not proof of compromise.** Analysts should validate the source, identify targeted accounts, check for subsequent successful logons (4624), review endpoint activity, and determine whether the activity was authorized.

## MITRE ATT&CK

| Tactic | Technique | ID | Evidence status |
|---|---|---|---|
| Credential Access | Brute Force | T1110 | Relevant detection use case; ATT&CK mapping is analytical context, not proof of an attack |

## Repository contents

```text
.
├── assets/
│   ├── screenshots/       # Genuine Splunk evidence captures
│   └── soc-architecture.png
├── configs/               # Example Splunk / Universal Forwarder configuration
├── detections/            # SPL detection drafts and extensions
├── docs/
│   ├── architecture.md
│   ├── setup-guide.md
│   └── validation-checklist.md
├── incident-reports/      # Incident report template and clearly labelled scenario
├── sample-data/
├── scripts/
└── README.md
```

## Optional extensions (not claimed as validated)

The repository also contains draft SPL examples for:
- Linux SSH failed-password detection.
- Network port-scan / service-discovery detection.
- Suspicious PowerShell process detection using Sysmon.

These require their corresponding telemetry, field mappings, controlled tests, and evidence before they should be described as completed detections.

## Reproduce / extend the lab

1. Configure Splunk to receive the Windows Security events you intend to monitor.
2. Confirm that Event ID 4625 is searchable and inspect available fields.
3. Run the SPL above and adjust field names if your event schema differs.
4. Save the search as an alert with a suitable schedule and trigger condition.
5. Generate only controlled failed-login test events on systems you own.
6. Review the results, document false positives, and capture redacted evidence.
7. Use [`docs/validation-checklist.md`](docs/validation-checklist.md) to record additional work.

See [`docs/setup-guide.md`](docs/setup-guide.md) and [`configs/README.md`](configs/README.md) for setup notes. Use an isolated lab network, test accounts, and systems you own or are authorized to assess.

## Limitations

- The supplied evidence focuses on Windows Event ID 4625.
- A scheduled alert configuration is visible, but the alert-detail screenshot shows no fired events at capture time.
- The source IP is redacted in the public evidence screenshots.
- Linux, firewall, port-scan, and Sysmon/PowerShell detections are optional drafts and are not represented as validated by the evidence in this repository.
- Thresholds should be tuned against normal activity to reduce false positives.

## Resume-ready project entry

**SOC Simulation Lab: Threat Detection and Incident Investigation Using Splunk**  
*Splunk Enterprise, SPL, Windows Security Event Logs, Event ID 4625, MITRE ATT&CK*

- Built a Splunk-based Windows failed-logon monitoring workflow using Security Event ID 4625.
- Developed SPL searches to aggregate failed logons by source IP and identify targeted accounts, distinct users, and first/last-seen timestamps.
- Configured scheduled Splunk alerts with a threshold-based trigger and documented the detection workflow using redacted SIEM screenshots.

Only include the scheduled-alert bullet if you retain the saved alert configuration shown in the screenshots and can explain its schedule and trigger condition in an interview.

## Attribution

This repository is a fork of [Vedantp29/SOC-Simulation-Lab-Threat-Detection-using-Splunk](https://github.com/Vedantp29/SOC-Simulation-Lab-Threat-Detection-using-Splunk). Retain appropriate attribution to the original repository and its contributors when publishing your changes.
